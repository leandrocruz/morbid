package morbid

import zio.*

object accounts {

  import guara.errors.GuaraError
  import morbid.errors.*
  import morbid.MorbidError.*
  import morbid.commands.*
  import morbid.config.MorbidConfig
  import morbid.domain.*
  import morbid.domain.raw.*
  import morbid.gip.*
  import morbid.legacy.*
  import morbid.pins.PinManager
  import morbid.domain.requests.{CreateAccount, ProvisionRequest, StoreAccountRequest}
  import morbid.repo.Repo
  import morbid.types.*
  import morbid.utils.*
  import com.google.firebase.auth.UserRecord
  import org.apache.commons.lang3.RandomStringUtils
  import io.scalaland.chimney.dsl.*
  import org.postgresql.util.PSQLException
  import zio.http.Status
  import java.sql.SQLException
  import java.time.LocalDateTime
  import scala.util.Try

  trait AccountManager {
    def provisionSSO (identity: CloudIdentity)                       : Task[RawUser]
    def provision    (request: ProvisionRequest)                     : Task[RawUser]
    def create       (request: CreateAccount)(using ApplicationCode) : Task[Unit]
    def parseCSV     (account: RawAccount, csv: String)              : Task[Seq[(Email, Try[RawUserEntry])]]
    def register     (request: StoreAccountRequest)(using ApplicationCode): Task[RawAccount]
    def linkDefaultPlan(account: AccountId, app: ApplicationCode)    : Task[Unit]
    def linkApp      (account: RawAccount, app: ApplicationCode)     : Task[Unit]
  }

  object AccountManager {
    val layer = ZLayer.fromFunction(LocalAccountManager.apply _)
  }

  case class LocalAccountManager(config: MorbidConfig, repo: Repo, legacyMorbid: LegacyMorbid, pins: PinManager, identities: Identities) extends AccountManager {

    private val DefaultGroup     = GroupCode.of("all")   //FIXME: this should not be here
    private val AdminGroup       = GroupCode.of("admin") //FIXME: this should not be here
    private val DefaultGroupName = GroupName.of("Todos") //FIXME: this should not be here
    private val AdminGroupName   = GroupName.of("Admin") //FIXME: this should not be here
    private val DefaultPlan      = PlanCode.of("default")

    /** Contas sem um plano explícito ficam sem features; apps sem o plano 'default' são ignorados. */
    override def linkDefaultPlan(account: AccountId, app: ApplicationCode): Task[Unit] = {
      repo.exec(FindPlanByCode(app, DefaultPlan)).flatMap {
        case Some(plan) => repo.exec(LinkAccountToPlan(acc = account, plan = plan.id))
        case None       => ZIO.logWarning(s"Plan '$DefaultPlan' not found for app '$app', account '$account' left without plan")
      }
    }

    override def provisionSSO(identity: CloudIdentity): Task[RawUser] = {

      def provisionSaml(id: ProviderCode): Task[RawUser] = {

        def setup(account: RawAccount, user: RawUserEntry): Task[Unit] = {

          def link(groupsByApp: Map[ApplicationCode, Seq[RawGroup]])(app: RawApplicationDetails): Task[Unit] = {

            def build = LinkUsersToGroup(app.id, _, Seq(user.id))

            val maybe = for {
              groups <- groupsByApp.get(app.code)
              group  <- groups.find(_.code == DefaultGroup)
            } yield group

            maybe match
              case None        => ZIO.unit
              case Some(group) =>
                for {
                  _ <- ZIO.logInfo(s"Adding user '${user.email}' to group '${group.code} (${group.id})' in app '${app.id}'")
                  _ <- repo.exec(build(group.id))
                } yield ()
          }

          for {
            _      <- pins.set(user.id, Pin.of(config.pin.default)).mapError(err => Exception(s"Error setting default user PIN: ${err.getMessage}", err))
            apps   <- repo.exec(FindApplications(account.code))                                 //all apps
            groups <- repo.exec(FindGroups(account.code, apps.map(_.code), Seq(DefaultGroup)))  //all groups for these apps
            _      <- ZIO.foreach(apps) { link(groups) }                                        //add the user to the the 'all' group on each app
          } yield ()
        }

        def legacyUser(account: RawAccount): Task[LegacyUser] = {

          def create = legacyMorbid.createUser(CreateLegacyUserRequest(account = account.id, name = "Provisioned by Morbid", email = identity.email, `type` = "user"))

          for {
            maybe <- legacyMorbid.userByEmail(identity.email)
            user  <- maybe.map(ZIO.succeed).getOrElse(create)
          } yield user
        }

        for
          account <- repo.exec(FindAccountByProvider(id)).orFail(AccountNotFound, s"Can't find account for provider '$identity'")
          legacy  <- legacyUser(account)
          _       <- ZIO.logInfo(s"Provisioning user :: tenant:${account.tenant} account:${account.id}, uid:${legacy.id}, idp:$id, code:${identity.code}, email:${identity.email}")
          user    <- repo.exec(StoreUser(legacy.id, identity.email, identity.code, account, kind = None, update = false, active = true))
          _       <- setup(account, user)
          result  <- repo.exec(FindUserByEmail(user.email)).orFail(UserNotFound, s"Error reading newly created user, email:${user.email}") // load applications, groups, etc
        yield result
      }

      (identity.tenant, identity.kind, identity.provider) match
        case (None, ProviderKind.SAML, Some(id)) if config.identities.provisionSAMLUsers => provisionSaml(id)
        case _                                                                           => GuaraError.fail(AccountError, s"Can't provision account for '${identity.email}'")
    }

    /**
     * Provision a self-registered Free user under the existing DEFAULT tenant.
     */
    override def provision(request: ProvisionRequest): Task[RawUser] = {

      case class LegacyContext(tenant: RawTenant, legacyAccount: LegacyAccount, legacyUser: LegacyUser, userRecord: CloudUser, details: RawApplicationDetails, plan: RawPlan)

      // External calls (Firebase, legacy morbid) happen *before* the DB transaction because
      // they cannot be rolled back. If the DB tx later fails, legacy/Firebase entries become
      // orphans — compensation is a separate concern (see callers / cleanup jobs).
      def prepareLegacy: Task[LegacyContext] = {
        for
          tenant        <- repo.exec(FindTenantByCode(request.tenant))                  .orFail(TenantNotFound     , s"Tenant '${request.tenant}' not found")
          details       <- repo.exec(FindApplicationDetails(request.application))       .orFail(ApplicationNotFound, s"Application '${request.application}' not found")
          plan          <- repo.exec(FindPlanByCode(request.application, request.plan)) .orFail(PlanNotFound       , s"Plan '${request.plan}' not found for app '${request.application}'")
          legacyAccount <- legacyMorbid.createAccount(CreateLegacyAccountRequest(request.account, request.accountType, request.identifier))
          userRecord    <- identities.createUser(request.email, tenant.code, request.password)
          legacyUser    <- legacyMorbid.createUser(CreateLegacyUserRequest(legacyAccount.id, request.name, request.email, request.userType))
        yield LegacyContext(tenant, legacyAccount, legacyUser, userRecord, details, plan)
      }

      def provisionWith(ctx: LegacyContext) = {

        // Distinguish the specific unique constraint that fired. Without the constraint
        // name check, *any* 23505 (PK collision on accounts.id, accounts.code collision,
        // users PK collision, etc.) would masquerade as "name_taken" or "identifier_taken"
        // or "email_taken". Other 23505s propagate as the original SQLException so the
        // real cause stays visible.
        def asIdentifierTaken(err: Throwable): Throwable = err match
          case e: SQLException if e.getSQLState == "23505" && e.getMessage.contains("accounts_identifier_key") => request.identifier.map(IdentifierTakenException(_, e)).getOrElse(e)
          case other => other

        def asEmailTaken(err: Throwable): Throwable = err match
          case e: SQLException if e.getSQLState == "23505" && e.getMessage.contains("users_account_email_key") => EmailTakenException(request.email, e)
          case other => other

        def buildAccount(tenant: RawTenant, account: LegacyAccount) = {
          StoreAccount(
            id         = account.id,
            tenant     = tenant.id,
            code       = AccountCode.of(s"freemium_${RandomStringUtils.secure.nextAlphanumeric(4)}"),
            name       = account.name,
            active     = true,
            update     = false,
            identifier = request.identifier
          )
        }

        def buildUser(account: RawAccount, user: LegacyUser, code: String) = {
          StoreUser(
            id      = user.id,
            email   = request.email,
            code    = UserCode.of(code),
            account = account,
            kind    = None,
            update  = false,
            active  = true,
          )
        }

        def linkGroup(now: LocalDateTime, account: RawAccount, application: RawApplication, user: UserCode)(code: GroupCode, roleCodes: Seq[RoleCode]): Task[(GroupCode, RawGroup)] = {

          def build(roles: Seq[RawRole]) = {
            val name = if code == AdminGroup then AdminGroupName else DefaultGroupName

            val group = RawGroup(
              id      = GroupId.of(0),
              created = now,
              deleted = None,
              code    = code,
              name    = name,
              roles   = roles.filter(roleCodes.contains)
            )

            StoreGroup(account = account.id, accountCode = account.code, application = application, group = group, users = Seq(user), roles = roleCodes)
          }

          for
            roles <- repo.exec(FindRoles(account = account.code, app = application.details.code))
            store =  build(roles)
            group <- repo.exec(store)
          yield (code, group)
        }

        for
          now         <- Clock.localDateTime
          account     <- repo.exec(buildAccount(ctx.tenant, ctx.legacyAccount))          .mapError(asIdentifierTaken)
          user        <- repo.exec(buildUser(account, ctx.legacyUser, ctx.userRecord.id)).mapError(asEmailTaken)
          _           <- repo.exec(LinkAccountToApp (acc = account.id, app = ctx.details.id))
          _           <- repo.exec(LinkAccountToPlan(acc = account.id, plan = ctx.plan.id))
          application <- repo.exec(FindApplication(account.code, ctx.details.code)).orFail(ApplicationNotFound, s"Application '${ctx.details.code}' for account '${account.id}' not found")
          _           <- ZIO.foreach(request.groups) { linkGroup(now, account, application, user.code) }
          reloaded    <- repo.exec(FindUserByEmail(user.email)).orFail(UserNotFound, s"Error reading newly created user '${user.email}'")
        yield reloaded

      }

      val tag = s"${request.accountType} account '${request.account}' for user '${request.email}' under tenant '${request.tenant}'"
      for
        _      <- ZIO.logInfo(s"Provisioning $tag")
        ctx    <- prepareLegacy
        result <- repo.transaction { provisionWith(ctx) }
        _      <- ZIO.logInfo(s"Provisioned $tag")
      yield result
    }

    override def parseCSV(account: RawAccount, csv: String) = {

      def process(now: LocalDateTime)(line: String) = {

        def handle(email: Email, legacy: Option[LegacyUser], current: Option[RawUser]) = {

          def store(user: LegacyUser) = {

            def userGiven(code: UserCode) = {
              StoreUser(
                id      = user.id,
                email   = email,
                code    = code,
                account = account,
                kind    = None,
                update  = false,
                active  = true,
              )
            }

            for
              fbUser <- identities.createUser(email, account.tenantCode, Password.of(RandomStringUtils.secure().nextAlphanumeric(10)))
              usr    <- repo.exec(userGiven(UserCode.of(fbUser.id)))
            yield usr
          }

          (legacy, current) match
            case (None, _)             => ZIO.fail(Exception(s"Can't find legacy user '$email'"))
            case (Some(user), Some(_)) => ZIO.fail(Exception(s"User '$email' already exists"))
            case (Some(user), None)    => store(user)
        }

        val email = Email.of(line).toLowerCase
        for {
          legacy  <- legacyMorbid.userByEmail(email)
          current <- repo.exec(FindUserByEmail(email))
          result  <- handle(email, legacy, current).either
        } yield (email, result.toTry)
      }

      for {
        now     <- Clock.localDateTime
        entries <- ZIO.foreachPar(csv.split("\n")) { process(now) }
      } yield entries
    }

    private def ensureApp(using appCode: ApplicationCode): Task[RawApplication] = {
      for
        maybe   <- repo.exec(FindApplicationDetails(appCode))
        details <- ZIO.fromOption(maybe).mapError(GuaraError.of(ApplicationNotFound, Status.NotFound, s"Can't find application '$appCode'"))
      yield RawApplication(details)
    }

    private def ensureTenant(id: TenantId): Task[RawTenantDetails] = {
      for
        all    <- repo.exec(FindTenants())
        tenant <- ZIO.fromOption(all.find(t => t.id == id && t.active)).mapError(GuaraError.of(TenantNotFound, Status.NotFound, s"Can't find tenant '$id'"))
      yield tenant
    }

    private def ensureIdentity(email: Email, tenant: RawTenantDetails): Task[CloudUser] = {

      def fbCreate = identities.createUser(email, tenant.code, Password.of(RandomStringUtils.secure().nextAlphanumeric(10)))

      for
        maybe  <- identities.getUserByEmail(email, tenant.code).either
        fbUser <- maybe.map(ZIO.succeed).getOrElse(fbCreate)
      yield fbUser
    }

    private def storeGroup(code: GroupCode, name: GroupName, roles: Seq[RoleCode], users: Seq[UserCode], app: RawApplication, acc: RawAccount): Task[RawGroup] = {
      for
        _      <- ZIO.logInfo(s"Creating group $name ($code) with roles ${roles.mkString(", ")} and users ${users.mkString(", ")} for account ${acc.id} on app ${app.details.code}")
        now    <- Clock.localDateTime
        group  =  RawGroup(GroupId.of(0), now, None, code, name)
        result <- repo.exec {
          StoreGroup(
            account     = acc.id,
            accountCode = acc.code,
            application = app,
            group       = group,
            users       = users,
            roles       = roles
          )
        }
      yield result
    }

    /** Liga a conta à aplicação, com o plano e os grupos que faltarem. Também serve para religar e para consertar contas sem os grupos. */
    override def linkApp(acc: RawAccount, code: ApplicationCode): Task[Unit] = {

      def ensureGroup(app: RawApplication, existing: Seq[GroupCode])(code: GroupCode, name: GroupName, roles: Seq[RoleCode]) = {
        ZIO.unless(existing.contains(code)) { storeGroup(code, name, roles, Seq.empty, app, acc) }
      }

      def link(app: RawApplication): Task[Unit] = {
        for
          count  <- repo.exec(RestoreAccountInApp(acc.id, app.details.id, Seq(GroupCode.admin, GroupCode.all)))
          _      <- ZIO.when(count == 0) { repo.exec(LinkAccountToApp(acc.id, app.details.id)) }
          plans  <- repo.exec(FindPlansForAccountInApp(acc.id, code))
          _      <- ZIO.when(plans.isEmpty) { linkDefaultPlan(acc.id, code) }
          groups <- repo.exec(FindGroups(acc.code, Seq(code), Seq(GroupCode.admin, GroupCode.all)))
          ensure =  ensureGroup(app, groups.getOrElse(code, Seq.empty).map(_.code))
          _      <- ensure(GroupCode.admin, GroupName.of("Admin"), Seq(RoleCode.of("adm")))
          _      <- ensure(GroupCode.all  , GroupName.of("Todos"), Seq.empty)
        yield ()
      }

      for
        app <- ensureApp(using code)
        _   <- repo.transaction(link(app))
      yield ()
    }

    /** Cadastro pedido pela conta raiz (admin). Sem id, a conta é criada também no legado; com id, ela já existe lá. */
    override def register(req: StoreAccountRequest)(using appCode: ApplicationCode): Task[RawAccount] = {

      val admin = req.admin.map(_.toLowerCase)

      def ensureValid: Task[Unit] = {
        validateName(req.name).toSeq ++ validateCode(req.code) ++ admin.filterNot(isValidEmail).map(_ => InvalidField.Email) match
          case Nil      => ZIO.unit
          case problems => GuaraError.fail(BadRequest, Status.BadRequest, problems.mkString(InvalidField.Separator))
      }

      def ensureAvailable: Task[Unit] = {
        for
          found <- repo.exec(FindAccountConflicts(req.id, req.code, req.identifier))
          _     <- ZIO.foreach(req.id.filter(id => found.exists(_.id == id)))                              { id => ZIO.fail(accountExistsError(id)) }
          _     <- ZIO.when(found.exists(_.code == req.code))                                              { ZIO.fail(accountCodeTakenError(req.code)) }
          _     <- ZIO.foreach(req.identifier.filter(value => found.exists(_.identifier.contains(value)))) { value => ZIO.fail(identifierTakenError(value)) }
          _     <- ZIO.foreach(admin) { email => repo.exec(FindUserEntriesByEmail(email)).flatMap { users => ZIO.when(users.nonEmpty) { ZIO.fail(emailTakenError(email)) } } }
        yield ()
      }

      // No legado, o administrador só pode já existir nesta mesma conta. Em outra, o mais provável é faltar o número dela
      def legacyAdmin: Task[Option[LegacyUser]] = {
        for
          maybe <- ZIO.foreach(admin)(legacyMorbid.userByEmail).map(_.flatten)
          _     <- ZIO.foreach(maybe.filterNot(user => req.id.contains(user.account.id))) { user => ZIO.fail(legacyUserMismatchError(user.email, user.account.id)) }
        yield maybe
      }

      def legacyAccount(id: AccountId): Task[AccountId] = {
        for
          acc <- legacyMorbid.accountById(id).someOrFail(legacyAccountNotFoundError(id))
          _   <- ZIO.unless(sameName(acc.name, req.name)) { ZIO.fail(legacyAccountMismatchError(id, acc.name)) }
        yield acc.id
      }

      // Legado e Firebase não têm rollback: numa nova tentativa, os dois são reaproveitados
      def createAdmin(id: AccountId, tenant: RawTenantDetails, existing: Option[LegacyUser])(email: Email): Task[(UserId, UserCode, Email)] = {
        for
          user  <- existing.map(ZIO.succeed).getOrElse(legacyMorbid.createUser(CreateLegacyUserRequest(id, "Provisioned by morbid", email, "user")))
          login <- ensureIdentity(email, tenant).mapError(GuaraError.of(FirebaseError, Status.BadGateway, "Error creating the administrator login"))
        yield (user.id, UserCode.of(login.id), email)
      }

      def store(app: RawApplication, id: AccountId, admin: Option[(UserId, UserCode, Email)]): Task[RawAccount] = {

        def storeAdmin(acc: RawAccount)(id: UserId, code: UserCode, email: Email) = {
          repo
            .exec(StoreUser(id = id, email = email, code = code, account = acc, kind = None, update = false, active = true))
            .mapError(userConflict(id, email))
        }

        def write = {
          for
            acc   <- repo.exec(req.into[StoreAccount].withFieldConst(_.id, id).transform)
            _     <- repo.exec(LinkAccountToApp(acc = acc.id, app = app.details.id))
            _     <- linkDefaultPlan(acc.id, app.details.code)
            usr   <- ZIO.foreach(admin)(storeAdmin(acc))
            group =  storeGroup(_, _, _, usr.map(_.code).toSeq, app, acc)
            _     <- group(GroupCode.admin, GroupName.of("Admin"), Seq(RoleCode.of("adm")))
            _     <- group(GroupCode.all  , GroupName.of("Todos"), Seq.empty)
          yield acc
        }

        repo.transaction(write).mapError(accountConflict(id, req.code, req.identifier))
      }

      def complete(app: RawApplication, tenant: RawTenantDetails, existing: Option[LegacyUser])(id: AccountId): Task[RawAccount] = {
        ZIO.foreach(admin)(createAdmin(id, tenant, existing)).flatMap(store(app, id, _))
      }

      // O legado não tem como desfazer a criação: o erro leva o número da conta, para repetir o cadastro com ele
      def createAndComplete(complete: AccountId => Task[RawAccount]): Task[RawAccount] = {
        for
          legacy <- legacyMorbid.createAccount(CreateLegacyAccountRequest(req.name, "regular"))
          acc    <- complete(legacy.id)
                      .tapErrorCause { cause => ZIO.logErrorCause(s"Account '${req.name}' created in legacy with id ${legacy.id}, but not stored", cause) }
                      .mapError(accountPendingError(legacy.id))
        yield acc
      }

      for
        _      <- ensureValid
        app    <- ensureApp
        tenant <- ensureTenant(req.tenant)
        _      <- ensureAvailable
        user   <- legacyAdmin
        finish =  complete(app, tenant, user)
        acc    <- req.id match
                    case Some(id) => legacyAccount(id).flatMap(finish)
                    case None     => createAndComplete(finish)
      yield acc
    }

    override def create(req: CreateAccount)(using appCode: ApplicationCode) = {

      val email = req.email.toLowerCase

      def ensureValid: Task[Unit] = {
        validate(req) match
          case Nil      => ZIO.unit
          case problems => GuaraError.fail(BadRequest, Status.BadRequest, problems.mkString(InvalidField.Separator))
      }

      // Só reaproveita a conta se for a mesma (id e code). Se já estiver no app, o LinkAccountToApp falha (account_to_app_pkey)
      def existingAccount: Task[Option[RawAccount]] = {
        for
          byId   <- repo.exec(FindAccountById(req.id))
          _      <- ZIO.foreach(byId)  { acc => ZIO.when(acc.code != req.code || acc.tenant != req.tenant) { ZIO.fail(accountExistsError(req.id)) } }
          byCode <- repo.exec(FindAccountByCode(req.code))
          _      <- ZIO.foreach(byCode) { acc => ZIO.when(acc.id != req.id) { ZIO.fail(accountCodeTakenError(req.code)) } }
        yield byId
      }

      def existingUser: Task[Option[RawUserEntry]] = {
        for
          maybe  <- repo.exec(FindUserById(req.user))
          entry  =  maybe.map(_.details.transformInto[RawUserEntry])
          _      <- ZIO.foreach(entry) { usr => ZIO.when(usr.account != req.id || usr.email != email) { ZIO.fail(userExistsError(req.user)) } }
          emails <- repo.exec(FindUserEntriesByEmail(email))
          _      <- ZIO.when(emails.exists(_.id != req.user)) { ZIO.fail(emailTakenError(email)) }
        yield entry
      }

      def storeAccount: Task[RawAccount] = {
        ZIO.logInfo(s"Account '${req.id}' does not exist yet. Creating one") *>
        repo.exec {
          req
            .into[StoreAccount]
            .withFieldConst(_.active, true)
            .withFieldConst(_.update, false)
            .transform
        }
      }

      def storeUser(acc: RawAccount, code: UserCode): Task[RawUserEntry] = {
        ZIO.logInfo(s"User '${req.user}' does not exist yet. Creating one") *>
        repo.exec(StoreUser(id = req.user, email = email, code = code, account = acc, kind = None, update = false, active = true))
      }

      def store(app: RawApplication, account: Option[RawAccount], user: Option[RawUserEntry], code: UserCode): Task[Unit] = {
        for
          acc   <- account.map(ZIO.succeed).getOrElse(storeAccount)
          _     <- repo.exec(LinkAccountToApp(acc = acc.id, app = app.details.id))
          _     <- linkDefaultPlan(acc.id, app.details.code)
          usr   <- user.map(ZIO.succeed).getOrElse(storeUser(acc, code))
          group =  storeGroup(_, _, _, Seq(usr.code), app, acc)
          _     <- group(GroupCode.admin, GroupName.of("Admin"), Seq(RoleCode.of("adm")))
          _     <- group(GroupCode.all  , GroupName.of("Todos"), Seq.empty)
        yield ()
      }

      // Registros deletados ou inativos não aparecem nas buscas acima, mas ainda ocupam o id, o code e o e-mail
      def asConflict(err: Throwable): Throwable = userConflict(req.user, email)(accountConflict(req.id, req.code, req.identifier)(err))

      // O Firebase fica fora da transação (não tem rollback): numa nova tentativa, o ensureIdentity reaproveita o login
      for
        _       <- ensureValid
        _       <- ZIO.logInfo(s"Creating Account for '${req.email}'")
        app     <- ensureApp
        tenant  <- ensureTenant(req.tenant)
        account <- existingAccount
        user    <- existingUser
        code    <- user.map(u => ZIO.succeed(u.code)).getOrElse(ensureIdentity(email, tenant).map(fb => UserCode.of(fb.id)))
        _       <- repo.transaction { store(app, account, user, code) }.mapError(asConflict)
      yield ()
    }
  }

  private val AccountCodeRegex = "[a-zA-Z0-9_]{1,16}".r
  private val EmailRegex       = "[^\\s@]+@[^\\s@.]+(\\.[^\\s@.]+)+".r

  def isValidEmail(email: Email): Boolean = EmailRegex.matches(Email.value(email)) && Email.value(email).length <= 256

  def validateName(name: AccountName): Option[String] = {
    val value = AccountName.value(name)
    Option.when(value.isBlank || value.length > 256)(InvalidField.name(256))
  }

  def validateCode(code: AccountCode): Option[String] = {
    Option.when(!AccountCodeRegex.matches(AccountCode.value(code)))(InvalidField.AccountCode)
  }

  private val CodeRegex   = "[a-zA-Z0-9._-]+".r
  private val DomainRegex = "[a-zA-Z0-9-]+(\\.[a-zA-Z0-9-]+)+".r

  /** Nome de aplicação, tenant, provedor ou grupo. O tamanho é o da coluna do banco. */
  def nameProblem(name: String, max: Int): Option[String] = Option.when(name.isBlank || name.length > max)(InvalidField.name(max))

  /** Os caracteres só são conferidos na criação, para não impedir a edição de um registro antigo. */
  def codeProblem(code: String, max: Int, isNew: Boolean): Option[String] = {
    if      code.isBlank || code.length > max   then Some(InvalidField.code(max))
    else if isNew && !CodeRegex.matches(code) then Some(InvalidField.CodeChars)
    else                                           None
  }

  def domainProblem(domain: Domain): Option[String] = Option.when(!DomainRegex.matches(Domain.value(domain)) || Domain.value(domain).length > 256)(InvalidField.Domain)

  // Nome igual sem diferenciar maiúsculas, acentos e espaços repetidos
  def sameName(a: AccountName, b: AccountName): Boolean = {
    def normalize(name: AccountName) = {
      java.text.Normalizer.normalize(AccountName.value(name), java.text.Normalizer.Form.NFD).replaceAll("\\p{M}", "").toLowerCase.trim.replaceAll("\\s+", " ")
    }
    normalize(a) == normalize(b)
  }

  /** Problemas do pedido de criação de conta; vazio quando é válido. Os tamanhos são os das colunas do banco. */
  def validate(req: CreateAccount): List[String] = {
    List(
      Option.when(AccountId.value(req.id) <= 0)                                 ("Account id must be greater than zero"),
      Option.when(UserId.value(req.user) <= 0)                                  ("User id must be greater than zero"),
      validateCode(req.code),
      validateName(req.name),
      Option.when(!isValidEmail(req.email))                                     (InvalidField.Email),
    ).flatten
  }

  /** Erro 409 quando a gravação da conta bateu em um registro que já existe; os demais erros passam sem mudança. */
  def accountConflict(id: AccountId, code: AccountCode, identifier: Option[AccountIdentifier])(err: Throwable): Throwable = {
    violatedConstraint(err) match
      case Some("accounts_pkey" | "account_to_app_pkey") => accountExistsError(id)
      case Some("accounts_code_key")                     => accountCodeTakenError(code)
      case Some("accounts_identifier_key")               => identifier.map(identifierTakenError).getOrElse(err)
      case _                                             => err
  }

  /** Erro 409 quando a gravação do usuário bateu em um registro que já existe; os demais erros passam sem mudança. */
  def userConflict(id: UserId, email: Email)(err: Throwable): Throwable = {
    violatedConstraint(err) match
      case Some("users_pkey")                                 => userExistsError(id)
      case Some("users_code_key" | "users_account_email_key") => emailTakenError(email)
      case _                                                  => err
  }

  /** Erro 409 quando o código ou o nome da aplicação, do tenant ou do grupo, ou o código ou o domínio do provedor, já existe, inclusive em registro excluído. */
  def catalogConflict(err: Throwable): Throwable = {
    violatedConstraint(err) match
      case Some("applications_code_key" | "applications_name_key") => GuaraError.of(ApplicationTaken, Status.Conflict, "Application code or name already taken")
      case Some("tenants_code_key" | "tenants_name_key")           => GuaraError.of(TenantTaken     , Status.Conflict, "Tenant code or name already taken")
      case Some("groups_acc_app_code_key" | "groups_acc_app_name_key") => GuaraError.of(GroupTaken, Status.Conflict, "Group code or name already taken")
      case Some("identity_providers_code_key" | "identity_providers_account_domain_key") => GuaraError.of(ProviderTaken, Status.Conflict, "Provider code or domain already taken")
      case _                                                       => err
  }

  /** Nome da restrição de unicidade violada (SQLState 23505), procurando também nas causas. */
  def violatedConstraint(err: Throwable): Option[String] = {
    Iterator
      .iterate(err)(_.getCause)
      .takeWhile(_ != null)
      .collectFirst { case e: PSQLException if e.getSQLState == "23505" => Option(e.getServerErrorMessage).flatMap(m => Option(m.getConstraint)) }
      .flatten
  }
}
