package morbid

import guara.errors.*
import guara.router.{Echo, Router}
import guara.utils.SafeResponse.*
import guara.utils.{Origin, ensureResponse, parse}
import io.scalaland.chimney.dsl.*
import morbid.MorbidError.*
import morbid.accounts.{AccountManager, catalogConflict, codeProblem, domainProblem, isValidEmail, nameProblem, userConflict, validateName}
import morbid.commands.*
import morbid.config.MorbidConfig
import morbid.domain.*
import morbid.domain.raw.*
import morbid.domain.requests.*
import morbid.domain.token.{SingleAppToken, SingleAppUser, Token}
import morbid.gip.*
import morbid.legacy.{CreateLegacyUserRequest, LegacyMorbid, LegacyUser}
import morbid.passwords.PasswordGenerator
import morbid.pins.PinManager
import morbid.protocol.{given, *}
import morbid.proto.*
import morbid.repo.Repo
import morbid.secure.{AppRoute, OnlyRoot, appRoute, role}
import morbid.tokens.*
import morbid.types.*
import morbid.utils.*
import org.apache.commons.lang3.RandomStringUtils
import com.google.firebase.auth.{AuthErrorCode, FirebaseAuthException}
import zio.*
import zio.http.*
import zio.http.Cookie.SameSite
import zio.http.Middleware.{CorsConfig, cors}
import zio.http.codec.PathCodec.string
import zio.json.*

import java.time.LocalDateTime
import scala.util.{Failure, Random, Success}

object cookies {

  val auth = Cookie.Response(
    name       = morbid.MorbidCookies.Auth,
    content    = "true",
    maxAge     = Some(1.days),
    isHttpOnly = false,
    sameSite   = Some(SameSite.Lax),
    path       = Some(Path("/"))
  )

  val token = Cookie.Response(
    name       = morbid.MorbidCookies.Token,
    content    = "",
    maxAge     = Some(1.days),
    isHttpOnly = true,
    sameSite   = Some(SameSite.Lax),
    path       = Some(Path("/"))
  )

  val original = Cookie.Response(
    name       = morbid.MorbidCookies.OriginalToken,
    content    = "",
    maxAge     = Some(1.days),
    isHttpOnly = true,
    sameSite   = Some(SameSite.Lax),
    path       = Some(Path("/"))
  )

  private val clearedOriginal = original.copy(maxAge = Some(0.seconds))

  extension (r: Response) {
    def loggedIn(tk: String)        : Response = r.addCookie(auth).addCookie(token.copy(content = tk))
    def stashOriginal(tk: String)   : Response = r.addCookie(original.copy(content = tk))
    def clearOriginal               : Response = r.addCookie(clearedOriginal)
    def logOff                      : Response = r.addCookie(auth.copy(maxAge = Some(0.seconds))).addCookie(token.copy(maxAge = Some(0.seconds))).addCookie(clearedOriginal)
  }
}

object router {

  import cookies.*
  import guara.utils.get
  import roles.{*, given}

  private val corsConfig = CorsConfig()
  private val GroupAll   = GroupCode.of("all")
  private given Origin   = Origin.of("MorbidServer")

  object MorbidRouter {
    val layer = ZLayer.fromFunction(MorbidRouter.apply _)
  }

  case class LoginSuccess(email: String, admin: Boolean)

  case class MorbidRouter(
    repo       : Repo,
    accounts   : AccountManager,
    cfg        : MorbidConfig,
    identities : Identities,
    pins       : PinManager,
    passGen    : PasswordGenerator,
    tokens     : TokenGenerator,
    legacy     : LegacyMorbid,
  ) extends Router {

    private def protect(r: AppRoute)(app: String, request: Request): Task[Response] = {
      ensureResponse(appRoute(ApplicationCode.of(app), tokenFrom)(r)(request)).toTask
    }

    private def forbidden(cause: Throwable) = GuaraError.of(Forbidden, Status.Forbidden, s"Error verifying token")(cause)

    private def ensureMagic(magic: Magic) = {
      ZIO.when(!cfg.magic.isValid(magic)) {
        ZIO.logWarning("bad magic") *> errors.badMagic
      }
    }

    private def testServiceToken(request: Request) = {

      def test(value: String) = {
        for
          _ <- ZIO.when(cfg.service.token != value) { errors.notAuthorized("Bad Authorization") }
        yield ()
      }

      (request.headers.get(morbid.MorbidHeaders.ServiceToken), request.cookie(morbid.MorbidCookies.ServiceToken)) match
        case (None, None)      => errors.notAuthorized("Authorization cookie or header is missing")
        case (Some(header), _) => test(header)
        case (_, Some(cookie)) => test(cookie.content)
    }

    private def rawTokenFrom(request: Request): Option[String] = {
      request.headers.get(morbid.MorbidHeaders.Token).orElse(request.cookie(morbid.MorbidCookies.Token).map(_.content))
    }

    private def tokenFrom(request: Request): Task[Token] = {
      rawTokenFrom(request) match
        case None      => errors.notAuthorized("Authorization cookie or header is missing")
        case Some(raw) => tokens.verify(raw).mapError(forbidden)
    }

    private def applicationDetailsGiven(request: Request): Task[Response] = ensureResponse {
      for {
        tk   <- tokenFrom(request)
        apps <- repo.exec(FindApplications(tk.user.details.accountCode))
      } yield Response.json(apps.toJson)
    }.toTask

    private def applicationGiven(app: String, request: Request): Task[Response] = {
      for {
        tk     <- tokenFrom(request)
        result <- repo.exec(FindApplication(tk.user.details.accountCode, ApplicationCode.of(app)))
      } yield result match
        case None              => Response.notFound
        case Some(application) => Response.json(application.toJson)
    }

    private def ensureValid(problems: Option[String]*): Task[Unit] = ZIO.whenDiscard(problems.exists(_.isDefined)) {
      GuaraError.fail(BadRequest, Status.BadRequest, problems.flatten.mkString(InvalidField.Separator))
    }

    private def createApplication(request: Request): Task[Response] = ensureResponse {
      for
        tk      <- tokenFrom(request)
        _       <- requireRootAccount(request)
        req     <- request.body.parse[CreateApplicationRequest]().mapError(e => ReturnResponseError(Response.badRequest(e.getMessage)))
        _       <- ZIO.logInfo(s"Creating application '${req.code}' - name: '${req.name}' || Requested by: ${tk.user.details.email}")
        _       <- ensureValid(codeProblem(ApplicationCode.value(req.code), 16, isNew = true), nameProblem(ApplicationName.value(req.name), 256))
        created <- repo.exec(CreateApplication(req.code, req.name)).mapError(catalogConflict)
      yield Response.json(created.toJson)
    }.toTask

    private def updateApplication(request: Request): Task[Response] = ensureResponse {
      for
        tk      <- tokenFrom(request)
        _       <- requireRootAccount(request)
        req     <- request.body.parse[UpdateApplicationRequest]().mapError(e => ReturnResponseError(Response.badRequest(e.getMessage)))
        _       <- ZIO.logInfo(s"Updating application '${req.id}' - name: '${req.name}', active: ${req.active} || Requested by: ${tk.user.details.email}")
        _       <- ensureValid(nameProblem(ApplicationName.value(req.name), 256))
        updated <- repo.exec(UpdateApplication(req.id, req.name, req.active)).mapError(catalogConflict)
      yield Response.json(updated.toJson)
    }.toTask

    // Public: pricing/signup pages need to fetch the plan catalog before the user is authenticated.
    private def plansByApp(app: String, request: Request): Task[Response] = {
      for
        plans <- repo.exec(FindPlansForApp(ApplicationCode.of(app)))
      yield Response.json(plans.toJson)
    }

    private def plansByAccountInApp(request: Request): Task[Response] = ensureResponse {
      for
        tk    <- tokenFrom(request)
        req   <- request.body.parse[GetAccountPlansRequest]().mapError(errors.badRequest(s"Error parsing GetAccountPlansRequest"))
        acc   =  if tk.isRoot then req.account else tk.user.details.account
        plans <- repo.exec(FindPlansForAccountInApp(acc, req.application))
      yield Response.json(plans.toJson)
    }.toTask

    private def loginProvider(request: Request): Task[Response] = {

      def encode(provider: Option[RawIdentityProvider]): String = {
        provider match
          case None                                                                     => s"""{"type": "up"}"""
          case Some(RawIdentityProvider(_, _, _, _, _, _, ProviderKind.UP  , _, _))     => s"""{"type": "up"}"""
          case Some(RawIdentityProvider(_, _, _, _, _, _, ProviderKind.SAML, id, name)) => s"""{"type": "saml", "id": "$id", "name": "$name"}"""
      }

      ensureResponse {
        for {
          req      <- request.body.parse[GetLoginMode]()
          provider <- identities.providerGiven(req.email, req.tenant)
        } yield Response.json(encode(provider))
      }.toTask
    }

    private def loginProviderForAccount(request: Request): Task[Response] = {
      def build(tk: Token, now: LocalDateTime, domain: Domain): RawIdentityProvider = {
        RawIdentityProvider(
          id      = ProviderId.of(0),
          created = now,
          deleted = None,
          account = tk.user.details.account,
          active  = true,
          domain  = domain,
          kind    = ProviderKind.UP,
          code    = ProviderCode.of(""),
          name    = ProviderName.of(""),
        )
      }

      for {
        token  <- tokenFrom(request)
        maybe  <- identities.providerGiven(token.user.details.account)
        domain <- token.user.details.email.domainName.orFail("Error extracting domain from user email")
        now    <- Clock.localDateTime
      } yield maybe match
        case None           => Response.json(build(token, now, domain).toJson)
        case Some(provider) => Response.json(provider.toJson)
    }

    private def loginResponse(token: Token, encoded: String) = {
      Response.json(token.toJson).loggedIn(encoded)
    }

    private def login(request: Request): Task[Response] = {

      def ensureUser(identity: CloudIdentity)(maybeUser: Option[RawUser]): Task[RawUser] = {
        maybeUser match
          case Some(user) => ZIO.succeed(user)
          case None       => accounts.provisionSSO(identity)
      }

      ensureResponse {
        for
          vgt       <- request.body.parse[VerifyGoogleTokenRequest]() .mapError(errors.badRequest("Error parsing VerifyGoogleTokenRequest"))
          identity  <- identities.verify(vgt)                         .mapError(GuaraError.of(FirebaseError, s"Error verifying firebase token '${vgt.token}'"))
          fn        =  ensureUser(identity)
          (tk, enc) <- tokenGiven(identity.email) { fn }
        yield loginResponse(tk, enc).clearOriginal
      }.toTask
    }

    private def provision(request: Request): Task[Response] = {

      def ensureIdentifierAvailable(id: AccountIdentifier) = {
        for
          maybe <- repo.exec(FindAccountByIdentifier(id)).mapError(GuaraError.of("Error checking existing identifier"))
          _     <- ZIO.foreach(maybe) { _ => ZIO.logWarning(s"Account '$id' already exists") *> errors.identifierTaken(id) }
        yield ()
      }

      ensureResponse {
        for
          _         <- ZIO.logInfo("Provisioning account")
          req       <- request.body.parse[ProvisionRequest]().mapError(GuaraError.of("bad request"))
          _         <- ensureMagic(req.magic)
          _         <- ZIO.foreach(req.identifier) { ensureIdentifierAvailable }
          maybeUser <- repo.exec(FindUserByEmail(req.email)).mapError(GuaraError.of(UsersError, "Error checking existing user"))
          _         <- ZIO.foreach(maybeUser) { _ => ZIO.logWarning(s"User '${req.email}' already exists") *> errors.emailTaken(req.email) }
          user      <- accounts.provision(req).mapError {
                         case errors.IdentifierTakenException(id, _) => errors.identifierTakenError(id)
                         case errors.EmailTakenException(email, _)   => errors.emailTakenError(email)
                         case other                                  => GuaraError.of("Error provisioning account")(other)
                       }
          token     <- tokens.asToken(user)   .mapError(GuaraError.of("Error minting the token"))
          encoded   <- tokens.encode(token)   .mapError(GuaraError.of("Error encoding the token"))
          _         <- ZIO.logInfo(s"Account '${req.email}' provisioned")
        yield loginResponse(token, encoded).clearOriginal
      }.toTask
    }

    private def findAccountByIdentifier(request: Request): Task[Response] = {
      ensureResponse {
        for
          req     <- request.body.parse[FindAccountByIdentifierRequest]().mapError(errors.badRequest("Error parsing FindAccountByIdentifierRequest"))
          _       <- ensureMagic(req.magic)
          account <- repo.exec(FindAccountByIdentifier(req.identifier)).mapError(GuaraError.of(AccountNotFound, "Error looking up account by identifier"))
        yield Response.json(account.toJson)
      }.toTask
    }

    private def emitToken(request: Request) = {

      def ensureUser(email: Email)(maybe: Option[RawUser]) = {
        val tuple = for
          user <- maybe
          kind <- user.details.kind
        yield (user, kind)

        tuple match
          case Some(user, UserKind.SA) => ZIO.succeed(user)
          case Some(_, _ )             => GuaraError.fail(UserNotFound, s"Can't find service account: $email")
          case None                    => GuaraError.fail(UserNotFound, s"Can't find user: $email")
      }

      ensureResponse {
        for
          owner    <- tokenFrom(request)
          req      <- request.body.parse[EmitToken]().mapError(errors.badRequest("Error parsing request"))
          _        <- ensureMagic(req.magic)
          (_, enc) <- tokenGiven(req.email, req.days.getOrElse(365), Some(owner)) { ensureUser(req.email) }
          _        <- ZIO.logWarning(s"Service Account Token '${req.email}' created by '${owner.user.details.email}'")
        yield Response.text(enc)
      }.toTask
    }

    private def swapToken(request: Request) = ensureResponse {
      for
        req     <- request.body.parse[SwapTokenRequest]().mapError(errors.badRequest(s"Error parsing swap request"))
        _       <- ensureMagic(req.magic)
        _       <- ZIO.logInfo(s"Swap token request received")
        mlUser  <- legacy.userByToken(req.token).mapError(     GuaraError.of(LegacyUserNotFound, s"Error looking up legacy user by token"))
        user    <- ZIO.fromOption(mlUser)       .mapError(_ => GuaraError.of(LegacyUserNotFound, "Legacy user not found for the given token"))
        _       <- ZIO.logInfo(s"Legacy user found: ${user.email}")
        result  <- tokenGiven(user.email) { maybe => ZIO.fromOption(maybe).mapError(_ => GuaraError.of(UserNotFound, s"User '${user.email}' not found in morbid")) }
        _       <- ZIO.logInfo(s"Token swapped for user '${user.email}'")
      yield Response.text(result._2)
    }.toTask

    private def tokenGiven(email: Email, days: Int = 1, owner: Option[Token] = None)(ensureUser: Option[RawUser] => Task[RawUser]): Task[(Token, String)] = {
      for
        maybeUser <- repo.exec(FindUserByEmail(email)).mapError(GuaraError.of(UserNotFound, s"Error locating user '$email'"))
        user      <- ensureUser(maybeUser)            .mapError(GuaraError.of(UsersError, s"Error ensuring user '$email'"))
        token     <- tokens.asToken(user, days)       .mapError(GuaraError.of(TokenError, s"Error creating token '$email'"))
        result    =  token.copy(impersonatedBy = owner.map(_.user.details))
        encoded   <- tokens.encode(result)            .mapError(GuaraError.of(TokenError, s"Error encoding token '$email'"))
      yield (result, encoded)
    }

    private def loginViaEmailLink(app: String, request: Request): Task[Response] = {
      ensureResponse {
        for {
          req       <- request.body.parse[LoginViaEmailLinkRequest]()
          maybeUser <- repo.exec(FindUserByEmail(req.email))
          _         <- ZIO.fromOption(maybeUser)                         .mapError(_   => GuaraError.of(UserNotFound, s"Can't find user '${req.email}'"))
          link      <- identities.signInWithEmailLink(req.email, req.url).mapError(       GuaraError.of(FirebaseError, s"Error generating login link for '${req.email}'"))
        } yield Response.json(LoginViaEmailLinkResponse(link).toJson)
      }.toTask
    }

    private def logoff(request: Request): Task[Response] = {

      def plainLogoff = ZIO.succeed(Response.json(LogoffResponse(restored = false).toJson).logOff)

      def restore(raw: String): Task[Response] = {
        tokens.verify(raw).foldZIO(
          failure = err => ZIO.logWarning(s"Stashed impersonator token is invalid: ${err.getMessage}") *> plainLogoff,
          success = impersonator =>
            ZIO.logInfo(s"Restoring session for '${impersonator.user.details.email}' after impersonation logout") *>
              ZIO.succeed(Response.json(LogoffResponse(restored = true).toJson).loggedIn(raw).clearOriginal)
        )
      }

      request.cookie(morbid.MorbidCookies.OriginalToken).map(_.content).filter(_.nonEmpty) match
        case Some(raw) => restore(raw)
        case None      => plainLogoff
    }

    private def userBy(request: Request): Task[Response] = {

      val email = request.url.queryParams.get("email").map(Email.of)
      val id    = request.url.queryParams.get("id").map(_.toLong).map(UserId.of)

      def get(cmd: Command[Option[RawUser]]) = {
        for
          user <- repo.exec(cmd).mapError(GuaraError.of(UsersError, s"Error searching for user (id:${id.getOrElse("_")}, email:${email.getOrElse("_")})"))
        yield user match
          case Some(usr) => Response.json(usr.toJson)
          case None      => Response.notFound
      }

      (email, id) match
        case ( None, Some(id)    ) => get(FindUserById(id))
        case ( Some(email), None ) => get(FindUserByEmail(email))
        case ( Some(_), Some(_)  ) => ZIO.succeed(Response.badRequest("Please provider an ID or EMAIL. Not both"))
        case ( None, None        ) => ZIO.succeed(Response.badRequest("Please provider an ID or EMAIL"))
    }

    private def storeGroup: AppRoute = role("adm" or "group_adm") { request =>

      val token       = summon[SingleAppToken]
      val application = token.user.application.code

      def build(req: StoreGroupRequest, app: RawApplication, code: GroupCode, now: LocalDateTime) = {
        val group = RawGroup(
          id      = req.id.getOrElse(GroupId.of(0)),
          created = now,
          deleted = None,
          code    = code,
          name    = req.name
        )

        StoreGroup(
          account     = token.user.details.account,
          accountCode = token.user.details.accountCode,
          application = app,
          users       = req.users,
          roles       = req.roles,
          group       = group
        )
      }

      def ensureRoles(account: AccountCode, application: ApplicationCode, wanted: Seq[RoleCode]): Task[Unit] = {
        for
          known <- repo.exec(FindRoles(account, application)).map(_.map(_.code))
          _     <- ZIO.foreachDiscard(wanted.find(!known.contains(_))) { code => ZIO.fail(errors.roleNotFoundError(code)) }
        yield ()
      }

      def uniqueCode: Task[GroupCode] = ZIO.attempt(GroupCode.of(Random.alphanumeric.take(16).mkString("")))

      for
        now     <- Clock.localDateTime
        req     <- request.body.parse[StoreGroupRequest]().mapError(errors.badRequest("Error parsing StoreGroupRequest"))
        app     <- repo.exec(FindApplication(token.user.details.accountCode, application)).orFail(ApplicationNotFound, s"Can't find application '${application}'")
        code    <- req.code.map(ZIO.succeed).getOrElse(uniqueCode)
        _       <- ZIO.logInfo(s"Storing group '${req.name} (${req.id}/$code)' with '${req.users.length}' users, '${req.roles.length}' roles, app '${app.details.code}', account '${token.user.details.account}', tenant '${token.user.details.tenant}'")
        _       <- ZIO.foreach(req.roles) { code => ZIO.logInfo(s"role: $code") }
        _       <- ZIO.foreach(req.users) { code => ZIO.logInfo(s"user: $code") }
        _       <- ensureValid(codeProblem(GroupCode.value(code), 16, isNew = req.id.isEmpty), nameProblem(GroupName.value(req.name), 64))
        _       <- ZIO.when(req.id.isEmpty && req.roles.nonEmpty) { ensureRoles(token.user.details.accountCode, application, req.roles) }
        create  =  build(req, app, code, now)
        created <- repo.exec(create).mapError(catalogConflict)
      yield Response.json(created.toJson)
    }

    private def storeUserCommon(
      request             : Request,
      getAccount          : ()         => Task[RawAccount],
      getApplication      : ()         => Task[RawApplicationDetails],
      validateSameAccount : LegacyUser => Task[Unit],
      validateUpdate      : StoreUserRequest => Task[Unit] = _ => ZIO.unit
    ): Task[Response] = {

      def buildRequest(req: StoreUserRequest, account: RawAccount, code: String) =
        req
          .into[StoreUser]
          .withFieldConst(_.id     , req.id.getOrElse(UserId.of(0)))
          .withFieldConst(_.account, account)
          .withFieldConst(_.code   , UserCode.of(code))
          .withFieldConst(_.update , req.update)
          .transform

      def whenNewUser(acc: RawAccount, user: RawUserEntry, application: RawApplicationDetails) = {
        def link(groupsByApp: Map[ApplicationCode, Seq[RawGroup]], user: RawUserEntry): Task[Unit] = {
          def linkTo(group: RawGroup): Task[Unit] = {
            repo.exec {
              LinkUsersToGroup(
                application = application.id,
                group       = group.id,
                users       = Seq(user.id)
              )
            }
          }

          groupsByApp.get(application.code) match {
            case Some(Seq(group)) if group.code == GroupAll => linkTo(group)
            case _                                          => GuaraError.fail(GroupNotFound, Status.NotFound, s"Can't find group '${GroupAll}' for application '${application.code}'")
          }
        }

        for
          groups <- repo.exec(FindGroups(acc.code, Seq(application.code), Seq(GroupAll)))
          _      <- link(groups, user).mapError(GuaraError.of(GroupError, "Error adding user to group ALL"))
        yield ()
      }

      // E-mail já no Firebase (usuário deletado ou órfão da importação): reaproveita o UID
      def createOrGetIdentity(email: Email, acc: RawAccount, pass: Password) = {
        identities.createUser(email, acc.tenantCode, pass)
          .catchSome { case e: FirebaseAuthException if e.getAuthErrorCode == AuthErrorCode.EMAIL_ALREADY_EXISTS =>
            ZIO.logWarning(s"Identity '$email' already exists, reusing it") *> identities.getUserByEmail(email, acc.tenantCode)
          }
          .mapError(GuaraError.of(FirebaseError, "Error storing user identity"))
      }

      def existingInAccount(req: StoreUserRequest, acc: RawAccount): Task[Option[RawUserEntry]] = {
        for
          found        <- repo.exec(FindUserEntriesByEmail(req.email.toLowerCase))
          (same, other) = found.partition(_.account == acc.id)
          _            <- ZIO.when(other.nonEmpty) { GuaraError.fail(EmailTaken, Status.Conflict, s"User '${req.email}' already exists in another account") }
        yield same.headOption
      }

      // O e-mail não muda na edição: ele identifica o usuário no Firebase e no legado, que não tem como alterá-lo
      def ensureEditable(req: StoreUserRequest, acc: RawAccount): Task[Unit] = {
        for
          id   <- ZIO.fromOption(req.id).mapError(GuaraError.of(BadRequest, Status.BadRequest, "Missing parameter 'id'"))
          user <- repo.exec(FindUserEntryById(id)).map(_.filter(u => u.account == acc.id && u.deleted.isEmpty)).orNotFound(UserNotFound, s"Can't find user '$id' on account '${acc.id}'")
          _    <- ZIO.unless(user.email.toLowerCase == req.email.toLowerCase) { ZIO.fail(errors.emailNotEditableError(user.email)) }
          _    <- validateUpdate(req)
        yield ()
      }

      def alreadyExists(req: StoreUserRequest) = GuaraError.fail(UserAlreadyExists, Status.Conflict, s"User '${req.email}' already exists")

      // Deletado: grupos continuam os de antes da remoção (vínculos não são apagados), por isso não religa ao ALL
      def restore(req: StoreUserRequest, acc: RawAccount, user: RawUserEntry, pass: Password) = {
        for
          fbUser <- createOrGetIdentity(req.email, acc, pass)
          code    = UserCode.of(fbUser.id)
          _      <- ZIO.logInfo(s"Restoring user ${user.id} - ${user.email} || Account ${acc.id} || code ${user.code} -> $code")
          _      <- repo.exec(ReactivateUser(user.id, code)).mapError(GuaraError.of(UsersError, s"Error reactivating user '${user.email}'"))
        yield Response.json(user.copy(deleted = None, active = true, code = code).toJson)
      }

      def handleFirebaseUser(req: StoreUserRequest, acc: RawAccount, pass: Password) = {
        (req.id, req.update) match
          case (Some(_), false) => createOrGetIdentity(req.email, acc, pass)
          case (Some(_), true)  => createOrGetIdentity(req.email, acc, pass) // edição também conserta órfão
          case (None   , _)     => GuaraError.fail(BadRequest, Status.BadRequest, s"User id not provided")
      }

      def handleLegacyMorbid(req: StoreUserRequest, account: RawAccount) = {
        def createWithoutId = legacy.createUser(CreateLegacyUserRequest(account.id, "Provisioned by morbid", req.email, "user")).map(a => req.copy(Some(a.id)))
        def createWithEmail = {
          for
            maybe <- legacy.userByEmail(req.email)
            usr   <- maybe match
              case None       => createWithoutId
              case Some(user) => validateSameAccount(user).as(req.copy(id = Some(user.id)))
          yield usr
        }

        for
          acc <- (req.update, req.id) match
            case (false, _)        => createWithEmail
            case (true , Some(id)) => ZIO.succeed(req)
            case (true , None)     => GuaraError.fail(BadRequest, Status.BadRequest, "Missing parameter 'id'")
        yield acc
      }

      def storeError(store: StoreUser)(err: Throwable) = userConflict(store.id, store.email)(err) match
        case conflict: ReturnUnifiedError => conflict
        case other                        => GuaraError.of(UsersError, s"Error storing user '${store.email}'")(other)

      def create(req: StoreUserRequest, acc: RawAccount, app: RawApplicationDetails, pass: Password) = {
        for
          legacy <- handleLegacyMorbid(req, acc)
          fbUser <- handleFirebaseUser(legacy, acc, pass)
          store  = buildRequest(legacy, acc, fbUser.id).copy(email = req.email.toLowerCase)
          _      <- ZIO.logInfo(s"Storing user ${store.id} - ${store.email} || Account ${store.account.id} || Tenant ${store.account.tenantCode} || Update: ${store.update}")
          user   <- repo.exec(store).mapError(storeError(store))
          _      <- ZIO.logInfo(s"User ${user.id} - ${user.email} stored")
          _      <- ZIO.when(req.id.isEmpty && !req.update) { whenNewUser(acc, user, app) }
        yield Response.json(user.toJson)
      }

      for
        req      <- request.body.parse[StoreUserRequest]().mapError(errors.badRequest("Error parsing StoreUserRequest"))
        _        <- ZIO.when(!req.update && !isValidEmail(req.email)) { GuaraError.fail(BadRequest, Status.BadRequest, InvalidField.Email) }
        acc      <- getAccount()
        app      <- getApplication()
        pass     = Password.of(RandomStringUtils.secure().nextAlphanumeric(10))
        _        <- ZIO.when(req.update) { ensureEditable(req, acc) }
        existing <- if req.update then ZIO.none else existingInAccount(req, acc)
        response <- existing match
          case Some(user) if user.deleted.isDefined => restore(req, acc, user, pass)
          case Some(_)                              => alreadyExists(req) // órfão é consertado pela edição
          case None                                 => create(req, acc, app, pass)
      yield response
    }

    private def storeUser: AppRoute = role("adm" or "user_adm") { request =>
      val token = summon[SingleAppToken]
      val code  = summon[ApplicationCode]
      storeUserCommon(
        request,
        ()   => repo.exec(FindAccountByCode(token.user.details.accountCode)).orFail(AccountNotFound, s"Can't find account '${token.user.details.accountCode}'"),
        ()   => repo.exec(FindApplicationDetails(code)).orFail(ApplicationNotFound, s"Can't find application '$code'"),
        user => ZIO.whenDiscard(user.account.id != token.user.details.account) { GuaraError.fail(EmailTaken, Status.Conflict, s"User '${user.email}' already exists in another account || requested by: ${token.user.details.email}") }
      )
    }

    private def removeUserCommon(account: AccountId, code: UserCode) = {
      for
        _ <- repo.exec(RemoveUser(account, code))
      yield ()
    }

    private def removeUser: AppRoute = role("adm" or "user_adm") { request =>

      val token   = summon[SingleAppToken]
      val account = token.user.details.account

      for
        req <- request.body.parse[RemoveUserRequest]().mapError(errors.badRequest("Error parsing RemoveUserRequest"))
        _   <- ZIO.logWarning(s"Removing user '${req.code}'")
        _   <- removeUserCommon(account, req.code)
      yield Response.ok
    }

    private def removeGroup: AppRoute = role("adm" or "group_adm") { request =>

      val token       = summon[SingleAppToken]
      val account     = token.user.details.account
      val application = token.user.application.id

      for
        req    <- request.body.parse[RemoveGroupRequest]().mapError(errors.badRequest("Error parsing RemoveGroupRequest"))
        _      <- ZIO.logWarning(s"Removing group '${req.code}'")
        result <- repo.exec(RemoveGroup(account, application, req.code))
      yield Response.json(result.toJson)
    }

    private def usersGiven: AppRoute = role("adm" or "user_adm") { request =>
      val token       = summon[SingleAppToken]
      val application = token.user.application.code
      usersGiven(request, application, None)
    }

    private def validateUserPin(request: Request): Task[Response] = ensureResponse {

      def res(status: Status, text: String) = Response(status = status, body = Body.fromString(text))

      for {
        req   <- request.body.parse[ValidateUserPin]()
        token <- tokenFrom(request)
        uid   =  token.impersonatedBy.map(_.id).getOrElse(token.user.details.id)
        valid <- pins.validate(uid, req.pin)
      } yield if(valid) res(Status.Ok, "true") else res(Status.Forbidden, "false")
    }.toTask

    private def verify(request: Request): Task[Response] = ensureResponse {
      for {
        req   <- request.body.parse[VerifyMorbidTokenRequest]().mapError(forbidden)
        token <- tokens.verify(req.token)                      .mapError(forbidden)
      } yield Response.json(token.toJson)
    }.toTask

    private def impersonate(request: Request): Task[Response] = ensureResponse {
      for
        impersonator    <- tokenFrom(request)
        impersonatorRaw <- ZIO.fromOption(rawTokenFrom(request)).mapError(GuaraError.of(Unauthorized, Status.Unauthorized, "Missing impersonator token"))
        req             <- request.body.parse[ImpersonationRequest]()
        _               <- ensureMagic(req.magic)
        user            <- repo.exec(FindUserByEmail(req.email))
        token           <- user match {
                             case Some(usr) => tokens.asToken(usr)
                             case None      => errors.userNotFound(s"user ${req.email} not found")
                           }
        _               <- ZIO.logInfo(s"User '${token.user.details.email}' impersonated by ${impersonator.user.details.email}")
        impersonated    =  token.copy(impersonatedBy = Some(impersonator.user.details))
        encoded         <- tokens.encode(impersonated)
      yield loginResponse(impersonated, encoded).stashOriginal(impersonatorRaw)
    }.toTask

    private def usersGiven(request: Request, application: ApplicationCode, group: Option[GroupCode] = None): Task[Response] = ensureResponse {
      for {
        tk  <- tokenFrom(request)
        seq <- repo.exec(FindUsersInGroup(tk.user.details.accountCode, application, group))
      } yield Response.json(seq.toJson)
    }.toTask

    private def groupUsers(app: String, group: String, request: Request): Task[Response] = usersGiven(request, ApplicationCode.of(app), Some(GroupCode.of(group)))

    private def groupsByUser(app: String, request: Request): Task[Response] = ensureResponse {
      for {
        tk  <- tokenFrom(request)
        req <- request.body.parse[GetUserGroupsRequest]().mapError(errors.badRequest("Error parsing request GetUserGroupsRequest"))
        seq <- repo.exec(FindGroupsByUser(tk.user.details.accountCode, ApplicationCode.of(app), req.user))
      } yield Response.json(seq.toJson)
    }.toTask

    private def setUserGroups(app: String, request: Request): Task[Response] = ensureResponse {
      for
        tk  <- tokenFrom(request)
        req <- request.body.parse[SetUserGroupsRequest]().mapError(errors.badRequest("Error parsing request SetUserGroupsRequest"))
        ok  <- repo.exec(SetUserGroups(tk.user.details.accountCode, ApplicationCode.of(app), req.user, req.groups))
      yield Response.json(ok.toJson)
    }.toTask

    private def groupsGiven(app: String, request: Request): Task[Response] = ensureResponse {
      val appCode = ApplicationCode.of(app)
      for {
        tk     <- tokenFrom(request)
        filter =  request.url.queryParams.getAll("code").map(GroupCode.of)
        map    <- repo.exec(FindGroups(tk.user.details.accountCode, Seq(appCode), filter))
      } yield map.get(appCode) match
        case Some(groups) => Response.json(groups.toJson)
        case None         => Response.notFound(s"Can't find groups for '$app'")
    }.toTask

    private def rolesGiven(app: String, request: Request): Task[Response] = ensureResponse {
      for {
        tk  <- tokenFrom(request)
        seq <- repo.exec(FindRoles(tk.user.details.accountCode, ApplicationCode.of(app)))
      } yield Response.json(seq.toJson)
    }.toTask

    private def sameUserOr[T <: HasEmail, R](role: Role)(fn: (SingleAppUser, T) => Task[R])(request: Request)(using token: SingleAppToken)(using JsonDecoder[T], JsonEncoder[R]): Task[Response] = (ensureResponse {

      def ifAdmLoadUserSameAccount(token: SingleAppToken, req: T): Task[SingleAppUser] = {

        val application = token.user.application.code
        val isAdm       = role.isSatisfiedBy(token)

        for
          _           <- ZIO.when( !isAdm ) { errors.notAuthorized("not admin") }
          maybe       <- repo.exec(FindUserByEmail(req.email))
          user        <- ZIO.fromOption(maybe)                     .mapError(GuaraError.of(UserNotFound, Status.NotFound    , s"Can't find user '${req.email}'"))
          narrowed    <- ZIO.fromOption(user.narrowTo(application)).mapError(GuaraError.of(Unauthorized, Status.Unauthorized, s"User '${req.email}' has no access to application '${application}'"))
          sameAccount = token.user.details.account == user.details.account
          _           <- ZIO.when( !sameAccount ) { errors.notAuthorized("other account") }
        yield narrowed
      }

      for {
        req    <- request.body.parse[T]()
        me     =  token.user.details.email == req.email
        user   <- if (me) ZIO.succeed(token.user) else ifAdmLoadUserSameAccount(token, req)
        result <- fn(user, req)
      } yield Response.json(result.toJson)
    }).toTask

    private def setUserPin: AppRoute = sameUserOr[SetUserPin, Boolean]("adm" or "user_adm") { (user, req) =>
      for {
        _ <- ZIO.logInfo(s"Setting pin for '${user.details.email}'")
        _ <- pins.set(user.details.id, req.pin)
      } yield true
    }

    private def changePassword: AppRoute = sameUserOr[ChangePasswordRequest, Boolean]("adm" or "user_adm") { (user, req) =>
      val email = user.details.email
      for
        _ <- ZIO.logInfo(s"Changing password for '$email'")
        _ <- ZIO.when(!req.password.isValid) { GuaraError.fail(Forbidden, Status.Forbidden, s"Password for user '$email' is not valid") }
        _ <- identities.changePassword(email, req.password)
      yield true
    }

    private def passwordResetLink: AppRoute = sameUserOr[RequestPasswordRequestLink, PasswordResetLink]("adm" or "user_adm") { (user, req) =>
      for
        _    <- ZIO.logInfo(s"Generating password reset link for '${req.email}'")
        link <- identities.passwordResetLink(req.email).map(PasswordResetLink.apply)
      yield link
    }

    private def setUserPinToBeRemoved(request: Request)(using application: ApplicationCode): Task[Response] = (ensureResponse {

      def changeMyPin(token: Token): Task[UserId] = ZIO.succeed(token.user.details.id)

      def changeSomebodyElse(token: Token, req: SetUserPin): Task[UserId] = {

        val isAdm = ("adm" or "user_adm").isSatisfiedBy(token)

        for
          _           <- ZIO.when( !isAdm ) { errors.notAuthorized("not admin") }
          maybe       <- repo.exec(FindUserByEmail(req.email))
          user        <- ZIO.fromOption(maybe).mapError(GuaraError.of(UserNotFound, Status.NotFound, s"Can't find user '${req.email}'"))
          sameAccount = token.user.details.account == user.details.account
          _           <- ZIO.when( !sameAccount ) { errors.notAuthorized("other account") }
        yield user.details.id
      }

      for {
        req   <- request.body.parse[SetUserPin]()
        token <- tokenFrom(request)
        me    =  token.user.details.email == req.email
        id    <- if (me) changeMyPin(token) else changeSomebodyElse(token, req)
        _     <- pins.set(id, req.pin)
      } yield Response.json(true.toJson)
    }).toTask

    private def passwordResetLinkToBeRemoved(request: Request)(using application: ApplicationCode): Task[Response] = (ensureResponse {

      def changeMyPassword(token: Token, req: RequestPasswordRequestLink): Task[Email] = ZIO.succeed(token.user.details.email)

      def changeSomebodyElse(token: Token, req: RequestPasswordRequestLink): Task[Email] = {

        val isAdm = ("adm" or "user_adm").isSatisfiedBy(token)

        for
          _           <- ZIO.when( !isAdm ) { errors.notAuthorized("not admin") }
          maybe       <- repo.exec(FindUserByEmail(req.email))
          user        <- ZIO.fromOption(maybe).mapError(GuaraError.of(UserNotFound, Status.NotFound, s"Can't find user '${req.email}'"))
          sameAccount = token.user.details.account == user.details.account
          _           <- ZIO.when( !sameAccount ) { errors.notAuthorized("other account") }
        yield req.email
      }

      for
        token <- tokenFrom(request)
        req   <- request.body.parse[RequestPasswordRequestLink]().mapError(errors.badRequest("Error parsing RequestPasswordRequestLink"))
        me    =  token.user.details.email == req.email
        email <- if (me) changeMyPassword(token, req) else changeSomebodyElse(token, req)
        link  <- identities.passwordResetLink(email)
      yield Response.json(PasswordResetLink(link).toJson)

    }).toTask

    // Toda conta de cliente tem um 'adm' no app: sem o OnlyRoot, qualquer cliente criaria contas
    private def provisionAccount: AppRoute = role("adm", OnlyRoot) { request =>
      for
        req     <- request.body.parse[CreateAccount]().mapError(errors.badRequest("Error parsing CreateAccount"))
        _       <- accounts.create(req).tapErrorCause(cause => ZIO.logErrorCause("Error creating account", cause))
        created <- repo.exec(FindUserById(req.user))
      yield created match
        case None        => Response.internalServerError(s"Error provisioning account ${req.email}")
        case Some(value) => Response.json(value.toJson)
    }

    private def provisionUsers: AppRoute = role("adm") { request =>

      val appCode = summon[ApplicationCode]

      for
        form    <- request.body.asMultipartForm
        code    <- ZIO.fromOption(form.get("account")).mapError(GuaraError.of(BadRequest, Status.BadRequest, "No field called 'account'"))
        file    <- ZIO.fromOption(form.get("file"))   .mapError(GuaraError.of(BadRequest, Status.BadRequest, "No field called 'file'"))
        value   <- code.asText
        text    <- file.asText
        acc     <- repo.get(FindAccountByCode(AccountCode.of(value))) { s"Can't find account '$value'" }
        app     <- repo.get(FindApplicationDetails(appCode))          { s"Can't find application '$appCode' "}
        groups  <- repo.exec(FindGroups(account = acc.code, apps = Seq(appCode)))
        group   <- ZIO.fromOption(groups.get(appCode).flatMap(_.find(_.code == GroupCode.all))).mapError(GuaraError.of(GroupNotFound, s"Can't find group '${GroupCode.all}' in account '${acc.id}'"))
        entries <- accounts.parseCSV(acc, text)
        created =  entries.map(_._2).filter(_.isSuccess).map(_.get).map(_.id)
        _       <- repo.exec(LinkUsersToGroup(app.id, group.id, created))
      yield Response.json {
        entries.map {
          case (email, Success(user)) => (Email.value(email), s"[ok] ${user.id}")
          case (email, Failure(err))  => (Email.value(email), s"[err] ${err.getMessage}")
        }.toMap.toJson
      }
    }

    private def entitiesByValidate[R](validateToken: ValidateToken)(request: Request, command: Command[R])(using JsonCodec[R]) = ensureResponse {
      for
        _   <- validateToken(request)
        _   <- ZIO.logInfo(s"Executing 'EntitiesByValidate' | Requested by: Service | Command: ${command.getClass.toString}")
        res <- repo.exec(command)
      yield Response.json(res.toJson)
    }.toTask

    private def accountsByApp(validateToken: ValidateToken)(app: String, request: Request) = {
      entitiesByValidate(validateToken)(request, FindAccountsByApp(ApplicationCode.of(app)))
    }

    private def usersByApp(validateToken: ValidateToken)(app: String, request: Request) = {
      entitiesByValidate(validateToken)(request, FindUsersByApp(ApplicationCode.of(app)))
    }

    private def managerGetUsers(app: String, acc: Long, request: Request) = {
      entitiesByValidate(requireRootAccount)(request, UsersByAccount(ApplicationCode.of(app), AccountId.of(acc)))
    }

    private def storeAccount(app: String, request: Request) = ensureResponse {

      given ApplicationCode = ApplicationCode.of(app)

      // O legado não altera contas
      def update(req: StoreAccountRequest): Task[RawAccount] = {
        for
          id  <- ZIO.fromOption(req.id).mapError(GuaraError.of(BadRequest, Status.BadRequest, "Missing parameter 'id'"))
          _   <- ZIO.foreach(validateName(req.name)) { GuaraError.fail(BadRequest, Status.BadRequest, _) }
          _   <- ZIO.when(id == RootAccount && !req.active) { ZIO.fail(errors.rootAccountError) }
          acc <- repo.exec(req.into[StoreAccount].withFieldConst(_.id, id).transform)
        yield acc
      }

      for
        tk  <- tokenFrom(request)
        _   <- requireRootAccount(request)
        req <- request.body.parse[StoreAccountRequest]().mapError(errors.badRequest("Error parsing StoreAccountRequest"))
        _   <- ZIO.logInfo(s"Store account ${req.id} - ${req.name} || Requested by: ${tk.user.details.email}")
        acc <- if req.update then update(req) else accounts.register(req)
      yield Response.json(acc.toJson)
    }.toTask

    private def removeAccount(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.when(AccountId.of(acc) == RootAccount) { ZIO.fail(errors.rootAccountError) }
        _  <- ZIO.logInfo(s"Delete account $acc || Requested by: ${tk.user.details.email}")
        _  <- repo.exec(RemoveAccount(AccountId.of(acc)))
      yield Response.json(true.toJson)
    }.toTask

    private def managerStoreUser(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk       <- tokenFrom(request)
        _        <- requireRootAccount(request)
        response <- storeUserCommon(
          request,
          ()   => repo.exec(FindAccountById(AccountId.of(acc))).orNotFound(AccountNotFound, s"Can't find account '$acc'"),
          ()   => repo.exec(FindApplicationDetails(ApplicationCode.of(app))).orNotFound(ApplicationNotFound, s"Can't find application '$app'"),
          user => ZIO.unit,
          req  => ZIO.whenDiscard(req.id.contains(tk.user.details.id) && !req.active) { ZIO.fail(errors.ownUserError) }
        )
      yield response
    }.toTask

    private def managerRemoveUser(app: String, acc: Long, code: String, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.when(UserCode.of(code) == tk.user.details.code) { ZIO.fail(errors.ownUserError) }
        _  <- ZIO.logInfo(s"Delete user $code || Requested by: ${tk.user.details.email}")
        _  <- removeUserCommon(AccountId.of(acc), UserCode.of(code))
      yield Response.json(true.toJson)
    }.toTask

    /** Usuário desta conta, para a conta raiz cuidar da senha e do PIN. As rotas de /password e /user/pin só aceitam a própria conta. */
    private def managedUser(acc: Long, email: Email): Task[(RawAccount, RawUserEntry)] = {
      for
        account <- repo.exec(FindAccountById(AccountId.of(acc))).orNotFound(AccountNotFound, s"Can't find account '$acc'")
        found   <- ZIO.foreach(Seq(email, email.toLowerCase).distinct) { eml => repo.exec(FindUserEntriesByEmail(eml)) }
        user    <- ZIO.succeed(found.flatten.find(u => u.account == account.id && u.deleted.isEmpty)).orNotFound(UserNotFound, s"Can't find user '$email' on account '$acc'")
      yield (account, user)
    }

    // Senha criada por aqui contornaria o SSO
    private def ensureNotSaml(email: Email): Task[Unit] = {
      identities.providerGiven(email, None).flatMap { provider =>
        ZIO.whenDiscard(provider.exists(_.kind == ProviderKind.SAML)) { GuaraError.fail(SamlUser, Status.Conflict, s"User '$email' signs in with SAML") }
      }
    }

    private def loginError(email: Email)(err: Throwable): Throwable = {

      val missing = Iterator.iterate(err)(_.getCause).takeWhile(_ != null).exists {
        case e: FirebaseAuthException => Set(AuthErrorCode.USER_NOT_FOUND, AuthErrorCode.EMAIL_NOT_FOUND).contains(e.getAuthErrorCode)
        case _                        => false
      }

      if missing then GuaraError.of(LoginNotFound, Status.NotFound  , s"User '$email' has no login in Firebase")(err)
      else            GuaraError.of(FirebaseError, Status.BadGateway, s"Error calling Firebase for user '$email'")(err)
    }

    private def managerPasswordResetLink(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk             <- tokenFrom(request)
        _              <- requireRootAccount(request)
        req            <- request.body.parse[RequestPasswordRequestLink]().mapError(errors.badRequest("Error parsing RequestPasswordRequestLink"))
        (account, usr) <- managedUser(acc, req.email)
        _              <- ensureNotSaml(usr.email)
        _              <- ZIO.logInfo(s"Password reset link for '${usr.email}' (account $acc) || Requested by: ${tk.user.details.email}")
        link           <- identities.passwordResetLink(usr.email, account.tenantCode).mapError(loginError(usr.email))
      yield Response.json(PasswordResetLink(link).toJson)
    }.toTask

    private def managerChangePassword(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk             <- tokenFrom(request)
        _              <- requireRootAccount(request)
        req            <- request.body.parse[ChangePasswordRequest]().mapError(errors.badRequest("Error parsing ChangePasswordRequest"))
        _              <- ZIO.unless(req.password.isValid) { GuaraError.fail(BadRequest, Status.BadRequest, InvalidField.Password) }
        (account, usr) <- managedUser(acc, req.email)
        _              <- ensureNotSaml(usr.email)
        _              <- ZIO.logInfo(s"Changing password for '${usr.email}' (account $acc) || Requested by: ${tk.user.details.email}")
        _              <- identities.changePassword(usr.email, req.password, account.tenantCode).mapError(loginError(usr.email))
      yield Response.json(true.toJson)
    }.toTask

    private def managerSetUserPin(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk       <- tokenFrom(request)
        _        <- requireRootAccount(request)
        req      <- request.body.parse[SetUserPin]().mapError(errors.badRequest("Error parsing SetUserPin"))
        _        <- ZIO.when(Pin.value(req.pin).trim.length < 4) { GuaraError.fail(BadRequest, Status.BadRequest, InvalidField.Pin) }
        (_, usr) <- managedUser(acc, req.email)
        _        <- ZIO.logInfo(s"Setting pin for '${usr.email}' (account $acc) || Requested by: ${tk.user.details.email}")
        _        <- pins.set(usr.id, req.pin)
      yield Response.json(true.toJson)
    }.toTask

    private def managerGetTenants(app: String, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindTenants())
      yield Response.json(rows.toJson)
    }.toTask

    private def managerStoreTenant(app: String, request: Request) = ensureResponse {
      for
        tk  <- tokenFrom(request)
        _   <- requireRootAccount(request)
        req <- request.body.parse[StoreTenantRequest]().mapError(errors.badRequest("Error parsing StoreTenantRequest"))
        _   <- ZIO.logInfo(s"Store tenant ${req.id}-${req.code} || Requested by: ${tk.user.details.email}")
        _   <- ensureValid(codeProblem(TenantCode.value(req.code), 64, isNew = req.id.isEmpty), nameProblem(TenantName.value(req.name), 128))
        out <- repo.exec(StoreTenant(id = req.id, code = req.code, name = req.name, active = req.active)).mapError(catalogConflict)
      yield Response.json(out.toJson)
    }.toTask

    private def managerUpdateTenant(app: String, id: Long, request: Request) = ensureResponse {
      for
        tk  <- tokenFrom(request)
        _   <- requireRootAccount(request)
        raw <- request.body.parse[StoreTenantRequest]().mapError(errors.badRequest("Error parsing StoreTenantRequest"))
        _   <- ZIO.logInfo(s"Update tenant $id || Requested by: ${tk.user.details.email}")
        _   <- ensureValid(codeProblem(TenantCode.value(raw.code), 64, isNew = false), nameProblem(TenantName.value(raw.name), 128))
        out <- repo.exec(StoreTenant(id = Some(TenantId.of(id)), code = raw.code, name = raw.name, active = raw.active)).mapError(catalogConflict)
      yield Response.json(out.toJson)
    }.toTask

    private def managerRemoveTenant(app: String, id: Long, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.logInfo(s"Delete tenant $id || Requested by: ${tk.user.details.email}")
        n  <- repo.exec(RemoveTenant(TenantId.of(id)))
        _  <- ZIO.when(n == 0) { GuaraError.fail(TenantNotFound, Status.NotFound, s"Can't find tenant '$id'") }
      yield Response.json(n.toJson)
    }.toTask

    private def managerGetProviders(app: String, acc: Long, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindProvidersByAccount(AccountId.of(acc)))
      yield Response.json(rows.toJson)
    }.toTask

    private def ensureValidProvider(req: StoreIdentityProviderRequest, isNew: Boolean): Task[Unit] = {
      ensureValid(codeProblem(ProviderCode.value(req.code), 128, isNew), nameProblem(ProviderName.value(req.name), 256), domainProblem(req.domain))
    }

    private def managerStoreProvider(app: String, acc: Long, request: Request) = ensureResponse {
      for
        tk  <- tokenFrom(request)
        _   <- requireRootAccount(request)
        raw <- request.body.parse[StoreIdentityProviderRequest]().mapError(errors.badRequest("Error parsing StoreIdentityProviderRequest"))
        _   <- ZIO.logInfo(s"Store provider ${raw.code} on account $acc || Requested by: ${tk.user.details.email}")
        _   <- ensureValidProvider(raw, isNew = raw.id.isEmpty)
        _   <- repo.exec(FindAccountById(AccountId.of(acc))).orNotFound(AccountNotFound, s"Can't find account '$acc'")
        out <- repo.exec(StoreIdentityProvider(
                 id      = raw.id,
                 account = AccountId.of(acc),
                 active  = raw.active,
                 domain  = raw.domain,
                 kind    = raw.kind,
                 code    = raw.code,
                 name    = raw.name,
               )).mapError(catalogConflict)
      yield Response.json(out.toJson)
    }.toTask

    private def managerUpdateProvider(app: String, acc: Long, id: Long, request: Request) = ensureResponse {
      for
        tk  <- tokenFrom(request)
        _   <- requireRootAccount(request)
        raw <- request.body.parse[StoreIdentityProviderRequest]().mapError(errors.badRequest("Error parsing StoreIdentityProviderRequest"))
        _   <- ZIO.logInfo(s"Update provider $id on account $acc || Requested by: ${tk.user.details.email}")
        _   <- ensureValidProvider(raw, isNew = false)
        out <- repo.exec(StoreIdentityProvider(
                 id      = Some(ProviderId.of(id)),
                 account = AccountId.of(acc),
                 active  = raw.active,
                 domain  = raw.domain,
                 kind    = raw.kind,
                 code    = raw.code,
                 name    = raw.name,
               )).mapError(catalogConflict)
      yield Response.json(out.toJson)
    }.toTask

    private def managerRemoveProvider(app: String, acc: Long, id: Long, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.logInfo(s"Delete provider $id on account $acc || Requested by: ${tk.user.details.email}")
        n  <- repo.exec(RemoveIdentityProvider(AccountId.of(acc), ProviderId.of(id)))
        _  <- ZIO.when(n == 0) { ZIO.fail(errors.providerNotFoundError(ProviderId.of(id))) }
      yield Response.json(n.toJson)
    }.toTask

    private def managerRemoveApplication(id: Long, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.logInfo(s"Delete application $id || Requested by: ${tk.user.details.email}")
        n  <- repo.exec(RemoveApplication(ApplicationId.of(id)))
        _  <- ZIO.when(n == 0) { GuaraError.fail(ApplicationNotFound, Status.NotFound, s"Can't find application '$id'") }
      yield Response.json(n.toJson)
    }.toTask

    private def managerListApiKeys(app: String, acc: Long, request: Request) = ensureResponse {
      for
        _     <- requireRootAccount(request)
        all   <- repo.exec(UsersByAccount(ApplicationCode.of(app), AccountId.of(acc)))
        keys   = all.filter(_.kind.contains(UserKind.SA))
      yield Response.json(keys.toJson)
    }.toTask

    private def managerIssueApiKey(app: String, acc: Long, request: Request) = ensureResponse {

      def ensureUser(email: Email)(maybe: Option[RawUser]) = {
        maybe.flatMap(u => u.details.kind.map(k => (u, k))) match
          case Some(user, UserKind.SA) => ZIO.succeed(user)
          case Some(_   , _ )          => ZIO.fail(Exception(s"User '$email' exists but is not a service account"))
          case None                    => ZIO.fail(Exception(s"Service account '$email' not found after creation"))
      }

      val appCode = ApplicationCode.of(app)

      def ensureGroups(account: RawAccount, wanted: Seq[GroupCode]): Task[Unit] = {
        for
          known <- repo.exec(FindGroups(account.code, Seq(appCode), wanted)).map(_.getOrElse(appCode, Seq.empty).map(_.code))
          _     <- ZIO.foreachDiscard(wanted.find(!known.contains(_))) { code => ZIO.fail(errors.groupNotFoundError(code)) }
        yield ()
      }

      for
        owner    <- tokenFrom(request)
        _        <- requireRootAccount(request)
        req      <- request.body.parse[CreateApiKeyRequest]().mapError(errors.badRequest("Error parsing CreateApiKeyRequest"))
        _        <- ZIO.unless(req.days.forall(d => d >= 1 && d <= morbid.admin.api.ApiKeyMaxDays)) { GuaraError.fail(BadRequest, Status.BadRequest, s"Parameter 'days' must be between 1 and ${morbid.admin.api.ApiKeyMaxDays}") }
        _        <- ZIO.logInfo(s"Issue API key for '${req.email}' on account $acc || groups: [${req.groups.map(GroupCode.value).mkString(",")}] || Requested by: ${owner.user.details.email}")
        account  <- repo.exec(FindAccountById(AccountId.of(acc))).orNotFound(AccountNotFound, s"Can't find account '$acc'")
        _        <- ZIO.when(req.groups.nonEmpty) { ensureGroups(account, req.groups) } // antes de criar: com grupo inexistente, a chave saía sem a permissão
        storeReq  = StoreUserRequest(
                      id       = None,
                      code     = None,
                      kind     = Some(UserKind.SA),
                      email    = req.email,
                      password = None,
                      tenant   = None,
                      active   = true,
                      update   = false,
                    )
        bodyJson  = storeReq.toJson
        synthetic = request.copy(body = Body.fromString(bodyJson))
        response <- storeUserCommon(
                      synthetic,
                      ()   => ZIO.succeed(account),
                      ()   => repo.exec(FindApplicationDetails(appCode)).orFail(ApplicationNotFound, s"Can't find application '$app'"),
                      user => ZIO.unit,
                    )
        _        <- ZIO.when(response.status.code != 200) { ZIO.fail(ReturnResponseError(response)) }
        maybe    <- repo.exec(FindUserByEmail(req.email))
        user     <- ZIO.fromOption(maybe).mapError(_ => Exception(s"Service account '${req.email}' missing after creation"))
        _        <- ZIO.when(req.groups.nonEmpty) {
                      repo.exec(SetUserGroups(account.code, appCode, user.details.code, req.groups))
                        .mapError(GuaraError.of(GroupError, s"Error setting groups for service account '${req.email}'"))
                    }
        pair     <- tokenGiven(req.email, req.days.getOrElse(365), owner = None) { ensureUser(req.email) }
        (_, enc)  = pair
        entry     = user.details.transformInto[RawUserEntry]
      yield Response.json(ApiKeyIssued(entry, enc).toJson)
    }.toTask

    private def managerRemoveApiKey(app: String, acc: Long, code: String, request: Request) = ensureResponse {
      for
        tk <- tokenFrom(request)
        _  <- requireRootAccount(request)
        _  <- ZIO.logInfo(s"Revoke API key $code on account $acc || Requested by: ${tk.user.details.email}")
        _  <- removeUserCommon(AccountId.of(acc), UserCode.of(code))
      yield Response.json(true.toJson)
    }.toTask

    private def managerListApplications(app: String, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindAllApplications)
      yield Response.json(rows.toJson)
    }.toTask

    private def managerListAllAccounts(app: String, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindAllAccounts)
      yield Response.json(rows.toJson)
    }.toTask

    private def managerListAccountApps(app: String, acc: Long, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindApplicationsByAccountId(AccountId.of(acc)))
      yield Response.json(rows.toJson)
    }.toTask

    private def managerLinkAccountApp(app: String, acc: Long, code: String, request: Request) = ensureResponse {
      for
        tk       <- tokenFrom(request)
        _        <- requireRootAccount(request)
        account  <- repo.exec(FindAccountById(AccountId.of(acc))).orNotFound(AccountNotFound, s"Can't find account '$acc'")
        _        <- ZIO.logInfo(s"Link account $acc to app '$code' || Requested by: ${tk.user.details.email}")
        _        <- accounts.linkApp(account, ApplicationCode.of(code))
      yield Response.json(true.toJson)
    }.toTask

    private def managerUnlinkAccountApp(app: String, acc: Long, code: String, request: Request) = ensureResponse {
      for
        tk       <- tokenFrom(request)
        _        <- requireRootAccount(request)
        details  <- repo.exec(FindApplicationDetails(ApplicationCode.of(code)))
                      .someOrFail(ReturnResponseError(Response.notFound(s"Application '$code' not found")))
        _        <- ZIO.logInfo(s"Unlink account $acc from app '$code' || Requested by: ${tk.user.details.email}")
        _        <- repo.exec(UnlinkAccountFromApp(AccountId.of(acc), details.id))
      yield Response.json(true.toJson)
    }.toTask

    private def managerListAppRoles(app: String, code: String, request: Request) = ensureResponse {
      for
        _    <- requireRootAccount(request)
        rows <- repo.exec(FindRolesByApp(ApplicationCode.of(code)))
      yield Response.json(rows.toJson)
    }.toTask

    private def managerListAccountAppGroups(app: String, acc: Long, code: String, request: Request) = ensureResponse {
      val appCode = ApplicationCode.of(code)
      for
        _       <- requireRootAccount(request)
        account <- repo.exec(FindAccountById(AccountId.of(acc)))
                     .someOrFail(ReturnResponseError(Response.notFound(s"Account '$acc' not found")))
        map     <- repo.exec(FindGroups(account.code, Seq(appCode)))
      yield Response.json(map.getOrElse(appCode, Seq.empty).toJson)
    }.toTask

    private def managerListGroupUsers(app: String, acc: Long, code: String, grp: String, request: Request) = ensureResponse {
      val appCode   = ApplicationCode.of(code)
      val groupCode = GroupCode.of(grp)
      for
        _       <- requireRootAccount(request)
        account <- repo.exec(FindAccountById(AccountId.of(acc)))
                     .someOrFail(ReturnResponseError(Response.notFound(s"Account '$acc' not found")))
        users   <- repo.exec(FindUsersInGroup(account.code, appCode, Some(groupCode)))
      yield Response.json(users.toJson)
    }.toTask

    private def admins(validateToken: ValidateToken)(app: String, request: Request) = {
      entitiesByValidate(validateToken)(request, GetAdmins(request.query("account").toOption.map(AccountId.of), ApplicationCode.of(app)))
    }


    // Service-to-service impersonation: given an account, elect its admin server-side and
    // mint a session token for them, returning the encoded JWT (as /swap does). Gated by the
    // service token AND magic, since this lets the holder act as any account's admin.
    private def impersonateAccountAdmin(validateToken: ValidateToken)(app: String, acc: Long, request: Request): Task[Response] = ensureResponse {

      // Deterministically elects an account's admin to impersonate: the oldest (lowest id)
      // active admin user. GetAdmins already restricts to active users in the account's
      // `admin` group, so this only tie-breaks between them for a reproducible choice.
      def electAdmin(admins: Seq[RawAccountAdmin]): Option[RawUserEntry] = {
        admins.flatMap(_.users).sortBy(user => UserId.value(user.id)).headOption
      }

      val account = AccountId.of(acc)
      for
        _         <- validateToken(request)
        req       <- request.body.parse[ImpersonateAccountAdminRequest]().mapError(errors.badRequest("Error parsing ImpersonateAccountAdminRequest"))
        _         <- ensureMagic(req.magic)
        admins    <- repo.exec(GetAdmins(Some(account), ApplicationCode.of(app)))
        entry     <- electAdmin(admins) match {
                       case Some(entry) => ZIO.succeed(entry)
                       case None        => errors.userNotFound(s"Account '$acc' has no admin user to impersonate")
                     }
        maybeUser <- repo.exec(FindUserByEmail(entry.email))
        user      <- maybeUser match {
                       case Some(usr) => ZIO.succeed(usr)
                       case None      => errors.userNotFound(s"Admin user '${entry.email}' not found")
                     }
        token     <- tokens.asToken(user)
        encoded   <- tokens.encode(token)
        _         <- ZIO.logInfo(s"Admin '${entry.email}' of account '$acc' impersonated by service for app '$app'")
      yield Response.text(encoded).loggedIn(encoded)
    }.toTask

    /* "Esqueci minha senha": sem usuário logado, quem pede é o serviço (presto-api). Só gera para usuário ativo da aplicação */
    private def servicePasswordResetLink(validateToken: ValidateToken)(app: String, request: Request): Task[Response] = ensureResponse {
      for
        _     <- validateToken(request)
        req   <- request.body.parse[RequestPasswordRequestLink]().mapError(errors.badRequest("Error parsing RequestPasswordRequestLink"))
        maybe <- repo.exec(FindUserByEmail(req.email))
        _     <- maybe.filter(u => u.details.active && u.details.deleted.isEmpty && u.applications.exists(_.details.code == ApplicationCode.of(app))) match
                   case Some(_) => ZIO.unit
                   case None    => errors.userNotFound(s"No active user '${req.email}' on app '$app'")
        sso   <- identities.providerGiven(req.email, None).map(_.exists(_.kind == ProviderKind.SAML))
        _     <- ZIO.when(sso) { errors.notAuthorized(s"User '${req.email}' signs in with SAML") } //senha criada por aqui contornaria o SSO
        _     <- ZIO.logInfo(s"Generating password reset link for '${req.email}' (service, app '$app')")
        link  <- identities.passwordResetLink(req.email).map(PasswordResetLink.apply)
      yield Response.json(link.toJson)
    }.toTask

    private def requireRootAccount(request: Request) = {
      for
        tk <- tokenFrom(request)
        _  <- ZIO.unless(tk.user.details.account == RootAccount) { errors.notAuthorized("Operation required root account") }
      yield ()
    }

    private def managerRoutes = Routes(
      Method.POST   / "app" / string("app") / "manager/account"                                         -> handler(storeAccount),
      Method.DELETE / "app" / string("app") / "manager/account" / long("acc")                           -> handler(removeAccount),
      Method.GET    / "app" / string("app") / "manager/accounts"                                        -> handler(accountsByApp(requireRootAccount)),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "user"                  -> handler(managerStoreUser),
      Method.DELETE / "app" / string("app") / "manager/account" / long("acc") / "user" / string("code") -> handler(managerRemoveUser),
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "users"                 -> handler(managerGetUsers),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "user/pin"              -> handler(managerSetUserPin),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "password/reset"        -> handler(managerPasswordResetLink),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "password/change"       -> handler(managerChangePassword),
      /* tenants */
      Method.GET    / "app" / string("app") / "manager/tenants"                                         -> handler(managerGetTenants),
      Method.POST   / "app" / string("app") / "manager/tenants"                                         -> handler(managerStoreTenant),
      Method.PUT    / "app" / string("app") / "manager/tenants" / long("id")                            -> handler(managerUpdateTenant),
      Method.DELETE / "app" / string("app") / "manager/tenants" / long("id")                            -> handler(managerRemoveTenant),
      /* identity providers per account */
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "providers"             -> handler(managerGetProviders),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "providers"             -> handler(managerStoreProvider),
      Method.PUT    / "app" / string("app") / "manager/account" / long("acc") / "providers" / long("id")-> handler(managerUpdateProvider),
      Method.DELETE / "app" / string("app") / "manager/account" / long("acc") / "providers" / long("id")-> handler(managerRemoveProvider),
      /* api keys (service accounts) per account */
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "api-keys"              -> handler(managerListApiKeys),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "api-keys"              -> handler(managerIssueApiKey),
      Method.DELETE / "app" / string("app") / "manager/account" / long("acc") / "api-keys" / string("code") -> handler(managerRemoveApiKey),
      /* applications: system-wide listing + per-account enable/disable */
      Method.GET    / "app" / string("app") / "manager/applications"                                    -> handler(managerListApplications),
      /* accounts: system-wide listing (no X-Admin-App filter) */
      Method.GET    / "app" / string("app") / "manager/accounts/all"                                    -> handler(managerListAllAccounts),
      Method.GET    / "app" / string("app") / "manager/applications" / string("code") / "roles"         -> handler(managerListAppRoles),
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "apps"                  -> handler(managerListAccountApps),
      Method.POST   / "app" / string("app") / "manager/account" / long("acc") / "apps" / string("code") -> handler(managerLinkAccountApp),
      Method.DELETE / "app" / string("app") / "manager/account" / long("acc") / "apps" / string("code") -> handler(managerUnlinkAccountApp),
      /* groups of a specific account on a specific app (bypasses the caller's account filter) */
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "apps" / string("code") / "groups" -> handler(managerListAccountAppGroups),
      /* users in a specific group on a specific (account, app) */
      Method.GET    / "app" / string("app") / "manager/account" / long("acc") / "apps" / string("code") / "groups" / string("grp") / "users" -> handler(managerListGroupUsers),
    ).sandbox

    private def serviceRoutes = Routes(
      Method.GET  / "service" / "app" / string("app") / "users"                                        -> handler(usersByApp(testServiceToken)),
      Method.GET  / "service" / "app" / string("app") / "accounts"                                     -> handler(accountsByApp(testServiceToken)),
      Method.GET  / "service" / "app" / string("app") / "admins"                                       -> handler(admins(testServiceToken)),
      Method.POST / "service" / "app" / string("app") / "password" / "reset"                           -> handler(servicePasswordResetLink(testServiceToken)),
      Method.POST / "service" / "app" / string("app") / "account" / long("acc") / "impersonate-admin"  -> handler(impersonateAccountAdmin(testServiceToken)),
    ).sandbox

    private def regular = Routes(
      Method.POST   / "application"                                              -> Handler.fromFunctionZIO[Request](createApplication),
      Method.PUT    / "application"                                              -> Handler.fromFunctionZIO[Request](updateApplication),
      Method.DELETE / "application" / long("id")                                 -> handler(managerRemoveApplication),
      Method.GET  / "applications"                                               -> Handler.fromFunctionZIO[Request](applicationDetailsGiven),
      Method.GET  / "application" / string("app")                                -> handler(applicationGiven),
      Method.GET  / "application" / string("app") / "plans"                      -> handler(plansByApp),
      Method.POST / "account" / "plans"                                          -> Handler.fromFunctionZIO[Request](plansByAccountInApp),
      Method.POST / "login" / "provider"                                         -> Handler.fromFunctionZIO[Request](loginProvider),
      Method.GET  / "login" / "provider"                                         -> Handler.fromFunctionZIO[Request](loginProviderForAccount),
      Method.POST / "login"                                                      -> Handler.fromFunctionZIO[Request](login),
      Method.POST / "provision"                                                  -> Handler.fromFunctionZIO[Request](provision),
      Method.POST / "account" / "by-identifier"                                  -> Handler.fromFunctionZIO[Request](findAccountByIdentifier),
      Method.POST / "logoff"                                                     -> Handler.fromFunctionZIO[Request](logoff),
      Method.POST / "verify"                                                     -> Handler.fromFunctionZIO[Request](verify),
      Method.POST / "impersonate"                                                -> Handler.fromFunctionZIO[Request](impersonate),
      Method.POST / "emit"                                                       -> Handler.fromFunctionZIO[Request](emitToken),
      Method.POST / "swap"                                                       -> Handler.fromFunctionZIO[Request](swapToken),
      Method.GET  / "user"                                                       -> Handler.fromFunctionZIO[Request](userBy),
      Method.POST / "user" / "pin" / "validate"                                  -> Handler.fromFunctionZIO[Request](validateUserPin),
      Method.POST / "app" / string("app") / "login" / "email"                    -> handler(loginViaEmailLink),
      Method.POST / "app" / string("app") / "user" / "pin"                       -> handler(protect(setUserPin)),
      Method.POST / "app" / string("app") / "password" / "reset"                 -> handler(protect(passwordResetLink)),
      Method.POST / "app" / string("app") / "password" / "change"                -> handler(protect(changePassword)),
      Method.GET  / "app" / string("app") / "users"                              -> handler(protect(usersGiven)),
      Method.POST / "app" / string("app") / "user"                               -> handler(protect(storeUser)),
      Method.POST / "app" / string("app") / "user"  / "delete"                   -> handler(protect(removeUser)),
      Method.GET  / "app" / string("app") / "groups"                             -> handler(groupsGiven),
      Method.POST / "app" / string("app") / "group"                              -> handler(protect(storeGroup)),
      Method.POST / "app" / string("app") / "group" / "delete"                   -> handler(protect(removeGroup)),
      Method.GET  / "app" / string("app") / "group"  / string("code") / "users"  -> handler(groupUsers),
      Method.POST / "app" / string("app") / "user"           / "groups" / "find" -> handler(groupsByUser),
      Method.POST / "app" / string("app") / "user"                     / "groups"-> handler(setUserGroups),
      Method.GET  / "app" / string("app") / "roles"                              -> handler(rolesGiven),
      Method.POST / "app" / string("app") / "account"                            -> handler(protect(provisionAccount)),
      Method.POST / "app" / string("app") / "account" / "users"                  -> handler(protect(provisionUsers))
    ).sandbox

    override def routes = Echo.routes ++ managerRoutes ++ regular ++ serviceRoutes @@ cors(corsConfig)
  }
}