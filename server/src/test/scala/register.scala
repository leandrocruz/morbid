package morbid

import guara.errors.ReturnUnifiedError
import morbid.accounts.{LocalAccountManager, sameName}
import morbid.commands.*
import morbid.domain.raw.*
import morbid.domain.requests.StoreAccountRequest
import morbid.gip.Identities
import morbid.legacy.*
import morbid.repo.Repo
import morbid.types.*
import zio.*
import zio.test.*

import java.time.LocalDateTime

/** Cadastro de conta pelo admin: o legado só pode ser chamado depois de tudo conferido. */
object RegisterSpec extends ZIOSpecDefault {

  private given ApplicationCode = ApplicationCode.of("presto")

  private val now     = LocalDateTime.parse("2026-12-15T10:00:00")
  private val request = StoreAccountRequest(id = None, tenant = TenantId.of(1), name = AccountName.of("Acme Advogados"), code = AccountCode.of("acme"), active = true, update = false)

  private def account(id: Long, code: String) = RawAccount(
    id         = AccountId.of(id),
    created    = now,
    deleted    = None,
    tenant     = TenantId.of(1),
    tenantCode = TenantCode.of("DEFAULT"),
    active     = true,
    code       = AccountCode.of(code),
    name       = AccountName.of(code),
  )

  private def user(id: Long, account: AccountId, code: UserCode, email: Email) = RawUserEntry(
    id      = UserId.of(id),
    created = now,
    deleted = None,
    account = account,
    kind    = None,
    code    = code,
    active  = true,
    email   = email,
  )

  private case class FakeRepo(taken: Seq[RawAccount], users: Seq[RawUserEntry], failGroups: Boolean, writes: Ref[Seq[Any]]) extends Repo {

    // Como no banco: se a ação falhar, nada do que ela gravou fica
    override def transaction[R](action: Task[R]) = writes.get.flatMap { before => action.tapError(_ => writes.set(before)) }

    override def exec[R](command: Command[R]): Task[R] = {

      def write(result: Any) = writes.update(_ :+ command).as(result)

      val result: Task[Any] = command match
        case FindApplicationDetails(code)       => ZIO.some(RawApplicationDetails(id = ApplicationId.of(2), created = now, deleted = None, active = true, code = code, name = ApplicationName.of("Presto")))
        case FindTenants()                      => ZIO.succeed(Seq(RawTenantDetails(TenantId.of(1), now, None, true, TenantCode.of("DEFAULT"), TenantName.of("Default"))))
        case FindAccountConflicts(id, code, _)  => ZIO.succeed(taken.filter(acc => id.contains(acc.id) || acc.code == code))
        case FindPlanByCode(_, _)               => ZIO.none
        case c: StoreAccount                    => write(account(AccountId.value(c.id), AccountCode.value(c.code)))
        case _: StoreGroup if failGroups        => ZIO.fail(Exception("database is down"))
        case c: StoreGroup                      => write(c.group)
        case _: LinkAccountToApp                => write(())
        case FindUserEntriesByEmail(email)      => ZIO.succeed(users.filter(_.email == email))
        case c: StoreUser                       => write(user(UserId.value(c.id), c.account.id, c.code, c.email))
        case other                              => ZIO.fail(Exception(s"Unexpected command $other"))

      result.map(_.asInstanceOf[R])
    }
  }

  // dono@acme.com já é da conta 50 no legado
  private case class FakeLegacy(created: Ref[Int]) extends LegacyMorbid {
    private def unexpected = ZIO.fail(Exception("Unexpected call"))
    override def accountById         (id: AccountId)                       = ZIO.succeed(Option.when(id == AccountId.of(50))(LegacyAccount(id, AccountName.of("ACME  Advogados"))))
    override def createAccount       (request: CreateLegacyAccountRequest) = created.update(_ + 1).as(LegacyAccount(AccountId.of(70), request.name))
    override def accountByIdentifier (identifier: AccountIdentifier)       = unexpected
    override def createUser          (request: CreateLegacyUserRequest)    = ZIO.succeed(LegacyUser(UserId.of(80), request.email, LegacyAccount(request.account, AccountName.of("x"))))
    override def userByEmail         (email: Email)                        = ZIO.succeed(Option.when(email == Email.of("dono@acme.com"))(LegacyUser(UserId.of(81), email, LegacyAccount(AccountId.of(50), AccountName.of("x")))))
    override def userById            (id: UserId)                          = unexpected
    override def userByToken         (token: String)                       = unexpected
  }

  private case class Outcome(result: Either[Throwable, RawAccount], writes: Seq[Any], created: Int) {
    def failedWith(status: Int, code: Int) = result match
      case Left(e: ReturnUnifiedError) => e.status == status && e.code.contains(code)
      case _                           => false
  }

  private def register(req: StoreAccountRequest, taken: Seq[RawAccount] = Seq.empty, users: Seq[RawUserEntry] = Seq.empty, failGroups: Boolean = false) = {
    for
      ids     <- ZIO.service[Identities].provide(Identities.fake)
      writes  <- Ref.make(Seq.empty[Any])
      created <- Ref.make(0)
      manager =  LocalAccountManager(null, FakeRepo(taken, users, failGroups, writes), FakeLegacy(created), null, ids)
      result  <- manager.register(req).either
      all     <- writes.get
      count   <- created.get
    yield Outcome(result, all, count)
  }

  def spec =
    suite("RegisterSpec")(
      test("without a number, creates the account in legacy and stores it with both groups") {
        for out <- register(request)
        yield assertTrue(out.result.exists(_.id == AccountId.of(70)), out.created == 1, out.writes.count(_.isInstanceOf[StoreGroup]) == 2)
      },
      test("a code already in use does not reach legacy") {
        for out <- register(request, taken = Seq(account(11, "acme")))
        yield assertTrue(out.failedWith(409, MorbidError.AccountCodeTaken), out.created == 0, out.writes.isEmpty)
      },
      test("a number already registered does not reach legacy") {
        for out <- register(request.copy(id = Some(AccountId.of(50))), taken = Seq(account(50, "other")))
        yield assertTrue(out.failedWith(409, MorbidError.AccountAlreadyExists), out.created == 0, out.writes.isEmpty)
      },
      test("with a number, links the legacy account instead of creating another") {
        for out <- register(request.copy(id = Some(AccountId.of(50))))
        yield assertTrue(out.result.exists(_.id == AccountId.of(50)), out.created == 0)
      },
      test("an unknown number fails, and never creates a new account") {
        for out <- register(request.copy(id = Some(AccountId.of(51))))
        yield assertTrue(out.failedWith(404, MorbidError.LegacyAccountNotFound), out.created == 0, out.writes.isEmpty)
      },
      test("a number that belongs to another name fails") {
        for out <- register(request.copy(id = Some(AccountId.of(50)), name = AccountName.of("Outro")))
        yield assertTrue(out.failedWith(409, MorbidError.LegacyAccountMismatch), out.writes.isEmpty)
      },
      test("a failure after legacy stores nothing and tells the number") {
        for out <- register(request, failGroups = true)
        yield assertTrue(out.failedWith(500, MorbidError.AccountPending), out.result.left.exists(_.toString.contains("'70'")), out.writes.isEmpty)
      },
      test("with an administrator, creates the user and puts it on both groups") {
        for out <- register(request.copy(admin = Some(Email.of("Novo@acme.com"))))
        yield assertTrue(
          out.result.isRight,
          out.writes.collect { case c: StoreUser => (c.id, c.email) } == Seq((UserId.of(80), Email.of("novo@acme.com"))),
          out.writes.collect { case c: StoreGroup => c.users.size } == Seq(1, 1),
        )
      },
      test("reuses the legacy user when it belongs to the same account") {
        for out <- register(request.copy(id = Some(AccountId.of(50)), admin = Some(Email.of("dono@acme.com"))))
        yield assertTrue(out.result.isRight, out.writes.collect { case c: StoreUser => c.id } == Seq(UserId.of(81)))
      },
      test("an administrator of another legacy account fails before creating, and tells its number") {
        for out <- register(request.copy(admin = Some(Email.of("dono@acme.com"))))
        yield assertTrue(out.failedWith(409, MorbidError.LegacyUserMismatch), out.result.left.exists(_.toString.contains("'50'")), out.created == 0, out.writes.isEmpty)
      },
      test("an email already in use does not reach legacy") {
        for out <- register(request.copy(admin = Some(Email.of("novo@acme.com"))), users = Seq(user(9, AccountId.of(3), UserCode.of("u9"), Email.of("novo@acme.com"))))
        yield assertTrue(out.failedWith(409, MorbidError.EmailTaken), out.created == 0)
      },
      test("an invalid administrator email does not reach legacy") {
        for out <- register(request.copy(admin = Some(Email.of("nope"))))
        yield assertTrue(out.failedWith(400, MorbidError.BadRequest), out.created == 0)
      },
      test("names are compared ignoring case, accents and repeated spaces") {
        assertTrue(sameName(AccountName.of("São  João"), AccountName.of("sao joao ")), !sameName(AccountName.of("A"), AccountName.of("B")))
      },
    )
}
