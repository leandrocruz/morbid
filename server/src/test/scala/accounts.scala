package morbid

import guara.errors.ReturnUnifiedError
import morbid.accounts.{LocalAccountManager, validate}
import morbid.commands.*
import morbid.domain.raw.*
import morbid.domain.requests.CreateAccount
import morbid.domain.token.*
import morbid.gip.Identities
import morbid.repo.Repo
import morbid.roles.given
import morbid.secure.{OnlyRoot, role}
import morbid.types.*
import zio.*
import zio.http.{Request, Response, URL}
import zio.test.*

import java.time.{LocalDateTime, ZonedDateTime}

object AccountsSpec extends ZIOSpecDefault {

  private given ApplicationCode = ApplicationCode.of("presto")

  private val now = LocalDateTime.parse("2026-12-15T10:00:00")

  private val request = CreateAccount(
    tenant = TenantId.of(1),
    id     = AccountId.of(10),
    code   = AccountCode.of("acme"),
    name   = AccountName.of("Acme & Filhos Advogados"),
    user   = UserId.of(20),
    email  = Email.of("Admin@acme.com.br"),
  )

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

  private def user(id: Long, account: Long, email: String) = RawUserEntry(
    id      = UserId.of(id),
    created = now,
    deleted = None,
    account = AccountId.of(account),
    kind    = None,
    code    = UserCode.of(s"uid$id"),
    active  = true,
    email   = Email.of(email),
  )

  private case class FakeRepo(accounts: Seq[RawAccount], users: Seq[RawUserEntry], writes: Ref[Seq[Any]]) extends Repo {

    override def transaction[R](action: Task[R]) = action

    override def exec[R](command: Command[R]): Task[R] = {

      def write(result: Any) = writes.update(_ :+ command).as(result)

      val result: Task[Any] = command match
        case FindApplicationDetails(code)  => ZIO.some(RawApplicationDetails(id = ApplicationId.of(2), created = now, deleted = None, active = true, code = code, name = ApplicationName.of("Presto")))
        case FindTenants()                 => ZIO.succeed(Seq(RawTenantDetails(TenantId.of(1), now, None, true, TenantCode.of("DEFAULT"), TenantName.of("Default"))))
        case FindAccountById(id)           => ZIO.succeed(accounts.find(_.id == id))
        case FindAccountByCode(code)       => ZIO.succeed(accounts.find(_.code == code))
        case FindUserById(_)               => ZIO.none
        case FindUserEntriesByEmail(email) => ZIO.succeed(users.filter(_.email == email))
        case FindPlanByCode(_, _)          => ZIO.none
        case c: StoreAccount               => write(account(AccountId.value(c.id), AccountCode.value(c.code)))
        case c: StoreUser                  => write(user(UserId.value(c.id), AccountId.value(c.account.id), Email.value(c.email)))
        case c: StoreGroup                 => write(c.group)
        case _: LinkAccountToApp           => write(())
        case other                         => ZIO.fail(Exception(s"Unexpected command $other"))

      result.map(_.asInstanceOf[R])
    }
  }

  private def create(req: CreateAccount, accounts: Seq[RawAccount] = Seq.empty, users: Seq[RawUserEntry] = Seq.empty) = {
    for
      writes     <- Ref.make(Seq.empty[Any])
      identities <- ZIO.service[Identities].provide(Identities.fake)
      manager    =  LocalAccountManager(null, FakeRepo(accounts, users, writes), null, null, identities)
      result     <- manager.create(req).either
      all        <- writes.get
    yield (result, all)
  }

  private def failedWith(result: Either[Throwable, Any], status: Int, code: Int) = result match
    case Left(e: ReturnUnifiedError) => e.status == status && e.code.contains(code)
    case _                           => false

  private def tokenOf(account: Long, roles: String*) = SingleAppToken(
    created = ZonedDateTime.parse("2026-12-15T10:00:00Z"),
    expires = None,
    user    = SingleAppUser(
      details = RawUserDetails(
        id          = UserId.of(1),
        created     = now,
        tenant      = TenantId.of(1),
        tenantCode  = TenantCode.of("DEFAULT"),
        account     = AccountId.of(account),
        accountCode = AccountCode.of("a1"),
        active      = true,
        code        = UserCode.of("u1"),
        email       = Email.of("u1@x.com"),
      ),
      application = CompactApplication(
        id     = ApplicationId.of(2),
        code   = ApplicationCode.of("presto"),
        groups = Seq(CompactGroup(GroupCode.of("admin"), roles.map(RoleCode.of))),
      ),
    )
  )

  private def callAs(token: SingleAppToken) = {
    given SingleAppToken = token
    role("adm", OnlyRoot)(_ => ZIO.succeed(Response.ok))(Request.get(URL.root)).either
  }

  def spec =
    suite("AccountsSpec")(
      test("creates account, user and both groups") {
        for
          (result, writes) <- create(request)
        yield assertTrue(
          result.isRight,
          writes.collect { case c: StoreAccount => c.id    } == Seq(AccountId.of(10)),
          writes.collect { case c: StoreUser    => c.email } == Seq(Email.of("admin@acme.com.br")),
          writes.collect { case c: StoreGroup   => (c.group.code, c.roles) } == Seq((GroupCode.of("admin"), Seq(RoleCode.of("adm"))), (GroupCode.of("all"), Seq.empty)),
        )
      },
      test("rejects an account id that belongs to another account, without writing") {
        for
          (result, writes) <- create(request, accounts = Seq(account(10, "other")))
        yield assertTrue(failedWith(result, 409, MorbidError.AccountAlreadyExists), writes.isEmpty)
      },
      test("rejects an account code already in use, without writing") {
        for
          (result, writes) <- create(request, accounts = Seq(account(11, "acme")))
        yield assertTrue(failedWith(result, 409, MorbidError.AccountCodeTaken), writes.isEmpty)
      },
      test("rejects an email already in use, ignoring case, without writing") {
        for
          (result, writes) <- create(request, users = Seq(user(99, 11, "admin@acme.com.br")))
        yield assertTrue(failedWith(result, 409, MorbidError.EmailTaken), writes.isEmpty)
      },
      test("rejects an unknown tenant") {
        for
          (result, writes) <- create(request.copy(tenant = TenantId.of(7)))
        yield assertTrue(failedWith(result, 404, MorbidError.TenantNotFound), writes.isEmpty)
      },
      test("rejects an invalid request, without writing") {
        for
          (result, writes) <- create(request.copy(code = AccountCode.of("a-code-that-is-too-long")))
        yield assertTrue(failedWith(result, 400, MorbidError.BadRequest), writes.isEmpty)
      },
      test("validate reports every problem") {
        val bad = request.copy(id = AccountId.of(0), user = UserId.of(-1), code = AccountCode.of("a b"), name = AccountName.of(" "), email = Email.of("acme.com.br"))
        assertTrue(validate(request).isEmpty, validate(bad).size == 5)
      },
      test("OnlyRoot: 'adm' on a customer account is forbidden, on the root account is allowed") {
        for
          customer <- callAs(tokenOf(10, "adm"))
          root     <- callAs(tokenOf(1 , "adm"))
          noRole   <- callAs(tokenOf(1))
        yield assertTrue(
          failedWith(customer, 403, MorbidError.Forbidden),
          root.isRight,
          failedWith(noRole, 403, MorbidError.Forbidden),
        )
      },
    )
}
