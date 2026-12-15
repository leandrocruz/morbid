package morbid

import morbid.accounts.LocalAccountManager
import morbid.commands.*
import morbid.domain.raw.*
import morbid.repo.Repo
import morbid.types.*
import zio.*
import zio.test.*

import java.time.LocalDateTime

/** Ligar uma conta a uma aplicação: os grupos `admin` e `all` precisam existir, senão o cadastro de usuário falha. */
object LinkAppSpec extends ZIOSpecDefault {

  private val now     = LocalDateTime.parse("2026-12-15T10:00:00")
  private val app     = ApplicationCode.of("console")
  private val account = RawAccount(
    id         = AccountId.of(10),
    created    = now,
    deleted    = None,
    tenant     = TenantId.of(1),
    tenantCode = TenantCode.of("DEFAULT"),
    active     = true,
    code       = AccountCode.of("acme"),
    name       = AccountName.of("Acme"),
  )

  private case class FakeRepo(linked: Boolean, groups: Seq[GroupCode], writes: Ref[Seq[Any]]) extends Repo {

    override def transaction[R](action: Task[R]) = action

    override def exec[R](command: Command[R]): Task[R] = {

      def write(result: Any) = writes.update(_ :+ command).as(result)

      val result: Task[Any] = command match
        case FindApplicationDetails(code)   => ZIO.some(RawApplicationDetails(id = ApplicationId.of(1), created = now, deleted = None, active = true, code = code, name = ApplicationName.of("Console")))
        case _: RestoreAccountInApp         => ZIO.succeed(if linked then 1L else 0L)
        case _: FindPlansForAccountInApp    => ZIO.succeed(Seq.empty)
        case FindPlanByCode(_, _)           => ZIO.none
        case _: FindGroups                  => ZIO.succeed(Map(app -> groups.map(code => RawGroup(GroupId.of(1), now, None, code, GroupName.of("x")))))
        case _: LinkAccountToApp            => write(())
        case c: StoreGroup                  => write(c.group)
        case other                          => ZIO.fail(Exception(s"Unexpected command $other"))

      result.map(_.asInstanceOf[R])
    }
  }

  private def link(linked: Boolean, groups: Seq[GroupCode]) = {
    for
      writes <- Ref.make(Seq.empty[Any])
      _      <- LocalAccountManager(null, FakeRepo(linked, groups, writes), null, null, null).linkApp(account, app)
      all    <- writes.get
    yield (all.count(_.isInstanceOf[LinkAccountToApp]), all.collect { case c: StoreGroup => c.group.code })
  }

  def spec =
    suite("LinkAppSpec")(
      test("a new link creates both groups") {
        for (links, groups) <- link(linked = false, Seq.empty)
        yield assertTrue(links == 1, groups == Seq(GroupCode.admin, GroupCode.all))
      },
      test("linking again reuses the link and the groups") {
        for (links, groups) <- link(linked = true, Seq(GroupCode.admin, GroupCode.all))
        yield assertTrue(links == 0, groups.isEmpty)
      },
      test("linking again creates only the missing group") {
        for (links, groups) <- link(linked = true, Seq(GroupCode.admin))
        yield assertTrue(links == 0, groups == Seq(GroupCode.all))
      },
    )
}
