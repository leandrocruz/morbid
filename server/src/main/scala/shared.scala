package morbid

import zio.*

object config {

  import morbid.types.Magic
  import morbid.legacy.LegacyClientConfig

  import zio.config.*
  import zio.config.magnolia.*
  import zio.config.typesafe.*
  import Config.*

  /**
   * issue    : "v1" mints the legacy token (whole Token as payload); "v2" mints identity claims bound to a session row.
   * acceptV1 : once every v1 token has been replaced, set it to false to reject them everywhere (clients resolve through morbid).
   */
  case class JwtConfig(key: String, fake: Boolean, issue: String = "v1", acceptV1: Boolean = true) {
    def issueV2: Boolean = issue.equalsIgnoreCase("v2")
  }

  /* retentionDays: how long expired sessions are kept (as a login trail) before the daily cleanup deletes them */
  case class SessionsConfig(retentionDays: Int = 90)
  case class IdentityConfig(key: String, database: String, provisionSAMLUsers: Boolean)
  case class ClockConfig(timezone: String)
  case class MagicConfig(passwords: Seq[String]) {
    def isValid(magic: Magic): Boolean = passwords.contains(magic.string)
  }
  case class PinConfig(prefix: String, default: String)
  case class ServiceConfig(token: String)
  case class MorbidConfig(identities: IdentityConfig, jwt: JwtConfig, clock: ClockConfig, magic: MagicConfig, pin: PinConfig, legacy: LegacyClientConfig, printQueries: Boolean, service: ServiceConfig, sessions: SessionsConfig)

  object MorbidConfig {

    private def validate(cfg: MorbidConfig): Task[MorbidConfig] = {
      for
        _ <- ZIO.unless(Seq("v1", "v2").contains(cfg.jwt.issue.toLowerCase)) { ZIO.fail(Exception(s"jwt.issue must be 'v1' or 'v2' (got '${cfg.jwt.issue}')")) }
        _ <- ZIO.when(cfg.sessions.retentionDays < 1)                          { ZIO.fail(Exception(s"sessions.retentionDays must be >= 1 (got ${cfg.sessions.retentionDays})")) }
      yield cfg
    }

    val layer = ZLayer {
      TypesafeConfigProvider.fromResourcePath(enableCommaSeparatedValueAsList = true).load(deriveConfig[MorbidConfig]).flatMap(validate)
    }

    val legacy = ZLayer {
      for {
        cfg <- ZIO.service[MorbidConfig]
      } yield cfg.legacy
    }
  }
}

object utils {

  import domain.raw.RawUser
  import org.apache.commons.lang3.exception.ExceptionUtils
  import guara.errors.GuaraError
  import zio.json.*
  import zio.http.{Body, Response, Header, Headers}
  import zio.http.Status.InternalServerError
  import zio.http.Request

  type ValidateToken = Request => Task[Unit]

  case class CommonError(
    origin  : String,
    code    : Int,
    message : String,
    request : Option[String] = None,
    trace   : Option[String] = None
  )

  given JsonCodec[CommonError] = DeriveJsonCodec.gen

  extension [T](maybe: Option[T]) {
    def some(message: String): Task[T] = {
      ZIO.fromOption(maybe).mapError(_ => Exception(message))
    }
  }

  extension [T](task: Task[Option[T]])
    def orFail(code: Int, message: String): Task[T] = {
      for
        maybe <- task
        value <- ZIO.fromOption(maybe).mapError(_ => GuaraError.of(code, message))
      yield value
    }

  extension [T](task: Task[T]) {
    def refineError(message: String): Task[T] = task.mapError(Exception(message, _))
  }

  extension [T](op: Option[T])
    def orFail(message: String): Task[T] = ZIO.fromOption(op).mapError(_ => Exception(message))
}

object proto {

  import zio.json.*
  import types.*

  case class VerifyGoogleTokenRequest(token: String)
  case class VerifyMorbidTokenRequest(token: String)
  case class SetClaimsRequest(uid: String, claims: Map[String, String])
  case class GetLoginMode(email: Email, tenant: Option[TenantCode])
  case class EmitToken(email: Email, magic: Magic, days: Option[Int]) derives JsonCodec
  case class SwapTokenRequest(token: String, magic: Magic) derives JsonCodec

  given JsonDecoder[VerifyGoogleTokenRequest] = DeriveJsonDecoder.gen
  given JsonDecoder[VerifyMorbidTokenRequest] = DeriveJsonDecoder.gen
  given JsonDecoder[SetClaimsRequest]         = DeriveJsonDecoder.gen
  given JsonDecoder[GetLoginMode]             = DeriveJsonDecoder.gen
}

object passwords {

  import types.Password
  import scala.util.Random

  trait PasswordGenerator {
    def generate: Task[Password]
  }

  private case class DefaultPasswordGenerator() extends PasswordGenerator {
    override def generate: Task[Password] =
      ZIO.attempt {
        Password.of {
          Random.alphanumeric.take(12).mkString("")
        }
      }
  }

  object PasswordGenerator {
    val layer: ZLayer[Any, Nothing, PasswordGenerator] = ZLayer.fromFunction(DefaultPasswordGenerator.apply _)
  }

}

object commands {

  import types.*
  import morbid.domain.*
  import morbid.domain.raw.*
  import java.time.LocalDateTime

  sealed trait Command[R]

  case class FindApplications(account: AccountCode) extends Command[Seq[RawApplicationDetails]]

  case class FindApplicationDetails(
    application: ApplicationCode
  ) extends Command[Option[RawApplicationDetails]]

  case class FindApplication(
    account     : AccountCode,
    application : ApplicationCode
  ) extends Command[Option[RawApplication]]

  case class LinkUsersToGroup(
    application : ApplicationId,
    group       : GroupId,
    users       : Seq[UserId]
  ) extends Command[Unit]

  case class UnlinkUsersFromGroup(
    application: ApplicationId,
    group      : GroupId,
    users      : Seq[UserId]
  ) extends Command[Unit]

  case class FindGroups(
    account : AccountCode,
    apps    : Seq[ApplicationCode],
    filter  : Seq[GroupCode] = Seq.empty
  ) extends Command[Map[ApplicationCode, Seq[RawGroup]]]

  case class FindUsersInGroup(
    account : AccountCode,
    app     : ApplicationCode,
    group   : Option[GroupCode] = None
  ) extends Command[Seq[RawUserEntry]]

  case class FindGroupsByUser(
    account : AccountCode,
    app     : ApplicationCode,
    user    : UserCode
  ) extends Command[Seq[RawGroup]]

  case class SetUserGroups(
    account : AccountCode,
    app     : ApplicationCode,
    user    : UserCode,
    groups  : Seq[GroupCode]
  ) extends Command[Boolean]

  case class FindAccountsByApp(app: ApplicationCode) extends Command[Seq[RawAccount]]
  case class FindUsersByApp   (app: ApplicationCode) extends Command[Seq[RawUserData]]

  case class FindUsersByCode(account: AccountId, codes: Seq[UserCode]) extends Command[Seq[RawUserEntry]]
  case class FindUserById(id: UserId) extends Command[Option[RawUser]]
  case class FindUserByEmail(email: Email) extends Command[Option[RawUser]]
  // Inclui deletados e inativos, de todas as contas
  case class FindUserEntriesByEmail(email: Email) extends Command[Seq[RawUserEntry]]
  case class ReactivateUser(id: UserId, code: UserCode) extends Command[Unit]
  case class GetUserPin(user: UserId) extends Command[Option[Sha256Hash]]
  case class DefineUserPin(user: UserId, pin: Sha256Hash) extends Command[Unit]
  case class GetAdmins(account: Option[AccountId], app: ApplicationCode) extends Command[Seq[RawAccountAdmin]]

  case class StoreAccount(
    id         : AccountId  , // Maybe 0
    tenant     : TenantId   ,
    code       : AccountCode,
    name       : AccountName,
    active     : Boolean,
    update     : Boolean,
    identifier : Option[AccountIdentifier] = None,
  ) extends Command[RawAccount]

  case class StoreUser(
    id      : UserId, // maybe 0
    email   : Email,
    code    : UserCode, // From firebase
    account : RawAccount,
    kind    : Option[UserKind] = None,
    update  : Boolean, //TODO: remove this as soon as we migrate all users from legacy,
    active  : Boolean,
  ) extends Command[RawUserEntry]

  case class StoreGroup(
    account     : AccountId,
    accountCode : AccountCode,
    application : RawApplication,
    group       : RawGroup,
    users       : Seq[UserCode],
    roles       : Seq[RoleCode]
  ) extends Command[RawGroup]

  case class LinkAccountToApp(
    acc: AccountId,
    app: ApplicationId,
  ) extends Command[Unit]

  case class LinkGroupToRoles(
    group : GroupId,
    roles : Seq[RoleId]
  ) extends Command[Unit]

  case class UnlinkGroupFromRoles(
    group : GroupId,
    roles : Seq[RoleId]
  ) extends Command[Unit]

  case class FindRoles(
    account : AccountCode,
    app     : ApplicationCode
  ) extends Command[Seq[RawRole]]

  case class FindAccountByProvider  (code: ProviderCode)         extends Command[Option[RawAccount]]
  case class FindAccountByCode      (code: AccountCode)          extends Command[Option[RawAccount]]
  case class FindAccountById        (id: AccountId)              extends Command[Option[RawAccount]]
  case class FindAccountByIdentifier(identifier: AccountIdentifier) extends Command[Option[RawAccount]]

  case class FindProviderByAccount(account: AccountId)                      extends Command[Option[RawIdentityProvider]]
  case class FindProviderByDomain(domain: Domain, code: Option[TenantCode]) extends Command[Option[RawIdentityProvider]]

  case class UsersByAccount(app: ApplicationCode, account: AccountId) extends Command[Seq[RawUserEntry]]
  case class UserCountByAccount(app: ApplicationCode) extends Command[Seq[RawAccountUsers]]
  case class UserExists(code: UserCode) extends Command[Boolean]

  case class FindPlansForAccount     (account: AccountId)                       extends Command[Map[ApplicationId, Seq[RawPlan]]]
  case class FindPlansForApp         (app: ApplicationCode)                     extends Command[Seq[RawPlan]]
  case class FindPlansForAccountInApp(account: AccountId, app: ApplicationCode) extends Command[Seq[RawPlan]]
  case class LinkAccountToPlan       (acc: AccountId, plan: PlanId)             extends Command[Unit]
  case class FindTenantByCode        (code: TenantCode)                         extends Command[Option[RawTenant]]
  case class FindPlanByCode          (app: ApplicationCode, code: PlanCode)     extends Command[Option[RawPlan]]

  case class RemoveAccount (id: AccountId)                                       extends Command[Unit]
  case class RemoveUser    (acc: AccountId, code: UserCode)                      extends Command[Long]
  case class RemoveGroup   (acc: AccountId, app: ApplicationId, code: GroupCode) extends Command[Long]

  /* applications (admin) */

  case class CreateApplication(
    code : ApplicationCode,
    name : ApplicationName,
  ) extends Command[RawApplicationDetails]

  case class UpdateApplication(
    id     : ApplicationId,
    name   : ApplicationName,
    active : Boolean,
  ) extends Command[RawApplicationDetails]

  case class RemoveApplication(id: ApplicationId) extends Command[Long]

  /** All applications in the system, regardless of account linkage. Admin-only. */
  case object FindAllApplications extends Command[Seq[RawApplicationDetails]]

  /** Applications linked to a specific account (by id). Admin-only use. */
  case class FindApplicationsByAccountId(account: AccountId) extends Command[Seq[RawApplicationDetails]]

  /** All accounts in the system, regardless of account/app linkage. Admin-only. */
  case object FindAllAccounts extends Command[Seq[RawAccount]]

  /** Soft-delete the account/app link (sets deleted timestamp). Admin-only. */
  case class UnlinkAccountFromApp(
    acc: AccountId,
    app: ApplicationId,
  ) extends Command[Unit]

  /** All roles on an application, regardless of account linkage. Admin-only. */
  case class FindRolesByApp(app: ApplicationCode) extends Command[Seq[RawRole]]

  /* tenants (admin) */

  case class FindTenants() extends Command[Seq[RawTenantDetails]]

  case class StoreTenant(
    id     : Option[TenantId],
    code   : TenantCode,
    name   : TenantName,
    active : Boolean,
  ) extends Command[RawTenantDetails]

  case class RemoveTenant(id: TenantId) extends Command[Long]

  /* identity providers (admin) */

  case class FindProvidersByAccount(account: AccountId) extends Command[Seq[RawIdentityProvider]]

  case class StoreIdentityProvider(
    id      : Option[ProviderId],
    account : AccountId,
    active  : Boolean,
    domain  : Domain,
    kind    : ProviderKind,
    code    : ProviderCode,
    name    : ProviderName,
  ) extends Command[RawIdentityProvider]

  case class RemoveIdentityProvider(account: AccountId, id: ProviderId) extends Command[Long]

  /* sessions */

  case class CreateSession       (session: RawSession)                                                   extends Command[Unit]
  case class FindSession         (id: SessionId)                                                         extends Command[Option[RawSession]]
  /* Not revoked and not expired at `now` */
  case class FindActiveSessions  (user: UserId, now: LocalDateTime)                                      extends Command[Seq[RawSession]]
  case class RevokeSession       (id: SessionId, by: Option[UserId])                                     extends Command[Long]
  /* Revokes every live session of the user, optionally keeping one (the caller's own) */
  case class RevokeUserSessions  (user: UserId, by: Option[UserId], except: Option[SessionId] = None)   extends Command[Long]
  /* Deletes sessions that expired before `before` */
  case class PurgeSessions       (before: LocalDateTime)                                                 extends Command[Long]
}