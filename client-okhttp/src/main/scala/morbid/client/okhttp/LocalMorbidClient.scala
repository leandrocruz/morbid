package morbid.client.okhttp

import io.jsonwebtoken.{Jws, Jwts}
import org.slf4j.LoggerFactory

import java.nio.file.{Files, Paths}
import java.time.{ZoneId, ZonedDateTime}
import java.util.Base64
import javax.crypto.spec.SecretKeySpec
import scala.concurrent.{ExecutionContext, Future}

/**
 * Morbid client that checks tokens locally (signature and expiration, v1 and v2) with the JWT secret key before
 * asking morbid for the Token, so forged or expired tokens never leave the service. The Token itself always comes
 * from morbid through `remote.verify` (cached there), so revocations and permission changes are seen.
 * Every other operation is delegated to `remote`.
 *
 * @param keyPath  path to the Base64-encoded HS512 secret key file
 * @param timezone timezone for v1 token expiration checks (default: America/Sao_Paulo)
 * @param remote   the remote client: it resolves tokens (app, cache) and runs every other operation
 * @param ec       implicit ExecutionContext
 */
class LocalMorbidClient(
  keyPath  : String,
  timezone : String = "America/Sao_Paulo",
  remote   : RemoteMorbidClient
)(implicit ec: ExecutionContext) extends MorbidClient {

  private val logger = LoggerFactory.getLogger(getClass)
  private val zone   = ZoneId.of(timezone)
  private val parser = {
    val bytes   = Files.readAllBytes(Paths.get(keyPath))
    val decoded = Base64.getDecoder.decode(bytes)
    val key     = new SecretKeySpec(decoded, 0, decoded.length, "HmacSHA512")
    logger.info("Loaded JWT key from '{}' for local token verification", keyPath)
    Jwts.parser().verifyWith(key).build()
  }

  override def verify(token: String): Future[Either[Throwable, Token]] =
    check(token) match {
      case Left(error) => Future.successful(Left(error))
      case Right(_)    => remote.verify(token)
    }

  /** Signature and expiration only. jjwt checks `exp` of v2 tokens; v1 tokens carry their own `expires` */
  private[okhttp] def check(token: String): Either[Throwable, Unit] = {
    try {
      logger.debug("Verifying token locally")
      val generic = parser.parse(token)
      val header  = generic.getHeader.asInstanceOf[io.jsonwebtoken.Header]
      val version = Option(header.get("version")).map(_.toString).getOrElse("v1")
      if (version == "v2") {
        generic.accept(Jws.CLAIMS)
        Right(())
      } else {
        val payload = generic.accept(Jws.CONTENT).getPayload
        val parsed  = Json.decode[Token](new String(payload))
        val now     = ZonedDateTime.now(zone)
        parsed.expires match {
          case Some(exp) if now.isAfter(exp) => Left(new RuntimeException(s"Token is expired since '$exp'"))
          case _                             => Right(())
        }
      }
    } catch {
      case e: Exception => Left(e)
    }
  }

  // --- Delegate everything else to remote ---

  override def users(token: String, app: String)                                                      = remote.users(token, app)
  override def storeUser(token: String, app: String, request: StoreUserRequest)                       = remote.storeUser(token, app, request)
  override def removeUser(token: String, app: String, request: RemoveUserRequest)                     = remote.removeUser(token, app, request)
  override def userByEmail(email: String)                                                             = remote.userByEmail(email)
  override def userById(id: Long)                                                                     = remote.userById(id)
  override def groups(token: String, app: String)                                                     = remote.groups(token, app)
  override def storeGroup(token: String, app: String, request: StoreGroupRequest)                     = remote.storeGroup(token, app, request)
  override def removeGroup(token: String, app: String, request: RemoveGroupRequest)                   = remote.removeGroup(token, app, request)
  override def usersByGroup(token: String, app: String, group: String)                                = remote.usersByGroup(token, app, group)
  override def roles(token: String, app: String)                                                      = remote.roles(token, app)
  override def passwordResetLink(token: String, app: String, request: RequestPasswordResetLink)       = remote.passwordResetLink(token, app, request)
  override def passwordChange(token: String, app: String, request: ChangePasswordRequest)             = remote.passwordChange(token, app, request)
  override def setPin(token: String, app: String, request: SetUserPin)                                = remote.setPin(token, app, request)
  override def validatePin(token: String, request: ValidateUserPin)                                   = remote.validatePin(token, request)
  override def impersonate(token: String, request: ImpersonationRequest)                              = remote.impersonate(token, request)
  override def managerGetAccounts(token: String, app: String)                                         = remote.managerGetAccounts(token, app)
  override def managerStoreAccount(token: String, app: String, request: StoreAccountRequest)          = remote.managerStoreAccount(token, app, request)
  override def managerRemoveAccount(token: String, app: String, account: Long)                        = remote.managerRemoveAccount(token, app, account)
  override def managerGetUsers(token: String, app: String, account: Long)                             = remote.managerGetUsers(token, app, account)
  override def managerStoreUser(token: String, app: String, account: Long, request: StoreUserRequest) = remote.managerStoreUser(token, app, account, request)
  override def managerRemoveUser(token: String, app: String, account: Long, code: String)             = remote.managerRemoveUser(token, app, account, code)

  override def managerSessions      (token: String, app: String, account: Long, user: String)                                = remote.managerSessions(token, app, account, user)
  override def managerRevokeSession (token: String, app: String, account: Long, user: String, session: String)               = remote.managerRevokeSession(token, app, account, user, session)
  override def managerRevokeSessions(token: String, app: String, account: Long, user: String)                                = remote.managerRevokeSessions(token, app, account, user)
  override def managerReissueApiKey (token: String, app: String, account: Long, user: String, request: ReissueApiKeyRequest) = remote.managerReissueApiKey(token, app, account, user, request)
  override def serviceUsers(serviceToken: String, app: String)                                        = remote.serviceUsers(serviceToken, app)
  override def serviceAccounts(serviceToken: String, app: String)                                     = remote.serviceAccounts(serviceToken, app)
}
