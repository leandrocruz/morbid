package morbid

import zio.*

object client {

  import guara.errors.ReturnUnifiedError
  import guara.uef
  import guara.uef.{UnifiedErrorFormat, given}
  import guara.utils.{parse, queryParams}
  import io.jsonwebtoken.{Jws, Jwts}
  import morbid.domain.*
  import morbid.domain.raw.*
  import morbid.domain.requests.{*, given}
  import morbid.domain.token.*
  import morbid.types.*
  import zio.http.*
  import zio.http.netty.NettyConfig
  import zio.json.*

  import zio.cache.{Cache, Lookup}

  import java.nio.charset.StandardCharsets
  import java.nio.file.{Files, Paths}
  import java.security.MessageDigest
  import java.time.{LocalDateTime, ZoneId, ZonedDateTime}
  import java.util.{Base64, HexFormat}
  import javax.crypto.spec.SecretKeySpec
  
  trait TokenHeader[T] {
    def headers(token: T): Headers
  }

  object TokenHeader {
    private def header(name: String, token: RawToken | ServiceToken) = Headers(Chunk(Header.Custom(name, token.string)))
    given TokenHeader[RawToken]     = header(morbid.MorbidHeaders.Token       , _)
    given TokenHeader[ServiceToken] = header(morbid.MorbidHeaders.ServiceToken, _)
  }

  trait MorbidClient {
    def proxy                   (request: Request)                                                                                                                           : Task[Response]
    def provision               (request: ProvisionRequest)                                                                                                                  : Task[Token]
    def provisionRaw            (request: ProvisionRequest)                                                                                                                  : Task[Response]
    def accountByIdentifier     (request: FindAccountByIdentifierRequest)                                                                                                    : Task[Option[RawAccount]]
    def tokenFrom               (token: RawToken)                                                                                                                            : Task[Token]
    def admins                  (account: Option[AccountId] = None)                                                         (using token: ServiceToken, app: ApplicationCode): Task[Seq[RawAccountAdmin]]
    def impersonateAccountAdmin (account: AccountId, magic: Magic)                                                          (using token: ServiceToken, app: ApplicationCode): Task[RawToken]
    def servicePasswordResetLink(request: RequestPasswordRequestLink)                                                       (using token: ServiceToken, app: ApplicationCode): Task[PasswordResetLink]
    def groups                                                                                                              (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawGroup]]
    def groupsByCode            (groups: Seq[GroupCode])                                                                    (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawGroup]]
    def groupByCode             (group: GroupCode)                                                                          (using token: RawToken, app: ApplicationCode)    : Task[Option[RawGroup]]
    def usersByGroupByCode      (group: GroupCode)                                                                          (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawUserEntry]]
    def groupsByUser            (request: GetUserGroupsRequest)                                                             (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawGroup]]
    def setUserGroups           (request: SetUserGroupsRequest)                                                             (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def users                                                                                                               (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawUserEntry]]
    def roles                                                                                                               (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawRole]]
    def storeGroup              (request: StoreGroupRequest)                                                                (using token: RawToken, app: ApplicationCode)    : Task[RawGroup]
    def removeGroup             (request: RemoveGroupRequest)                                                               (using token: RawToken, app: ApplicationCode)    : Task[Long]
    def storeUser               (request: StoreUserRequest)                                                                 (using token: RawToken, app: ApplicationCode)    : Task[RawUserEntry]
    def removeUser              (request: RemoveUserRequest)                                                                (using token: RawToken, app: ApplicationCode)    : Task[Long]
    def passwordResetLink       (request: RequestPasswordRequestLink)                                                       (using token: RawToken, app: ApplicationCode)    : Task[PasswordResetLink]
    def passwordChange          (request: ChangePasswordRequest)                                                            (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def setPin                  (request: SetUserPin)                                                                       (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def validatePin             (request: ValidateUserPin)                                                                  (using token: RawToken                      )    : Task[Boolean]
    def emailLoginLink          (request: LoginViaEmailLinkRequest)                                                         (using                  app: ApplicationCode)    : Task[LoginViaEmailLinkResponse]
    def managerGetUsers         (account: AccountId)                                                                        (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawUserEntry]]
    def managerCountUsers                                                                                                   (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawAccountUsers]]
    def managerStoreUser        (request: StoreUserRequest, account: AccountId)                                             (using token: RawToken, app: ApplicationCode)    : Task[RawUserEntry]
    def managerRemoveUser       (account: AccountId, code: UserCode)                                                        (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def managerGetAccounts                                                                                                  (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawAccount]]
    def managerStoreAccount     (request: StoreAccountRequest)                                                              (using token: RawToken, app: ApplicationCode)    : Task[RawAccount]
    def managerRemoveAccount    (account: AccountId)                                                                        (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def managerSessions         (account: AccountId, user: UserCode)                                                        (using token: RawToken, app: ApplicationCode)    : Task[Seq[RawSession]]
    def managerRevokeSession    (account: AccountId, user: UserCode, id: SessionId)                                         (using token: RawToken, app: ApplicationCode)    : Task[Boolean]
    def managerRevokeSessions   (account: AccountId, user: UserCode)                                                        (using token: RawToken, app: ApplicationCode)    : Task[Long]
    def managerReissueApiKey    (account: AccountId, user: UserCode, request: ReissueApiKeyRequest = ReissueApiKeyRequest())(using token: RawToken, app: ApplicationCode)    : Task[ApiKeyIssued]
  }

  /**
   * app       : when set, tokenFrom asks morbid for that application only (GET /app/{app}/whoami) and fails with 403 when
   *             the user lacks it. Otherwise it gets every application of the account (POST /verify)
   * cacheTtl  : how long a resolved token is reused before asking morbid again. Bounds how long a revocation or a
   *             group/role/plan change takes to show up
   * cacheSize : maximum number of resolved tokens kept in memory
   */
  case class MorbidClientConfig(
    url       : String,
    mode      : String                  = "remote",
    key       : Option[String]          = None,
    timezone  : Option[String]          = None,
    app       : Option[ApplicationCode] = None,
    cacheTtl  : Duration                = 5.minutes,
    cacheSize : Int                     = 10000
  )

  /**
   * Tokens resolved by morbid, reused for `ttl`. Concurrent requests for the same token and app share one call to morbid.
   * Failures are not kept, so a token refused once (or a morbid outage) is retried on the next request.
   * Keys are sha-256 hashes, so raw tokens are not held as keys.
   */
  case class TokenCache(cache: Cache[(RawToken, Option[ApplicationCode]), Throwable, Token]) {
    /* zio-cache keeps a zero-ttl entry until the clock moves on, so a failure is dropped explicitly */
    def get(token: RawToken, app: Option[ApplicationCode]): Task[Token] = cache.get((token, app)).tapError(_ => cache.invalidate((token, app)))
  }

  object TokenCache {

    private def sha256(token: RawToken): String = {
      val digest = MessageDigest.getInstance("SHA-256").digest(token.string.getBytes(StandardCharsets.UTF_8))
      HexFormat.of().formatHex(digest)
    }

    def make(size: Int, ttl: Duration)(resolve: (RawToken, Option[ApplicationCode]) => Task[Token]): UIO[TokenCache] = {
      Cache
        .makeWithKey(size, Lookup((in: (RawToken, Option[ApplicationCode])) => resolve(in._1, in._2)))(
          timeToLive = exit => if exit.isSuccess then ttl else Duration.Zero,
          keyBy      = (token, app) => (sha256(token), app)
        )
        .map(TokenCache(_))
    }
  }

  object MorbidClient {

    // Dedicated Netty client for morbid. Built once at layer construction and
    // shared across every call — the whole Netty stack (event-loop group, boss
    // thread, DNS resolver) is created a single time instead of per request.
    //
    // Connection pool is disabled: every request opens a fresh TCP connection.
    // This kills the "peer-down" poisoning that used to survive a morbid
    // restart — the shared pool would hang on to now-dead connections and
    // every subsequent call would fail with "Connection refused" even after
    // morbid was back. With no pool, there is nothing to poison; the next
    // call just connects.
    //
    // DNS is cached with a short unknown-host TTL (5s) so a failed lookup
    // during a brief outage does not lock us out for the default 1 minute.
    // Successful lookups keep the default 10-minute TTL with background
    // refresh, which is fine for morbid's stable service address.
    private val dnsConfig: DnsResolver.Config =
      DnsResolver.Config(
        ttl                      = 10.minutes,
        unknownHostTtl           = 5.seconds,
        maxCount                 = 4096,
        maxConcurrentResolutions = 16,
        expireAction             = DnsResolver.ExpireAction.Refresh,
        refreshRate              = 2.seconds,
      )

    private val dedicatedClient: ZLayer[Any, Throwable, Client] =
      ZLayer.succeed(ZClient.Config.default.disabledConnectionPool) ++
      ZLayer.succeed(NettyConfig.defaultWithFastShutdown)           ++
      (ZLayer.succeed(dnsConfig) >>> DnsResolver.live) >>> Client.live

    val layer: ZLayer[MorbidClientConfig, Throwable, MorbidClient] = ZLayer.scoped {
      for {
        config <- ZIO.service[MorbidClientConfig]
        client <- dedicatedClient.build.map(_.get[Client])
        url    <- ZIO.fromEither(URL.decode(config.url))
        bare   =  RemoteMorbidClient(url, client, config.app)
        cache  <- TokenCache.make(config.cacheSize, config.cacheTtl)(bare.resolve)
        remote =  bare.copy(cache = Some(cache))
        _      <- ZIO.logInfo(s"Morbid client: mode '${config.mode}', app '${config.app.getOrElse("*")}', token cache ttl ${config.cacheTtl.render}, size ${config.cacheSize}")
        impl   <- config.mode match
          case "local" => LocalMorbidClient.make(config, remote)
          case _       => ZIO.succeed(remote)
      } yield impl
    }

    def fake(app: ApplicationCode) = ZLayer.succeed(FakeMorbidClient(app))
  }

  case class RemoteMorbidClient(base: URL, client: Client, app: Option[ApplicationCode] = None, cache: Option[TokenCache] = None) extends MorbidClient {

    case class SimpleToken(token: RawToken)

    given JsonEncoder[SimpleToken] = DeriveJsonEncoder.gen

    private val applicationJson = Headers(Chunk(Header.ContentType(MediaType("application", "json"))))
    private def auth[A](token: A)(using hdr: TokenHeader[A]): Headers = hdr.headers(token)

    // `batched` fully buffers the response body before returning. Using
    // `request` instead would give a streaming body bound to the client's
    // scope — by the time callers (e.g. narrowResponse in presto-api) read
    // it, the connection has been released and body.asString hangs.
    private def perform(request: Request): Task[Response] = {

      def whenUEF(response: Response) = {
        for
          uef <- response.body.parse[UnifiedErrorFormat]()
          _   <- ZIO.logError(s"Erro calling morbid: ${uef.message} (code:${uef.code}, status:${uef.status})")
          _   <- ZIO.logError(uef.trace.getOrElse("NO TRACE"))
          _   <- ZIO.fail(ReturnUnifiedError(message = uef.message, status = uef.status, code = uef.code))
        yield ()
      }

      for
        _     <- ZIO.logInfo(s"Calling '${request.url.encode}'")
        res   <- client.batched(request)
        isUEF =  res.headers.exists(uef.isUEFHeader)
        _     <- ZIO.logInfo(s"Result is ${res.status.code} (uef ? $isUEF)")
        _     <- ZIO.when(isUEF) { whenUEF(res) }
      yield res
    }

    override def proxy(request: Request): Task[Response] = {
      for
        resp <- perform(request.copy(url = base ++ request.url))
      yield resp
    }

    private def exec[T](auth: Headers, req: Request)(using dec: JsonDecoder[T]): Task[T] = {

      def handleParseError(res: Response, body: String)(error: String) = {
        ReturnUnifiedError(
          message = s"Error parsing morbid server response: '$error'",
          status  = res.status.code,
          cause   = Some(Exception(s"Morbid '${req.url.encode}' returned ${res.status.code}: $body"))
        )
      }

      def mapError(cause: Throwable) = {
        cause match
          case rue: ReturnUnifiedError => rue
          case other                   =>
            ReturnUnifiedError(
              message = s"Error calling Morbid '${req.url.encode}'",
              cause   = Some(cause)
            )
      }

      for
        res    <- perform(req.copy(headers = req.headers ++ auth)).mapError(mapError)
        str    <- res.body.asString
        result <- ZIO.fromEither(str.fromJson[T]).mapError(handleParseError(res, str))
      yield result
    }

    private def delete[T] (auth: Headers, url: URL)        (using dec: JsonDecoder[T])                     : Task[T] = exec(auth, Request.delete(url))
    private def get [T]   (auth: Headers, url: URL)        (using dec: JsonDecoder[T])                     : Task[T] = exec(auth, Request.get(url))
    private def post[R, T](auth: Headers, url: URL, req: R)(using dec: JsonDecoder[T], enc: JsonEncoder[R]): Task[T] = exec(auth, Request.post(url, Body.fromString(req.toJson)).copy(headers = applicationJson))


    // The route returns the encoded JWT as a plain-text body (like /swap), so this reads the
    // body directly rather than JSON-decoding it. `perform` still surfaces UEF errors as failures.
    override def impersonateAccountAdmin(account: AccountId, magic: Magic)(using token: ServiceToken, app: ApplicationCode): Task[RawToken] = {
      val url = base / "service" / "app" / ApplicationCode.value(app) / "account" / AccountId.value(account).toString / "impersonate-admin"
      for
        res     <- perform(Request.post(url, Body.fromString(ImpersonateAccountAdminRequest(magic).toJson)).copy(headers = applicationJson ++ auth(token)))
        encoded <- res.body.asString
      yield RawToken.of(encoded)
    }

    override def provisionRaw            (request: ProvisionRequest)                                                                      = perform(Request.post(base / "provision", Body.fromString(request.toJson)).copy(headers = applicationJson))
    override def provision               (request: ProvisionRequest)                                                                      = post[ProvisionRequest, Token]                             (Headers.empty, base / "provision", request)
    override def tokenFrom               (token: RawToken)                                                                                = cache.fold(resolve(token, app))(_.get(token, app))
    override def accountByIdentifier     (request: FindAccountByIdentifierRequest)                                                        = post[FindAccountByIdentifierRequest, Option[RawAccount]]  (Headers.empty, base / "account" / "by-identifier", request)
    override def admins                  (account: Option[AccountId] = None)            (using token: ServiceToken, app: ApplicationCode) = get[Seq[RawAccountAdmin]]                                 (auth(token)  , (base / "service" / "app" / ApplicationCode.value(app) / "admins").queryParams(account.map(acc => QueryParams("account" -> Chunk(AccountId.value(acc).toString))).getOrElse(QueryParams.empty)))
    override def groupByCode             (group: GroupCode)                             (using token: RawToken    , app: ApplicationCode) = get [Option[RawGroup]]                                    (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "group")
    override def storeGroup              (request: StoreGroupRequest)                   (using token: RawToken    , app: ApplicationCode) = post[StoreGroupRequest, RawGroup]                         (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "group", request)
    override def removeGroup             (request: RemoveGroupRequest)                  (using token: RawToken    , app: ApplicationCode) = post[RemoveGroupRequest, Long]                            (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "group" / "delete", request)
    override def groups                                                                 (using token: RawToken    , app: ApplicationCode) = get [Seq[RawGroup]]                                       (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "groups")
    override def groupsByCode            (groups: Seq[GroupCode])                       (using token: RawToken    , app: ApplicationCode) = get [Seq[RawGroup]]                                       (auth(token)  , (base / "app" / ApplicationCode.value(app) / "groups").queryParams(QueryParams(Map("code" -> Chunk.fromIterator(groups.map(GroupCode.value).iterator)))))
    override def usersByGroupByCode      (group: GroupCode)                             (using token: RawToken    , app: ApplicationCode) = get [Seq[RawUserEntry]]                                   (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "group" / GroupCode.value(group) / "users")
    override def groupsByUser            (request: GetUserGroupsRequest)                (using token: RawToken    , app: ApplicationCode) = post[GetUserGroupsRequest, Seq[RawGroup]]                 (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "user"  / "groups" / "find", request)
    override def setUserGroups           (request: SetUserGroupsRequest)                (using token: RawToken    , app: ApplicationCode) = post[SetUserGroupsRequest, Boolean]                       (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "user"  / "groups", request)
    override def storeUser               (request: StoreUserRequest)                    (using token: RawToken    , app: ApplicationCode) = post[StoreUserRequest, RawUserEntry]                      (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "user", request)
    override def removeUser              (request: RemoveUserRequest)                   (using token: RawToken    , app: ApplicationCode) = post[RemoveUserRequest, Long]                             (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "user" / "delete", request)
    override def users                                                                  (using token: RawToken    , app: ApplicationCode) = get [Seq[RawUserEntry]]                                   (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "users")
    override def roles                                                                  (using token: RawToken    , app: ApplicationCode) = get [Seq[RawRole]]                                        (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "roles")
    override def passwordResetLink       (request: RequestPasswordRequestLink)          (using token: RawToken    , app: ApplicationCode) = post[RequestPasswordRequestLink, PasswordResetLink]       (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "password" / "reset", request)
    override def servicePasswordResetLink(request: RequestPasswordRequestLink)          (using token: ServiceToken, app: ApplicationCode) = post[RequestPasswordRequestLink, PasswordResetLink]       (auth(token)  ,  base / "service" / "app" / ApplicationCode.value(app) / "password" / "reset", request)
    override def passwordChange          (request: ChangePasswordRequest)               (using token: RawToken    , app: ApplicationCode) = post[ChangePasswordRequest, Boolean]                      (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "password" / "change", request)
    override def setPin                  (request: SetUserPin)                          (using token: RawToken    , app: ApplicationCode) = post[SetUserPin, Boolean]                                 (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "user" / "pin", request)
    override def validatePin             (request: ValidateUserPin)                     (using token: RawToken                          ) = post[ValidateUserPin, Boolean]                            (auth(token)  ,  base                                      / "user" / "pin" / "validate", request)
    override def emailLoginLink          (request: LoginViaEmailLinkRequest)            (using                      app: ApplicationCode) = post[LoginViaEmailLinkRequest, LoginViaEmailLinkResponse] (Headers.empty,  base / "app" / ApplicationCode.value(app) / "login" / "email", request)
    override def managerGetUsers         (account: AccountId)                           (using token: RawToken    , app: ApplicationCode) = get[Seq[RawUserEntry]]                                    (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString / "users")
    override def managerCountUsers                                                      (using token: RawToken    , app: ApplicationCode) = get[Seq[RawAccountUsers]]                                 (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "users" / "count")
    override def managerStoreUser        (request: StoreUserRequest, account: AccountId)(using token: RawToken    , app: ApplicationCode) = post[StoreUserRequest, RawUserEntry]                      (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString / "user", request)
    override def managerRemoveUser       (account: AccountId, code: UserCode)           (using token: RawToken    , app: ApplicationCode) = delete[Boolean]                                           (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString / "user" / UserCode.value(code))
    override def managerGetAccounts                                                     (using token: RawToken    , app: ApplicationCode) = get[Seq[RawAccount]]                                      (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "accounts")
    override def managerStoreAccount     (request: StoreAccountRequest)                 (using token: RawToken    , app: ApplicationCode) = post[StoreAccountRequest, RawAccount]                     (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "account", request)
    override def managerRemoveAccount    (account: AccountId)                           (using token: RawToken    , app: ApplicationCode) = delete[Boolean]                                           (auth(token)  ,  base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString)

    private def userUrl(account: AccountId, user: UserCode)(using app: ApplicationCode) = base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString / "user" / UserCode.value(user)

    override def managerSessions      (account: AccountId, user: UserCode)                (using token: RawToken, app: ApplicationCode) = get   [Seq[RawSession]]                    (auth(token), userUrl(account, user) / "sessions")
    override def managerRevokeSession (account: AccountId, user: UserCode, id: SessionId) (using token: RawToken, app: ApplicationCode) = delete[Boolean]                            (auth(token), userUrl(account, user) / "sessions" / SessionId.value(id))
    override def managerRevokeSessions(account: AccountId, user: UserCode)                (using token: RawToken, app: ApplicationCode) = delete[Long]                               (auth(token), userUrl(account, user) / "sessions")
    override def managerReissueApiKey (account: AccountId, user: UserCode, request: ReissueApiKeyRequest)(using token: RawToken, app: ApplicationCode) =
      post[ReissueApiKeyRequest, ApiKeyIssued](auth(token), base / "app" / ApplicationCode.value(app) / "manager" / "account" / AccountId.value(account).toString / "api-keys" / UserCode.value(user) / "reissue", request)

    /**
     * Asks morbid for the caller's current Token, without the cache. With `app`, only that application (403 when the
     * user lacks it); without, every application of the account. 403 (revoked, expired, unknown user) comes back as
     * a ReturnUnifiedError with status 403
     */
    def resolve(token: RawToken, app: Option[ApplicationCode]): Task[Token] = {
      app match
        case Some(code) => get [Token]              (auth(token), base / "app" / ApplicationCode.value(code) / "whoami")
        case None       => post[SimpleToken, Token] (auth(token), base / "verify", SimpleToken(token))
    }
  }

  /**
   * Checks a token locally (signature and expiration) before anyone asks morbid about it, so forged or expired tokens
   * never leave the service. Groups, roles and plans are never read from the token: they always come from morbid.
   */
  case class LocalTokenCheck(parser: io.jsonwebtoken.JwtParser, zone: ZoneId) {

    // Mirrors the morbid server, which answers token verification
    // failures (expired, bad signature, malformed) with a 403 — a plain
    // Exception here would be rendered by guara as a 500.
    private def forbidden(cause: Throwable) =
      ReturnUnifiedError(
        message = s"Error verifying token: ${cause.getMessage}",
        status  = Status.Forbidden.code,
        code    = Some(MorbidError.Forbidden),
        cause   = Some(cause)
      )

    def check(token: RawToken): Task[Unit] = {

      /* v1 carries the whole Token as payload and its own `expires`. jjwt checks `exp` of v2 tokens while parsing */
      def checkV1(generic: io.jsonwebtoken.Jwt[?, ?]): Task[Unit] = {
        for
          str     <- ZIO.attempt(new String(generic.accept(Jws.CONTENT).getPayload))
          expires <- ZIO.fromEither(str.fromJson[Token]).mapBoth(new Exception(_), _.expires)
          now     <- Clock.localDateTime
          _       <- ZIO.when(expires.exists(now.atZone(zone).isAfter)) { ZIO.fail(Exception(s"Token is expired since '${expires.getOrElse("???")}'")) }
        yield ()
      }

      val verify =
        for
          _       <- ZIO.logDebug("Verifying token locally")
          generic <- ZIO.attempt(parser.parse(token.string))
          version =  Option(generic.getHeader.get("version")).map(_.toString).getOrElse("v1")
          _       <- if version == "v2" then ZIO.attempt(generic.accept(Jws.CLAIMS)).unit else checkV1(generic)
        yield ()

      verify.mapError(forbidden)
    }
  }

  case class LocalMorbidClient(check: LocalTokenCheck, remote: RemoteMorbidClient) extends MorbidClient {

    override def tokenFrom(token: RawToken): Task[Token] = check.check(token) *> remote.tokenFrom(token)

    override def proxy                  (request: Request)                                                                                                   = remote.proxy(request)
    override def provision              (request: ProvisionRequest)                                                                                          = remote.provision(request)
    override def provisionRaw           (request: ProvisionRequest)                                                                                          = remote.provisionRaw(request)
    override def accountByIdentifier    (request: FindAccountByIdentifierRequest)                                                                            = remote.accountByIdentifier(request)
    override def admins                 (account: Option[AccountId] = None)                                (using token: ServiceToken, app: ApplicationCode) = remote.admins(account)
    override def impersonateAccountAdmin(account: AccountId, magic: Magic)                                 (using token: ServiceToken, app: ApplicationCode) = remote.impersonateAccountAdmin(account, magic)
    override def groups                                                                                    (using token: RawToken, app: ApplicationCode)     = remote.groups
    override def groupsByCode           (groups: Seq[GroupCode])                                           (using token: RawToken, app: ApplicationCode)     = remote.groupsByCode(groups)
    override def groupByCode            (group: GroupCode)                                                 (using token: RawToken, app: ApplicationCode)     = remote.groupByCode(group)
    override def usersByGroupByCode     (group: GroupCode)                                                 (using token: RawToken, app: ApplicationCode)     = remote.usersByGroupByCode(group)
    override def groupsByUser           (request: GetUserGroupsRequest)                                    (using token: RawToken, app: ApplicationCode)     = remote.groupsByUser(request)
    override def setUserGroups          (request: SetUserGroupsRequest)                                    (using token: RawToken, app: ApplicationCode)     = remote.setUserGroups(request)
    override def users                                                                                     (using token: RawToken, app: ApplicationCode)     = remote.users
    override def roles                                                                                     (using token: RawToken, app: ApplicationCode)     = remote.roles
    override def storeGroup             (request: StoreGroupRequest)                                       (using token: RawToken, app: ApplicationCode)     = remote.storeGroup(request)
    override def removeGroup            (request: RemoveGroupRequest)                                      (using token: RawToken, app: ApplicationCode)     = remote.removeGroup(request)
    override def storeUser              (request: StoreUserRequest)                                        (using token: RawToken, app: ApplicationCode)     = remote.storeUser(request)
    override def removeUser             (request: RemoveUserRequest)                                       (using token: RawToken, app: ApplicationCode)     = remote.removeUser(request)
    override def passwordResetLink      (request: RequestPasswordRequestLink)                              (using token: RawToken, app: ApplicationCode)     = remote.passwordResetLink(request)
    override def servicePasswordResetLink(request: RequestPasswordRequestLink)                             (using token: ServiceToken, app: ApplicationCode) = remote.servicePasswordResetLink(request)
    override def passwordChange         (request: ChangePasswordRequest)                                   (using token: RawToken, app: ApplicationCode)     = remote.passwordChange(request)
    override def setPin                 (request: SetUserPin)                                              (using token: RawToken, app: ApplicationCode)     = remote.setPin(request)
    override def validatePin            (request: ValidateUserPin)                                         (using token: RawToken                      )     = remote.validatePin(request)
    override def emailLoginLink         (request: LoginViaEmailLinkRequest)                                (using                  app: ApplicationCode)     = remote.emailLoginLink(request)
    override def managerGetUsers        (account: AccountId)                                               (using token: RawToken, app: ApplicationCode)     = remote.managerGetUsers(account)
    override def managerCountUsers                                                                         (using token: RawToken, app: ApplicationCode)     = remote.managerCountUsers
    override def managerStoreUser       (request: StoreUserRequest, account: AccountId)                    (using token: RawToken, app: ApplicationCode)     = remote.managerStoreUser(request, account)
    override def managerRemoveUser      (account: AccountId, code: UserCode)                               (using token: RawToken, app: ApplicationCode)     = remote.managerRemoveUser(account, code)
    override def managerGetAccounts                                                                        (using token: RawToken, app: ApplicationCode)     = remote.managerGetAccounts
    override def managerStoreAccount    (request: StoreAccountRequest)                                     (using token: RawToken, app: ApplicationCode)     = remote.managerStoreAccount(request)
    override def managerRemoveAccount   (account: AccountId)                                               (using token: RawToken, app: ApplicationCode)     = remote.managerRemoveAccount(account)
    override def managerSessions        (account: AccountId, user: UserCode)                               (using token: RawToken, app: ApplicationCode)     = remote.managerSessions(account, user)
    override def managerRevokeSession   (account: AccountId, user: UserCode, id: SessionId)                (using token: RawToken, app: ApplicationCode)     = remote.managerRevokeSession(account, user, id)
    override def managerRevokeSessions  (account: AccountId, user: UserCode)                               (using token: RawToken, app: ApplicationCode)     = remote.managerRevokeSessions(account, user)
    override def managerReissueApiKey   (account: AccountId, user: UserCode, request: ReissueApiKeyRequest)(using token: RawToken, app: ApplicationCode)     = remote.managerReissueApiKey(account, user, request)
  }

  object LocalMorbidClient {
    def make(config: MorbidClientConfig, remote: RemoteMorbidClient): Task[LocalMorbidClient] = {
      for
        path    <- ZIO.fromOption(config.key).orElseFail(Exception("MorbidClientConfig.key is required for local mode"))
        zone    =  ZoneId.of(config.timezone.getOrElse("America/Sao_Paulo"))
        _       <- ZIO.logInfo(s"Loading JWT key from '$path' for local token verification")
        bytes   <- ZIO.attempt(Files.readAllBytes(Paths.get(path)))
        decoded <- ZIO.attempt(Base64.getDecoder.decode(bytes))
        key     =  new SecretKeySpec(decoded, 0, decoded.length, "HmacSHA512")
        parser  =  Jwts.parser().verifyWith(key).build()
      yield LocalMorbidClient(LocalTokenCheck(parser, zone), remote)
    }
  }

  case class FakeMorbidClient(appcode: ApplicationCode) extends MorbidClient {

    private val _adm = RawRole(
      id          = RoleId.of(1),
      created     = LocalDateTime.now(),
      deleted     = None,
      code        = RoleCode.of("adm"),
      name        = RoleName.of("Admin"),
      permissions = Seq.empty
    )

    private val _groups = Seq(
      RawGroup(GroupId.of(1), LocalDateTime.now(), None, GroupCode.of("admin"), GroupName.of("Admin"), roles = Seq(_adm)),
      RawGroup(GroupId.of(2), LocalDateTime.now(), None, GroupCode.of("all"), GroupName.of("All")),
      RawGroup(GroupId.of(3), LocalDateTime.now(), None, GroupCode.of("g0"), GroupName.of("Group 0")),
    )

    private val _users = Seq(
      RawUserEntry(UserId.of(1), LocalDateTime.now(), None, AccountId.of(1), None, code = UserCode.of("usr1"), active = true, Email.of("usr1@email.com")),
      RawUserEntry(UserId.of(2), LocalDateTime.now(), None, AccountId.of(1), None, code = UserCode.of("usr2"), active = true, Email.of("usr2@email.com")),
      RawUserEntry(UserId.of(3), LocalDateTime.now(), None, AccountId.of(1), None, code = UserCode.of("usr3"), active = true, Email.of("usr3@email.com"))
    )

    override def admins                  (account: Option[AccountId] = None)(using token: ServiceToken, app: ApplicationCode)   = ZIO.succeed(Seq.empty)
    override def impersonateAccountAdmin (account: AccountId, magic: Magic) (using token: ServiceToken, app: ApplicationCode)   = ZIO.succeed(RawToken.of("fake-impersonation-token"))
    override def validatePin             (request: ValidateUserPin)         (using token: RawToken)                             = ZIO.succeed(true)
    override def groups                                                     (using token: RawToken, app: ApplicationCode)       = ZIO.succeed(_groups)
    override def users                                                      (using token: RawToken, app: ApplicationCode)       = ZIO.succeed(_users)
    override def groupByCode             (group: GroupCode)                 (using token: RawToken, app: ApplicationCode)       = ZIO.succeed(_groups.find(_.code == group))
    override def groupsByCode            (groups: Seq[GroupCode])           (using token: RawToken, app: ApplicationCode)       = ZIO.succeed { _groups.filter(g => groups.contains(g.code)) }
    override def proxy                   (request: Request)                                                                     = ZIO.fail(Exception("TODO"))
    override def provision               (request: ProvisionRequest)                                                            = ZIO.fail(Exception("TODO"))
    override def provisionRaw            (request: ProvisionRequest)                                                            = ZIO.fail(Exception("TODO"))
    override def accountByIdentifier     (request: FindAccountByIdentifierRequest)                                              = ZIO.fail(Exception("TODO"))
    override def usersByGroupByCode      (group: GroupCode)                   (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def groupsByUser            (request: GetUserGroupsRequest)      (using token: RawToken, app: ApplicationCode)     = ZIO.succeed(_groups)
    override def setUserGroups           (request: SetUserGroupsRequest)      (using token: RawToken, app: ApplicationCode)     = ZIO.succeed(true)
    override def roles                                                        (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def storeGroup              (request: StoreGroupRequest)         (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def storeUser               (request: StoreUserRequest)          (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def setPin                  (request: SetUserPin)                (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def passwordResetLink       (request: RequestPasswordRequestLink)(using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def servicePasswordResetLink(request: RequestPasswordRequestLink)(using token: ServiceToken, app: ApplicationCode) = ZIO.fail(Exception("TODO"))
    override def removeGroup             (request: RemoveGroupRequest)        (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def removeUser              (request: RemoveUserRequest)         (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))
    override def emailLoginLink          (request: LoginViaEmailLinkRequest)  (using app: ApplicationCode)                      = ZIO.fail(Exception("TODO"))
    override def passwordChange          (request: ChangePasswordRequest)     (using token: RawToken, app: ApplicationCode)     = ZIO.fail(Exception("TODO"))

    override def tokenFrom(token: RawToken): Task[Token] = ZIO.attempt {

      val app = CompactApplication(
        id      = ApplicationId.of(1),
        code    = appcode,
        groups  = _groups.map(CompactGroup.of)
      )

      Token(
        created = ZonedDateTime.now(),
        expires = None,
        user    = CompactUser(
          applications = Seq(app),
          details = RawUserDetails(
            tenant      = TenantId.of(1),
            tenantCode  = TenantCode.of("T1"),
            account     = AccountId.of(1),
            accountCode = AccountCode.of("acc1"),
            id          = UserId.of(1),
            code        = UserCode.of("usr1"),
            created     = LocalDateTime.now(),
            deleted     = None,
            kind        = None,
            active      = true,
            email       = Email.of("usr1@email.com")
          ),
        )
      )
    }
    
    override def managerGetUsers     (account: AccountId)                                               (using token: RawToken, app: ApplicationCode) = ???
    override def managerCountUsers                                                                      (using token: RawToken, app: ApplicationCode) = ???
    override def managerStoreUser    (request: StoreUserRequest, account: AccountId)                    (using token: RawToken, app: ApplicationCode) = ???
    override def managerRemoveUser   (account: AccountId, code: UserCode)                               (using token: RawToken, app: ApplicationCode) = ???
    override def managerGetAccounts                                                                     (using token: RawToken, app: ApplicationCode) = ???
    override def managerStoreAccount (request: StoreAccountRequest)                                     (using token: RawToken, app: ApplicationCode) = ???
    override def managerRemoveAccount(account: AccountId)                                               (using token: RawToken, app: ApplicationCode) = ???
    override def managerSessions     (account: AccountId, user: UserCode)                               (using token: RawToken, app: ApplicationCode) = ZIO.succeed(Seq.empty)
    override def managerRevokeSession(account: AccountId, user: UserCode, id: SessionId)                (using token: RawToken, app: ApplicationCode) = ZIO.succeed(true)
    override def managerRevokeSessions(account: AccountId, user: UserCode)                              (using token: RawToken, app: ApplicationCode) = ZIO.succeed(0L)
    override def managerReissueApiKey(account: AccountId, user: UserCode, request: ReissueApiKeyRequest)(using token: RawToken, app: ApplicationCode) = ZIO.fail(Exception("TODO"))
  }
}