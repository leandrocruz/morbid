package morbid

object legacy {

  import guara.errors.GuaraError
  import java.util.Date
  import morbid.MorbidError.*
  import morbid.types.{AccountId, AccountIdentifier, AccountName, Email, UserId}
  import zio.*
  import zio.http.*
  import zio.json.*

  case class LegacyAccount(id: AccountId, name: AccountName, identifier: Option[AccountIdentifier] = None)
  case class LegacyToken(token: String)
  case class LegacyUser(id: UserId, email: Email, account: LegacyAccount)

  case class CreateLegacyAccountRequest(name: AccountName, `type`: String, identifier: Option[AccountIdentifier] = None)
  case class CreateLegacyUserRequest(account: AccountId, name: String, email: Email, `type`: String, password: Option[String] = None) //matches legacy morbid CreateUserRequest

  case class LegacyClientConfig(url: String)

  object LegacyMorbid {
    val layer = ZLayer {
      for {
        cfg    <- ZIO.service[LegacyClientConfig]
        url    <- ZIO.fromEither(URL.decode(cfg.url))
        client <- ZIO.service[Client]
        scope  <- ZIO.service[Scope]
        _      <- ZIO.logInfo(s"Legacy Morbid URL is '${url.encode}'")
      } yield LegacyMorbidImpl(url, client, scope)
    }
  }

  trait LegacyMorbid {
    def accountById          (id: AccountId)                      : Task[Option[LegacyAccount]]
    def accountByIdentifier  (identifier: AccountIdentifier)      : Task[Option[LegacyAccount]]
    def createAccount        (request: CreateLegacyAccountRequest): Task[LegacyAccount]
    def createUser           (request: CreateLegacyUserRequest)   : Task[LegacyUser]
    def userByEmail          (email: Email)                       : Task[Option[LegacyUser]]
    def userById             (id: UserId)                         : Task[Option[LegacyUser]]
    def userByToken          (token: String)                      : Task[Option[LegacyUser]]
  }

  case class LegacyMorbidImpl(url: URL, client: Client, scope: Scope) extends LegacyMorbid {

    private val headers = Headers(Header.ContentType(MediaType.application.json))

    private def unavailable(cause: Throwable) = GuaraError.of(LegacyUnavailable, Status.BadGateway, "Legacy morbid (console4) is unavailable")(cause)

    /** Chama o legado e devolve o status e o corpo. Sem conexão ou sem resposta, falha com LegacyUnavailable. */
    private def call(request: ZClient[Any, Scope, Body, Throwable, Response] => ZIO[Scope, Throwable, Response]): Task[(Int, String)] = {
      val result = for
        response <- request(client.url(url))
        text     <- response.body.asString
      yield (response.status.code, text)

      result
        .provideSome(ZLayer.succeed(scope))
        .timeoutFail(Exception("Timeout calling legacy morbid"))(30.seconds)
        .tapError { err => ZIO.logError(s"Error calling legacy morbid: $err") }
        .mapError(unavailable)
    }

    // O corpo do legado vai só para o log: a mensagem do erro chega até a tela
    private def refused(message: String, code: Int, body: String): Task[Nothing] = {
      ZIO.logError(s"$message. Result code from legacy is $code. Body => $body") *>
      ZIO.fail {
        if code >= 500 then unavailable(Exception(s"Result code from legacy is $code"))
        else                GuaraError.of(LegacyError, Status.BadGateway, s"$message. Result code from legacy is $code")
      }
    }

    private def decode[T](what: String, body: String)(using JsonDecoder[T]): Task[T] = {
      ZIO.fromEither(body.fromJson[T]).catchAll { err =>
        ZIO.logError(s"Error parsing $what from body: $body. Cause: $err") *>
        ZIO.fail(GuaraError.of(LegacyError, Status.BadGateway, s"Error parsing $what from legacy morbid"))
      }
    }

    private def find[T](path: String, what: String, key: Any)(using JsonDecoder[T]): Task[Option[T]] = {
      call(_.get(path)).flatMap {
        case (404 , _)    => ZIO.none
        case (200 , text) => decode[T](what, text).map(Some(_))
        case (code, text) => refused(s"Error retrieving $what '$key'", code, text)
      }
    }

    override def userByEmail        (email: Email)                  = find[LegacyUser]   (s"/user/email/$email"                                  , "legacy user"   , email)
    override def userById           (id: UserId)                    = find[LegacyUser]   (s"/user/id/$id"                                        , "legacy user"   , id)
    override def userByToken        (token: String)                 = find[LegacyUser]   (s"/user/token/${java.net.URLEncoder.encode(token, "UTF-8")}", "legacy user", "token")
    override def accountById        (id: AccountId)                 = find[LegacyAccount](s"/account/id/$id"                                     , "legacy account", id)
    override def accountByIdentifier(identifier: AccountIdentifier) = find[LegacyAccount](s"/account/identifier/$identifier"                     , "legacy account", identifier)

    override def createUser(request: CreateLegacyUserRequest): Task[LegacyUser] = {
      call(_.addHeaders(headers).post("/user")(Body.fromString(request.toJson))).flatMap {
        case (200 , text) => decode[LegacyUser]("legacy user", text)
        case (409 , text) => ZIO.logWarning(s"Legacy user '${request.email}' already exists. Body => $text") *> GuaraError.fail(LegacyUserExists, Status.Conflict, s"User '${request.email}' already exists in legacy morbid (console4)")
        case (code, text) => refused(s"Error creating user '${request.email}' for account '${request.account}'", code, text)
      }
    }

    override def createAccount(request: CreateLegacyAccountRequest): Task[LegacyAccount] = {
      call(_.addHeaders(headers).post("/account")(Body.fromString(request.toJson))).flatMap {
        case (200 , text) => decode[LegacyAccount]("legacy account", text)
        case (409 , text) => ZIO.logWarning(s"Legacy account '${request.name}' already exists. Body => $text") *> GuaraError.fail(LegacyAccountExists, Status.Conflict, s"Account '${request.name}' already exists in legacy morbid (console4)")
        case (code, text) => refused(s"Error creating account '${request.name}'", code, text)
      }
    }
  }

  val format = java.text.SimpleDateFormat("yyyyMMdd'T'HHmmss")

  given JsonEncoder[Date]                     = JsonEncoder.string.contramap(format.format)
  given JsonDecoder[Date]                     = JsonDecoder.string.map(format.parse)
  given JsonCodec[LegacyAccount]              = DeriveJsonCodec.gen
  given JsonCodec[LegacyUser]                 = DeriveJsonCodec.gen
  given JsonCodec[LegacyToken]                = DeriveJsonCodec.gen
  given JsonCodec[CreateLegacyUserRequest]    = DeriveJsonCodec.gen
  given JsonCodec[CreateLegacyAccountRequest] = DeriveJsonCodec.gen
}