package morbid

import com.sun.net.httpserver.HttpServer
import guara.errors.ReturnUnifiedError
import morbid.legacy.*
import morbid.types.*
import zio.*
import zio.http.Client
import zio.test.*

import java.net.InetSocketAddress

object LegacySpec extends ZIOSpecDefault {

  private val account = CreateLegacyAccountRequest(AccountName.of("Acme"), "regular")
  private val user    = CreateLegacyUserRequest(AccountId.of(1), "Ana", Email.of("ana@acme.com.br"), "user")

  /** Legado que responde sempre o mesmo; None fecha a conexão sem responder. */
  private def legacyWith(reply: Option[(Int, String)]): ZIO[Scope, Throwable, LegacyClientConfig] = {

    def start = ZIO.attempt {
      val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
      server.createContext("/", exchange => {
        exchange.getRequestBody.readAllBytes
        reply.foreach { (code, text) =>
          exchange.sendResponseHeaders(code, text.length)
          exchange.getResponseBody.write(text.getBytes)
        }
        exchange.close()
      })
      server.start()
      server
    }

    ZIO.acquireRelease(start)(s => ZIO.succeed(s.stop(0))).map(s => LegacyClientConfig(s"http://127.0.0.1:${s.getAddress.getPort}"))
  }

  private def run[A](reply: Option[(Int, String)])(fn: LegacyMorbid => Task[A]): Task[Either[Throwable, A]] = ZIO.scoped {
    for
      cfg    <- legacyWith(reply)
      result <- ZIO.serviceWithZIO[LegacyMorbid](fn).provide(ZLayer.succeed(cfg), Client.default, Scope.default, LegacyMorbid.layer).either
    yield result
  }

  private def failedWith(result: Either[Throwable, Any], status: Int, code: Int) = result match
    case Left(e: ReturnUnifiedError) => e.status == status && e.code.contains(code) && !e.message.contains("SEGREDO")
    case _                           => false

  def spec =
    suite("LegacySpec")(
      test("reads the created account") {
        for
          result <- run(Some((200, """{"id":7,"name":"Acme"}""")))(_.createAccount(account))
        yield assertTrue(result == Right(LegacyAccount(AccountId.of(7), AccountName.of("Acme"))))
      },
      test("409 means the account or the user already exists") {
        for
          acc <- run(Some((409, "SEGREDO")))(_.createAccount(account))
          usr <- run(Some((409, "SEGREDO")))(_.createUser(user))
        yield assertTrue(failedWith(acc, 409, MorbidError.LegacyAccountExists), failedWith(usr, 409, MorbidError.LegacyUserExists))
      },
      test("5xx and dropped connections mean the legacy is unavailable") {
        for
          error   <- run(Some((500, "SEGREDO")))(_.createAccount(account))
          dropped <- run(None)(_.createAccount(account))
          find    <- run(Some((503, "SEGREDO")))(_.accountById(AccountId.of(1)))
        yield assertTrue(Seq(error, dropped, find).forall(failedWith(_, 502, MorbidError.LegacyUnavailable)))
      },
      test("other answers are refusals, without the legacy body in the message") {
        for
          refused <- run(Some((400, "SEGREDO")))(_.createAccount(account))
          broken  <- run(Some((200, "SEGREDO")))(_.createAccount(account))
        yield assertTrue(Seq(refused, broken).forall(failedWith(_, 502, MorbidError.LegacyError)))
      },
      test("404 on a lookup means not found") {
        for
          result <- run(Some((404, "SEGREDO")))(_.accountById(AccountId.of(1)))
        yield assertTrue(result == Right(None))
      },
    ) @@ TestAspect.withLiveClock
}
