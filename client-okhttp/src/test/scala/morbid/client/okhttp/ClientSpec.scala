package morbid.client.okhttp

import com.sun.net.httpserver.{HttpExchange, HttpServer}
import io.jsonwebtoken.Jwts
import org.scalatest.funsuite.AnyFunSuite

import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.SecureRandom
import java.time.{LocalDateTime, ZonedDateTime}
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.{ConcurrentLinkedQueue, Executors}
import java.util.{Base64, Date}
import javax.crypto.spec.SecretKeySpec
import scala.collection.JavaConverters._
import scala.concurrent.duration._
import scala.concurrent.{Await, ExecutionContext, Future, Promise}
import scala.util.Try

class ClientSpec extends AnyFunSuite {

  private implicit val ec: ExecutionContext = ExecutionContext.fromExecutor(Executors.newFixedThreadPool(8))

  private def await[T](f: Future[T]): T = Await.result(f, 10.seconds)

  private def token(email: String, apps: Seq[String] = Seq("presto")) = Token(
    created = ZonedDateTime.now(),
    expires = Some(ZonedDateTime.now().plusDays(1)),
    user    = CompactUser(
      details      = RawUserDetails(id = 1, created = LocalDateTime.now(), tenant = 1, tenantCode = "t1", account = 1, accountCode = "acc1", active = true, code = "u1", email = email),
      applications = apps.zipWithIndex.map { case (code, i) => CompactApplication(i.toLong, code) }
    )
  )

  // --- TokenCache ---

  private class Clock { @volatile var now = 0L }

  private def cache(ttl: FiniteDuration = 5.minutes, size: Int = 100, clock: Clock = new Clock) =
    new TokenCache(ttl, size, () => clock.now)

  test("TokenCache reuses a verified token within the ttl and asks again after it") {
    val clock = new Clock
    val c     = cache(clock = clock)
    val calls = new AtomicInteger()
    def resolve = Future { calls.incrementAndGet(); Right(token("a@acme.com")) }

    await(c.get("tk", Some("presto"))(resolve))
    await(c.get("tk", Some("presto"))(resolve))
    assert(calls.get == 1)

    clock.now += (5.minutes + 1.second).toNanos
    await(c.get("tk", Some("presto"))(resolve))
    assert(calls.get == 2)
  }

  test("TokenCache keeps one entry per app") {
    val c     = cache()
    val calls = new AtomicInteger()
    def resolve = Future { calls.incrementAndGet(); Right(token("a@acme.com")) }

    await(c.get("tk", Some("presto"))(resolve))
    await(c.get("tk", None)(resolve))
    assert(calls.get == 2)
  }

  test("TokenCache does not keep failures (Left, failed Future or thrown exception)") {
    val c     = cache()
    val calls = new AtomicInteger()

    def left: Future[Either[Throwable, Token]] = Future { calls.incrementAndGet(); Left(MorbidHttpException(403, "revoked")) }
    def failed: Future[Either[Throwable, Token]] = { calls.incrementAndGet(); Future.failed(new RuntimeException("down")) }
    def thrown: Future[Either[Throwable, Token]] = { calls.incrementAndGet(); throw new RuntimeException("boom") }

    assert(await(c.get("tk", None)(left)).isLeft)
    assert(await(c.get("tk", None)(left)).isLeft)
    assert(await(c.get("tk", None)(failed)).isLeft)
    assert(await(c.get("tk", None)(thrown)).isLeft)
    Thread.sleep(50) /* removal runs on completion */
    assert(calls.get == 4)
    assert(c.size == 0)
  }

  test("TokenCache makes a single call for concurrent requests of the same token") {
    val c       = cache()
    val calls   = new AtomicInteger()
    val pending = Promise[Either[Throwable, Token]]()
    def resolve = { calls.incrementAndGet(); pending.future }

    val all = Future.sequence((1 to 20).map(_ => Future(c.get("tk", Some("presto"))(resolve)).flatten))
    Thread.sleep(100)
    pending.success(Right(token("a@acme.com")))
    val results = await(all)

    assert(calls.get == 1)
    assert(results.distinct.size == 1)
  }

  test("TokenCache stays within its size") {
    val clock = new Clock
    val c     = cache(size = 2, clock = clock)
    (1 to 10).foreach { i => await(c.get(s"tk$i", None)(Future.successful(Right(token("a@acme.com"))))) }
    assert(c.size <= 2)
  }

  // --- Clients against a stub morbid ---

  private val keyBytes = { val b = new Array[Byte](64); new SecureRandom().nextBytes(b); b }
  private val key      = new SecretKeySpec(keyBytes, "HmacSHA512")
  private val Revoked  = "revoked"

  private def v2(sid: String, key: SecretKeySpec = key, expires: ZonedDateTime = ZonedDateTime.now().plusHours(1)) =
    Jwts.builder().header().add("version", "v2").and()
      .id(sid).subject("1").issuedAt(new Date()).expiration(Date.from(expires.toInstant))
      .claim("acc", 1L).claim("ten", 1L)
      .signWith(key).compact()

  private def v1(expires: ZonedDateTime) =
    Jwts.builder().header().contentType("application/json").add("version", "v1").and()
      .content(Json.encode(token("a@acme.com").copy(expires = Some(expires))))
      .signWith(key).compact()

  private class Stub {
    val hits   = new ConcurrentLinkedQueue[String]()
    val server = HttpServer.create(new InetSocketAddress("localhost", 0), 0)

    private def reply(ex: HttpExchange, status: Int, body: String): Unit = {
      val bytes = body.getBytes(StandardCharsets.UTF_8)
      ex.sendResponseHeaders(status, bytes.length)
      ex.getResponseBody.write(bytes)
      ex.close()
    }

    server.createContext("/", (ex: HttpExchange) => {
      val path = ex.getRequestURI.getPath
      val raw  = Option(ex.getRequestHeaders.getFirst(Headers.MorbidToken)).getOrElse("")
      val sid  = Try(Jwts.parser().verifyWith(key).build().parseSignedClaims(raw).getPayload.getId).getOrElse("")
      hits.add(s"${ex.getRequestMethod} $path")
      if      (raw.isEmpty)                  reply(ex, 401, "missing token")
      else if (sid == Revoked)               reply(ex, 403, """{"message":"Session was revoked","status":403}""")
      else if (path == "/app/presto/whoami") reply(ex, 200, Json.encode(token("a@acme.com", Seq("presto"))))
      else if (path == "/verify")            reply(ex, 200, Json.encode(token("a@acme.com", Seq("presto", "console"))))
      else                                   reply(ex, 404, "")
    })
    server.start()

    val url = s"http://localhost:${server.getAddress.getPort}"

    def calls: Seq[String] = hits.asScala.toSeq
    def stop(): Unit       = server.stop(0)
  }

  private def withStub(f: Stub => Unit): Unit = {
    val stub = new Stub
    try f(stub) finally stub.stop()
  }

  private def local(remote: RemoteMorbidClient) = {
    val file = Files.createTempFile("morbid-key", ".b64")
    Files.write(file, Base64.getEncoder.encode(keyBytes))
    new LocalMorbidClient(file.toString, "America/Sao_Paulo", remote)
  }

  test("RemoteMorbidClient with an app verifies through /app/{app}/whoami once and then serves from the cache") {
    withStub { stub =>
      val client = new RemoteMorbidClient(stub.url, app = Some("presto"))
      val raw    = v2("s1")
      val first  = await(client.verify(raw))
      val second = await(client.verify(raw))
      assert(first.right.get.user.applications.map(_.code) == Seq("presto"))
      assert(first == second)
      assert(stub.calls == Seq("GET /app/presto/whoami"))
    }
  }

  test("RemoteMorbidClient without an app verifies through /verify") {
    withStub { stub =>
      val client = new RemoteMorbidClient(stub.url)
      val result = await(client.verify(v2("s1")))
      assert(result.right.get.user.applications.size == 2)
      assert(stub.calls == Seq("POST /verify"))
    }
  }

  test("a 403 from morbid is a Left(MorbidHttpException(403)) and is not cached") {
    withStub { stub =>
      val client = new RemoteMorbidClient(stub.url, app = Some("presto"))
      val raw    = v2(Revoked)
      val first  = await(client.verify(raw))
      Thread.sleep(50)
      val second = await(client.verify(raw))
      assert(first.left.toOption.collect { case e: MorbidHttpException => e.status }.contains(403))
      assert(second.isLeft)
      assert(stub.calls.size == 2)
    }
  }

  test("cacheTtl zero disables the cache") {
    withStub { stub =>
      val client = new RemoteMorbidClient(stub.url, app = Some("presto"), cacheTtl = Duration.Zero)
      val raw    = v2("s1")
      await(client.verify(raw))
      await(client.verify(raw))
      assert(stub.calls.size == 2)
    }
  }

  test("LocalMorbidClient accepts valid v1 and v2 tokens and gets the Token from morbid") {
    withStub { stub =>
      val client = local(new RemoteMorbidClient(stub.url))
      assert(await(client.verify(v2("s1"))).isRight)
      assert(await(client.verify(v1(ZonedDateTime.now().plusHours(1)))).isRight)
      assert(stub.calls == Seq("POST /verify", "POST /verify"))
    }
  }

  test("LocalMorbidClient refuses forged, expired and garbage tokens without calling morbid") {
    withStub { stub =>
      val other  = { val b = new Array[Byte](64); new SecureRandom().nextBytes(b); new SecretKeySpec(b, "HmacSHA512") }
      val client = local(new RemoteMorbidClient(stub.url))
      assert(await(client.verify(v2("s1", key = other))).isLeft)
      assert(await(client.verify(v2("s1", expires = ZonedDateTime.now().minusMinutes(1)))).isLeft)
      assert(await(client.verify(v1(ZonedDateTime.now().minusMinutes(1)))).isLeft)
      assert(await(client.verify("not-a-token")).isLeft)
      assert(stub.calls.isEmpty)
    }
  }

  test("LocalMorbidClient passes a revocation through") {
    withStub { stub =>
      val client = local(new RemoteMorbidClient(stub.url, app = Some("presto")))
      assert(await(client.verify(v2(Revoked))).isLeft)
      assert(stub.calls == Seq("GET /app/presto/whoami"))
    }
  }
}
