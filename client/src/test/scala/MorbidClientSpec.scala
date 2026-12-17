package morbid

import morbid.client.{MorbidClient, MorbidClientConfig}
import morbid.domain.raw.RawUserDetails
import morbid.domain.token.{CompactApplication, CompactUser, RawToken, Token}
import morbid.types.*
import guara.errors.ReturnUnifiedError
import guara.uef
import guara.uef.UnifiedErrorFormat
import guara.utils.Origin
import io.jsonwebtoken.Jwts
import zio.*
import zio.http.*
import zio.json.*
import zio.test.*

import java.nio.file.Files
import java.security.SecureRandom
import java.time.{LocalDateTime, ZonedDateTime}
import java.util.{Base64, Date}
import javax.crypto.spec.SecretKeySpec

/* MorbidClient.layer (local mode) against a stub morbid that answers /app/{app}/whoami and /verify */
object MorbidClientSpec extends ZIOSpecDefault {

  private val Presto = ApplicationCode.of("presto")
  private val keyBytes = {
    val bytes = new Array[Byte](64)
    new SecureRandom().nextBytes(bytes)
    bytes
  }
  private val key = new SecretKeySpec(keyBytes, "HmacSHA512")

  private def token(apps: Seq[ApplicationCode]) = Token(
    created = ZonedDateTime.now(),
    expires = Some(ZonedDateTime.now().plusDays(1)),
    user    = CompactUser(
      details      = RawUserDetails(UserId.of(1), LocalDateTime.now(), None, TenantId.of(1), TenantCode.of("t1"), AccountId.of(1), AccountCode.of("acc1"), None, true, UserCode.of("u1"), Email.of("u1@acme.com")),
      applications = apps.zipWithIndex.map((code, i) => CompactApplication(ApplicationId.of(i.toLong), code))
    )
  )

  private def v2(sid: String) = RawToken.of {
    Jwts.builder().header().add("version", "v2").and()
      .id(sid).subject("1").issuedAt(new Date()).expiration(Date.from(ZonedDateTime.now().plusHours(1).toInstant))
      .claim("acc", 1L).claim("ten", 1L)
      .signWith(key).compact()
  }

  private val Revoked = "revoked"

  private def forbidden = {
    given Origin = Origin.of("StubMorbid")
    uef.toResponse(UnifiedErrorFormat(Origin.of("StubMorbid"), "Session was revoked", status = 403, code = Some(MorbidError.Forbidden)))
  }

  /* Fails the request when the token header is missing, answers 403 for the revoked session */
  private def stub(hits: Ref[List[String]]) = Routes(
    Method.GET / "app" / zio.http.string("app") / "whoami" -> handler { (app: String, req: Request) =>
      val raw = req.headers.get(MorbidHeaders.Token).getOrElse("")
      hits.update(s"whoami:$app" :: _) *> ZIO.succeed {
        if raw.isEmpty                                  then Response.status(Status.Unauthorized)
        else if Jwts.parser().verifyWith(key).build().parseSignedClaims(raw).getPayload.getId == Revoked then forbidden
        else                                                 Response.json(token(Seq(ApplicationCode.of(app))).toJson)
      }
    },
    Method.POST / "verify" -> handler { (req: Request) =>
      hits.update("verify" :: _) *> ZIO.succeed(Response.json(token(Seq(Presto, ApplicationCode.of("console"))).toJson))
    }
  )

  private def withClient[A](app: Option[ApplicationCode])(f: (MorbidClient, Ref[List[String]]) => Task[A]) = {
    ZIO.scoped {
      for
        hits    <- Ref.make(List.empty[String])
        port    <- Server.install(stub(hits))
        keyFile <- ZIO.attempt(Files.createTempFile("morbid-key", ".b64"))
        _       <- ZIO.attempt(Files.write(keyFile, Base64.getEncoder.encode(keyBytes)))
        config  =  MorbidClientConfig(url = s"http://localhost:$port", mode = "local", key = Some(keyFile.toString), app = app)
        client  <- MorbidClient.layer.build.provideSome[Scope](ZLayer.succeed(config)).map(_.get[MorbidClient])
        result  <- f(client, hits)
      yield result
    }.provide(Server.defaultWith(_.onAnyOpenPort))
  }

  private def isForbidden(exit: Exit[Throwable, Any]) = exit match
    case Exit.Failure(cause) => cause.failureOption.exists {
                                  case rue: ReturnUnifiedError => rue.status == 403
                                  case _                       => false
                                }
    case Exit.Success(_)     => false

  def spec = suite("MorbidClient")(

    test("with an app, resolves through /app/{app}/whoami once and then serves from the cache") {
      withClient(Some(Presto)) { (client, hits) =>
        val raw = v2("s1")
        for
          first  <- client.tokenFrom(raw)
          second <- client.tokenFrom(raw)
          calls  <- hits.get
        yield assertTrue(calls == List("whoami:presto"), first.user.applications.map(_.code) == Seq(Presto), first == second)
      }
    },

    test("without an app, resolves through /verify") {
      withClient(None) { (client, hits) =>
        for
          token <- client.tokenFrom(v2("s1"))
          calls <- hits.get
        yield assertTrue(calls == List("verify"), token.user.applications.size == 2)
      }
    },

    test("a 403 from morbid stays a 403 and is not cached") {
      withClient(Some(Presto)) { (client, hits) =>
        val raw = v2(Revoked)
        for
          first  <- client.tokenFrom(raw).exit
          second <- client.tokenFrom(raw).exit
          calls  <- hits.get
        yield assertTrue(isForbidden(first), isForbidden(second), calls.size == 2)
      }
    },

    test("forged tokens are refused locally, without calling morbid") {
      withClient(Some(Presto)) { (client, hits) =>
        for
          exit  <- client.tokenFrom(RawToken.of("forged.token.value")).exit
          calls <- hits.get
        yield assertTrue(isForbidden(exit), calls.isEmpty)
      }
    },
  ) @@ TestAspect.withLiveClock @@ TestAspect.sequential
}
