package morbid

import morbid.client.{LocalTokenCheck, TokenCache}
import morbid.domain.raw.RawUserDetails
import morbid.domain.token.{CompactUser, RawToken, Token}
import morbid.types.*
import guara.errors.ReturnUnifiedError
import io.jsonwebtoken.Jwts
import zio.*
import zio.json.*
import zio.test.*

import java.security.SecureRandom
import java.time.{LocalDateTime, ZoneId, ZonedDateTime}
import java.util.Date
import javax.crypto.spec.SecretKeySpec

object TokenCacheSpec extends ZIOSpecDefault {

  private val Presto = ApplicationCode.of("presto")
  private val zone   = ZoneId.of("America/Sao_Paulo")

  private def token(email: String) = Token(
    created = ZonedDateTime.now(),
    expires = None,
    user    = CompactUser(
      details = RawUserDetails(
        id          = UserId.of(1),
        created     = LocalDateTime.now(),
        tenant      = TenantId.of(1),
        tenantCode  = TenantCode.of("t1"),
        account     = AccountId.of(1),
        accountCode = AccountCode.of("acc1"),
        active      = true,
        code        = UserCode.of("u1"),
        email       = Email.of(email)
      )
    )
  )

  /* A cache whose lookup counts calls and answers with the token's own text as email */
  private def counting(ttl: Duration = 5.minutes, fail: Boolean = false, delay: Duration = Duration.Zero) = {
    for
      calls <- Ref.make(0)
      cache <- TokenCache.make(100, ttl) { (raw, app) =>
                 calls.update(_ + 1) *> ZIO.sleep(delay) *> {
                   if fail then ZIO.fail(ReturnUnifiedError("refused", status = 403))
                   else         ZIO.succeed(token(s"${raw.string}@${app.getOrElse("all")}"))
                 }
               }
    yield (cache, calls)
  }

  private val raw = RawToken.of("tk1")

  private def newKey = {
    val bytes = new Array[Byte](64)
    new SecureRandom().nextBytes(bytes)
    new SecretKeySpec(bytes, "HmacSHA512")
  }

  private def check(key: SecretKeySpec) = LocalTokenCheck(Jwts.parser().verifyWith(key).build(), zone)

  private def v2(key: SecretKeySpec, expires: ZonedDateTime) = RawToken.of {
    Jwts.builder().header().add("version", "v2").and()
      .id("sid").subject("1").issuedAt(new Date()).expiration(Date.from(expires.toInstant))
      .claim("acc", 1L).claim("ten", 1L)
      .signWith(key).compact()
  }

  private def v1(key: SecretKeySpec, expires: Option[ZonedDateTime]) = RawToken.of {
    Jwts.builder().header().contentType("application/json").add("version", "v1").and()
      .content(token("u1@acme.com").copy(expires = expires).toJson)
      .signWith(key).compact()
  }

  private def isForbidden(exit: Exit[Throwable, Any]) = exit match
    case Exit.Failure(cause) => cause.failureOption.exists {
                                  case rue: ReturnUnifiedError => rue.status == 403
                                  case _                       => false
                                }
    case Exit.Success(_)     => false

  def spec = suite("Client")(

    suite("TokenCache")(

      test("reuses a resolved token within the ttl") {
        for
          (cache, calls) <- counting()
          first          <- cache.get(raw, Some(Presto))
          second         <- cache.get(raw, Some(Presto))
          count          <- calls.get
        yield assertTrue(count == 1, first == second, first.user.details.email == Email.of("tk1@presto"))
      },

      test("asks morbid again after the ttl") {
        for
          (cache, calls) <- counting(ttl = 5.minutes)
          _              <- cache.get(raw, Some(Presto))
          _              <- TestClock.adjust(5.minutes + 1.second)
          _              <- cache.get(raw, Some(Presto))
          count          <- calls.get
        yield assertTrue(count == 2)
      },

      test("keeps one entry per app") {
        for
          (cache, calls) <- counting()
          scoped         <- cache.get(raw, Some(Presto))
          full           <- cache.get(raw, None)
          count          <- calls.get
        yield assertTrue(count == 2, scoped.user.details.email == Email.of("tk1@presto"), full.user.details.email == Email.of("tk1@all"))
      },

      test("does not keep failures") {
        for
          (cache, calls) <- counting(fail = true)
          first          <- cache.get(raw, None).exit
          second         <- cache.get(raw, None).exit
          count          <- calls.get
        yield assertTrue(isForbidden(first), isForbidden(second), count == 2)
      },

      test("concurrent requests for the same token make a single call") {
        for
          (cache, calls) <- counting(delay = 1.second)
          fibers         <- ZIO.foreachPar(1 to 20)(_ => cache.get(raw, Some(Presto))).fork
          _              <- TestClock.adjust(1.second)
          results        <- fibers.join
          count          <- calls.get
        yield assertTrue(count == 1, results.distinct.size == 1)
      },
    ),

    suite("LocalTokenCheck")(

      test("accepts valid v1 and v2 tokens") {
        val key = newKey
        for
          _ <- check(key).check(v2(key, ZonedDateTime.now().plusHours(1)))
          _ <- check(key).check(v1(key, Some(ZonedDateTime.now().plusHours(1))))
          _ <- check(key).check(v1(key, None))
        yield assertCompletes
      },

      test("refuses expired tokens with 403") {
        val key = newKey
        for
          expiredV2 <- check(key).check(v2(key, ZonedDateTime.now().minusMinutes(1))).exit
          expiredV1 <- check(key).check(v1(key, Some(ZonedDateTime.now().minusMinutes(1)))).exit
        yield assertTrue(isForbidden(expiredV2), isForbidden(expiredV1))
      },

      test("refuses tokens signed with another key, and garbage, with 403") {
        for
          forged  <- check(newKey).check(v2(newKey, ZonedDateTime.now().plusHours(1))).exit
          garbage <- check(newKey).check(RawToken.of("not-a-token")).exit
        yield assertTrue(isForbidden(forged), isForbidden(garbage))
      },
    ) @@ TestAspect.withLiveClock,
  )
}
