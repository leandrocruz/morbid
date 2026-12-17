package morbid

import zio.*

object tokens {

  import types.*
  import domain.raw.*
  import domain.token.{Token, CompactUser, CompactApplication, CompactGroup}
  import morbid.config.MorbidConfig
  import better.files._
  import guara.errors.*
  import zio.json.*
  import zio.http.Response
  import io.jsonwebtoken.{Claims, Jwt, Jwts, Jws}
  import java.util.{Base64, Date}
  import javax.crypto.spec.SecretKeySpec
  import java.time.{ZoneId, ZonedDateTime, LocalDateTime}
  import io.scalaland.chimney.dsl.*
  import morbid.transformers.given

  /* What a v2 token carries: identity only. Groups, roles and plans are loaded from the database on every resolution */
  case class TokenClaims(
    session      : SessionId,
    user         : UserId,
    account      : AccountId,
    tenant       : TenantId,
    created      : ZonedDateTime,
    expires      : ZonedDateTime,
    impersonator : Option[UserId] = None
  )

  enum Verified {
    case V1(token: Token)        /* legacy: the whole Token is the payload */
    case V2(claims: TokenClaims) /* identity claims bound to a session row */
  }

  object Claim {
    val Version      = "version"
    val Account      = "acc"
    val Tenant       = "ten"
    val Impersonator = "imp"
  }

  trait TokenGenerator {
    /* Checks signature and expiration only. Revocation and user state are checked by TokenResolver */
    def verify(payload: String)              : Task[Verified]
    def asToken(user: RawUser, days: Int = 1): Task[Token]
    /* Emits a v2 token when `token.session` is defined, a v1 token otherwise */
    def encode(token: Token)                 : Task[String]
  }

  object TokenGenerator {

    val fake: ULayer[TokenGenerator] = ZLayer.succeed(FakeTokens())

    val layer = ZLayer {

      def build(config: MorbidConfig, zone: ZoneId) = {

        def readKey(config: MorbidConfig) = ZIO.attempt {
          val bytes   = File(config.jwt.key).byteArray
          val decoded = Base64.getDecoder.decode(bytes)
          new SecretKeySpec(decoded, 0, decoded.length, "HmacSHA512")
        }

        for {
          _   <- ZIO.logInfo(s"Loading JWT key from '${config.jwt.key}'")
          key <- readKey(config)
        } yield JwtTokenGenerator(key, zone)
      }

      for {
        config  <- ZIO.service[MorbidConfig]
        zone    <- ZIO.attempt(config.clock.timezone).map(ZoneId.of)
        impl    <- if(config.jwt.fake) ZIO.succeed(FakeTokenGenerator(zone)) else build(config, zone)
      } yield impl
    }
  }

  private case class FakeTokens() extends TokenGenerator {

    val deflt = Token(
      created = ZonedDateTime.now(),
      expires = Some(ZonedDateTime.now().plusDays(1)),
      user    = CompactUser(
        details = RawUserDetails(
          id          = UserId.of(1),
          created     = LocalDateTime.now(),
          deleted     = None,
          tenant      = TenantId.of(1),
          tenantCode  = TenantCode.of("DEFAULT"),
          account     = AccountId.of(1),
          accountCode = AccountCode.of("fake"),
          kind        = None,
          active      = true,
          code        = UserCode.of("fake"),
          email       = Email.of("user@fake.com")
        ),
        applications = Seq(
          CompactApplication(id = ApplicationId.of(1), code = ApplicationCode.of("console"), groups = Seq(CompactGroup(code = GroupCode.of("g1"), roles = Seq(RoleCode.of("adm")))))
        )
      )
    )

    override def verify(payload: String)           = ZIO.succeed(Verified.V1(deflt))
    override def asToken(user: RawUser, days: Int) = ZIO.succeed(deflt)
    override def encode(token: Token)              = ZIO.succeed("FAKE")
  }

  private[morbid] case class FakeTokenGenerator(zone: ZoneId) extends TokenGenerator {
    override def encode(token: Token)   : Task[String] = ZIO.succeed("TODO: encode token")

    override def asToken(user: RawUser, days: Int) : Task[Token]  = {
      for {
        now <- Clock.localDateTime
        at = now.atZone(zone)
      } yield Token(
        created = at,
        expires = Some(at.plusDays(days)), //TODO: define the expiration policy based on the tenant/account/etc
        user = user.transformInto[CompactUser]
      )
    }

    override def verify(payload: String) : Task[Verified]  = {

      val roles = Seq(
        RawRole(
          id          = RoleId.of(1),
          created     = LocalDateTime.now,
          deleted     = None,
          code        = RoleCode.of("adm"),
          name        = RoleName.of("Global Admin"),
          permissions = Seq.empty
        )
      )

      val groups = Seq(
        RawGroup(
          id      = GroupId.of(1),
          created = LocalDateTime.now,
          deleted = None,
          code    = GroupCode.of("g1"),
          name    = GroupName.of("G1"),
          roles   = roles
        )
      )

      val apps = Seq(
        RawApplication(
          details = RawApplicationDetails(
            id      = ApplicationId.of(1),
            created = LocalDateTime.now(),
            deleted = None,
            active  = true,
            code    = ApplicationCode.of("console"),
            name    = ApplicationName.of("Console")
          ),
          groups  = groups
        )
      )

      for {
        now  <- Clock.localDateTime

      } yield Token(
        created = now.atZone(zone),
        expires = None,
        user    = RawUser(
          applications = apps,
          details      = RawUserDetails(
            id          = UserId.of(1),
            created     = now,
            deleted     = None,
            tenant      = TenantId.of(1),
            tenantCode  = TenantCode.of("DEFAULT"),
            account     = AccountId.of(1),
            accountCode = AccountCode.of("a1"),
            kind        = None,
            active      = true,
            code        = UserCode.of("usr1"),
            email       = Email.of("usr1@email.com")
          )
        ).transformInto[CompactUser]
      )
    }.map(Verified.V1(_))
  }

  private[morbid] case class JwtTokenGenerator (key: SecretKeySpec, zone: ZoneId) extends TokenGenerator {

    private val parser = Jwts.parser().verifyWith(key).build()

    override def asToken(user: RawUser, days: Int): Task[Token] = {
      for {
        now <- Clock.localDateTime
        at  =  now.atZone(zone)
      } yield Token(
        created = at,
        expires = Some(at.plusDays(days)), //TODO: define the expiration policy based on the tenant/account/etc
        user    = user.transformInto[CompactUser]
      )
    }

    /**
     * https://github.com/jwtk/jjwt#jwt-create
     */
    override def encode(token: Token): Task[String] = {
      token.session match
        case None      => encodeV1(token)
        case Some(sid) => encodeV2(token, sid)
    }

    private def encodeV1(token: Token): Task[String] = {

      def build(content: String) = ZIO.attempt {
        Jwts
          .builder()
          .header()
            .contentType("application/json")
            .add(Claim.Version, "v1")
            .add("issuer", "morbid")
          .and()
          .content(content)
          .signWith(key)
          .compact()
      }

      for {
        encoded <- ZIO.attempt(token.toJson)
        result  <- build(encoded)
      } yield result
    }

    private def encodeV2(token: Token, sid: SessionId): Task[String] = {

      def build(expires: ZonedDateTime) = ZIO.attempt {
        val details = token.user.details
        val builder = Jwts
          .builder()
          .header()
            .add(Claim.Version, "v2")
          .and()
          .id         (SessionId.value(sid))
          .issuer     ("morbid")
          .subject    (UserId.value(details.id).toString)
          .issuedAt   (Date.from(token.created.toInstant))
          .expiration (Date.from(expires.toInstant))
          .claim      (Claim.Account, AccountId.value(details.account))
          .claim      (Claim.Tenant , TenantId.value(details.tenant))

        token
          .impersonatedBy
          .fold(builder)(imp => builder.claim(Claim.Impersonator, UserId.value(imp.id)))
          .signWith(key)
          .compact()
      }

      for
        expires <- ZIO.fromOption(token.expires).orElseFail(Exception("v2 tokens must have an expiration date"))
        result  <- build(expires)
      yield result
    }

    override def verify(payload: String): Task[Verified] = {
      for {
        generic <- ZIO.attempt(parser.parse(payload))
        version =  Option(generic.getHeader.get(Claim.Version)).map(_.toString).getOrElse("v1")
        result  <- if version == "v2" then verifyV2(generic) else verifyV1(generic)
      } yield result
    }

    private def verifyV1(generic: Jwt[?, ?]): Task[Verified] = {

      def asToken(str: String): Task[Token] = {
        ZIO.fromEither(str.fromJson[Token]).mapError(new Exception(_))
      }

      def isExpired(token: Token, now: ZonedDateTime): Boolean = {
        token.expires match {
          case Some(exp) => now.isAfter(exp)
          case _        => false
        }
      }

      for {
        str     <- ZIO.attempt(generic.accept(Jws.CONTENT).getPayload)
        token   <- asToken(new String(str))
        now     <- Clock.localDateTime
        expired =  isExpired(token, now.atZone(zone))
        _       <- ZIO.when(expired) { ZIO.fail(Exception(s"Token is expired since '${token.expires.getOrElse("???")}'")) }
      } yield Verified.V1(token)
    }

    /* jjwt already rejected bad signatures and an `exp` in the past */
    private def verifyV2(generic: Jwt[?, ?]): Task[Verified] = {

      def required[T](name: String, value: T): Task[T] = {
        ZIO.fromOption(Option(value)).orElseFail(Exception(s"Claim '$name' is missing"))
      }

      def long(claims: Claims, name: String): Task[Long] = {
        Option(claims.get(name)) match
          case Some(n: java.lang.Number) => ZIO.succeed(n.longValue)
          case Some(s: String)           => ZIO.attempt(s.toLong)
          case _                         => ZIO.fail(Exception(s"Claim '$name' is missing or invalid"))
      }

      def optionalLong(claims: Claims, name: String): Task[Option[Long]] = {
        if claims.containsKey(name) then long(claims, name).map(Some(_)) else ZIO.none
      }

      def at(date: Date) = date.toInstant.atZone(zone)

      for
        claims  <- ZIO.attempt(generic.accept(Jws.CLAIMS).getPayload)
        sid     <- required("jti", claims.getId)
        sub     <- required("sub", claims.getSubject)
        user    <- ZIO.attempt(sub.toLong)
        iat     <- required("iat", claims.getIssuedAt)
        exp     <- required("exp", claims.getExpiration)
        account <- long(claims, Claim.Account)
        tenant  <- long(claims, Claim.Tenant)
        imp     <- optionalLong(claims, Claim.Impersonator)
      yield Verified.V2(
        TokenClaims(
          session      = SessionId.of(sid),
          user         = UserId.of(user),
          account      = AccountId.of(account),
          tenant       = TenantId.of(tenant),
          created      = at(iat),
          expires      = at(exp),
          impersonator = imp.map(UserId.of)
        )
      )
    }
  }
}

