package morbid

import morbid.commands.*
import morbid.config.*
import morbid.domain.*
import morbid.domain.raw.*
import morbid.domain.token.Token
import morbid.legacy.LegacyClientConfig
import morbid.repo.Repo
import morbid.sessions.{CurrentSession, DefaultTokenService, SessionJanitor}
import morbid.tokens.*
import morbid.types.*
import guara.errors.ReturnUnifiedError
import zio.*
import zio.test.*

import java.security.SecureRandom
import java.time.{Duration as JDuration, LocalDateTime, ZoneId}
import java.util.Base64
import javax.crypto.spec.SecretKeySpec

/* In-memory Repo covering only what TokenService and SessionJanitor use */
case class SessionsTestRepo(
  users    : Ref[Map[UserId, RawUser]],
  sessions : Ref[Map[SessionId, RawSession]],
  purged   : Ref[Option[LocalDateTime]],
  broken   : Ref[Boolean]
) extends Repo {

  override def transaction[R](action: Task[R]): Task[R] = action

  private def revoke(session: RawSession, now: LocalDateTime, by: Option[UserId]) = session.copy(revoked = Some(now), revokedBy = by)

  override def exec[R](command: Command[R]): Task[R] = {
    command match
      case FindUserById(id)                  => users.get.map(_.get(id))
      case CreateSession(session)            => sessions.update(_ + (session.id -> session))
      case FindSession(id)                   => ZIO.whenZIO(broken.get)(ZIO.fail(Exception("database is down"))) *> sessions.get.map(_.get(id))
      case FindActiveSessions(user, now)     => sessions.get.map(_.values.filter(s => s.user == user && s.revoked.isEmpty && s.expires.isAfter(now)).toSeq)
      case RevokeSession(id, by)             =>
        for
          now   <- Clock.localDateTime
          found <- sessions.modify { all =>
                     all.get(id).filter(_.revoked.isEmpty) match
                       case Some(s) => (1L, all + (id -> revoke(s, now, by)))
                       case None    => (0L, all)
                   }
        yield found
      case RevokeUserSessions(user, by, except) =>
        for
          now   <- Clock.localDateTime
          count <- sessions.modify { all =>
                     val live = all.values.filter(s => s.user == user && s.revoked.isEmpty && !except.contains(s.id)).toSeq
                     (live.size.toLong, all ++ live.map(s => s.id -> revoke(s, now, by)))
                   }
        yield count
      case PurgeSessions(before)             => purged.set(Some(before)).as(0L)
      case other                             => ZIO.dieMessage(s"Unexpected command in test: $other")
  }
}

object SessionsSpec extends ZIOSpecDefault {

  private val zone = ZoneId.of("America/Sao_Paulo")
  private val now  = LocalDateTime.now()

  private def newKey = {
    val bytes = new Array[Byte](64)
    new SecureRandom().nextBytes(bytes)
    new SecretKeySpec(bytes, "HmacSHA512")
  }

  private def details(id: Long, email: String) = RawUserDetails(
    id          = UserId.of(id),
    created     = now,
    tenant      = TenantId.of(1),
    tenantCode  = TenantCode.of("t1"),
    account     = AccountId.of(5),
    accountCode = AccountCode.of("acc5"),
    active      = true,
    code        = UserCode.of(s"u$id"),
    email       = Email.of(email)
  )

  private def app(id: Long, code: String) = RawApplication(
    details = RawApplicationDetails(ApplicationId.of(id), now, None, true, ApplicationCode.of(code), ApplicationName.of(code)),
    groups  = Seq(RawGroup(GroupId.of(id), now, None, GroupCode.of(s"g$id"), GroupName.of(s"G$id"), Seq(RawRole(RoleId.of(id), now, None, RoleCode.of("adm"), RoleName.of("Adm")))))
  )

  private val Presto  = ApplicationCode.of("presto")
  private val Console = ApplicationCode.of("console")
  private val user    = RawUser(details(10, "user@acme.com") , Seq(app(1, "presto"), app(2, "console")))
  private val admin   = RawUser(details(20, "admin@acme.com"), Seq(app(1, "presto")))

  private def config(issue: String = "v2", acceptV1: Boolean = true, retentionDays: Int = 90) = MorbidConfig(
    identities   = IdentityConfig("", "", false),
    jwt          = JwtConfig(key = "", fake = false, issue = issue, acceptV1 = acceptV1),
    clock        = ClockConfig(zone.getId),
    magic        = MagicConfig(Seq.empty),
    pin          = PinConfig("", ""),
    legacy       = LegacyClientConfig(""),
    printQueries = false,
    service      = ServiceConfig(""),
    sessions     = SessionsConfig(retentionDays)
  )

  case class Env(service: DefaultTokenService, repo: SessionsTestRepo, generator: JwtTokenGenerator)

  private def env(cfg: MorbidConfig = config()): UIO[Env] = {
    for
      users    <- Ref.make(Seq(user, admin).map(u => u.details.id -> u).toMap)
      sessions <- Ref.make(Map.empty[SessionId, RawSession])
      purged   <- Ref.make(Option.empty[LocalDateTime])
      broken   <- Ref.make(false)
      repo     =  SessionsTestRepo(users, sessions, purged, broken)
      gen      =  JwtTokenGenerator(newKey, zone)
    yield Env(DefaultTokenService(gen, repo, cfg), repo, gen)
  }

  private def isForbidden(exit: Exit[Throwable, Any]): Boolean = {
    exit match
      case Exit.Failure(cause) => cause.failureOption.exists {
                                    case rue: ReturnUnifiedError => rue.status == 403
                                    case _                       => false
                                  }
      case Exit.Success(_)     => false
  }

  private def payloadOf(jwt: String) = new String(Base64.getUrlDecoder.decode(jwt.split('.')(1)))

  private def removeUser(e: Env, id: UserId) = e.repo.users.update(_ - id)

  def spec = suite("SessionsSpec")(

    suite("TokenGenerator")(

      test("v2 carries identity claims only") {
        for
          e       <- env()
          token   <- e.generator.asToken(user, 1)
          sid     =  SessionId.of("sid-1")
          encoded <- e.generator.encode(token.copy(session = Some(sid), impersonatedBy = Some(admin.details)))
          result  <- e.generator.verify(encoded)
          payload =  payloadOf(encoded)
        yield assertTrue(
          result match
            case Verified.V2(c) => c.session == sid && c.user == user.details.id && c.account == user.details.account && c.tenant == user.details.tenant && c.impersonator.contains(admin.details.id)
            case Verified.V1(_) => false,
          !payload.contains("presto"),
          !payload.contains("user@acme.com"),
          encoded.length < 400
        )
      },

      test("tokens without a session are still v1, with the whole Token as payload") {
        for
          e       <- env()
          token   <- e.generator.asToken(user, 1)
          encoded <- e.generator.encode(token)
          result  <- e.generator.verify(encoded)
        yield assertTrue(
          result match
            case Verified.V1(tk) => tk.user.details.email == user.details.email && tk.user.applications.size == 2
            case Verified.V2(_)  => false,
          payloadOf(encoded).contains("presto")
        )
      },

      test("expired v2 is rejected") {
        for
          e       <- env()
          token   <- e.generator.asToken(user, -1)
          encoded <- e.generator.encode(token.copy(session = Some(SessionId.of("old"))))
          exit    <- e.generator.verify(encoded).exit
        yield assertTrue(exit.isFailure)
      },

      test("v2 signed with another key is rejected") {
        for
          e       <- env()
          other   <- env()
          token   <- e.generator.asToken(user, 1)
          encoded <- e.generator.encode(token.copy(session = Some(SessionId.of("sid"))))
          exit    <- other.generator.verify(encoded).exit
        yield assertTrue(exit.isFailure)
      },
    ),

    suite("TokenService")(

      test("issue (v2) creates a session and resolve rebuilds the Token from the database") {
        for
          e                <- env()
          (issued, raw)    <- e.service.issue(user, 1, SessionKind.Login)
          sid              <- ZIO.fromOption(issued.session)
          stored           <- e.repo.sessions.get.map(_.get(sid))
          resolved         <- e.service.resolve(raw)
        yield assertTrue(
          stored.exists(s => s.kind == SessionKind.Login && s.user == user.details.id && s.account == user.details.account && s.revoked.isEmpty),
          resolved.session.contains(sid),
          resolved.user.details.email == user.details.email,
          resolved.user.applications.map(_.code).toSet == Set(Presto, Console)
        )
      },

      test("resolve reflects changes made after the token was issued") {
        for
          e        <- env()
          (_, raw) <- e.service.issue(user, 1, SessionKind.Login)
          _        <- e.repo.users.update(_ + (user.details.id -> user.copy(applications = Seq(app(1, "presto")))))
          resolved <- e.service.resolve(raw)
        yield assertTrue(resolved.user.applications.map(_.code) == Seq(Presto))
      },

      test("a revoked session is refused with 403") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          _             <- e.repo.exec(RevokeSession(issued.session.get, None))
          exit          <- e.service.resolve(raw).exit
        yield assertTrue(isForbidden(exit))
      },

      test("a session row that expired is refused even if the JWT is still valid") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          sid           =  issued.session.get
          _             <- e.repo.sessions.update(all => all + (sid -> all(sid).copy(expires = now.minusMinutes(1))))
          exit          <- e.service.resolve(raw).exit
        yield assertTrue(isForbidden(exit))
      },

      test("a session that belongs to another user is refused") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          sid           =  issued.session.get
          _             <- e.repo.sessions.update(all => all + (sid -> all(sid).copy(user = admin.details.id)))
          exit          <- e.service.resolve(raw).exit
        yield assertTrue(isForbidden(exit))
      },

      test("a session that belongs to another account is refused") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          sid           =  issued.session.get
          _             <- e.repo.sessions.update(all => all + (sid -> all(sid).copy(account = AccountId.of(99))))
          exit          <- e.service.resolve(raw).exit
        yield assertTrue(isForbidden(exit))
      },

      test("a removed or inactive user is refused, for v1 and v2 tokens") {
        for
          e        <- env()
          (_, v2)  <- e.service.issue(user, 1, SessionKind.Login)
          legacy   <- e.generator.asToken(user, 1)
          v1       <- e.generator.encode(legacy)
          _        <- removeUser(e, user.details.id)
          exitV2   <- e.service.resolve(v2).exit
          exitV1   <- e.service.resolve(v1).exit
        yield assertTrue(isForbidden(exitV2), isForbidden(exitV1))
      },

      test("v1 tokens get their data from the database, not from the payload") {
        for
          e        <- env()
          legacy   <- e.generator.asToken(user.copy(applications = Seq(app(1, "presto"))), 1)
          v1       <- e.generator.encode(legacy)
          resolved <- e.service.resolve(v1)
        yield assertTrue(resolved.user.applications.map(_.code).toSet == Set(Presto, Console), resolved.session.isEmpty)
      },

      test("v1 tokens are refused when jwt.acceptV1 = false") {
        for
          e      <- env(config(acceptV1 = false))
          legacy <- e.generator.asToken(user, 1)
          v1     <- e.generator.encode(legacy)
          exit   <- e.service.resolve(v1).exit
        yield assertTrue(isForbidden(exit))
      },

      test("resolve with an app keeps only that app, and refuses users without it") {
        for
          e        <- env()
          (_, raw) <- e.service.issue(admin, 1, SessionKind.Login)
          scoped   <- e.service.resolve(raw, Some(Presto))
          exit     <- e.service.resolve(raw, Some(Console)).exit
        yield assertTrue(scoped.user.applications.map(_.code) == Seq(Presto), isForbidden(exit))
      },

      test("with jwt.issue = v1 no session is created") {
        for
          e             <- env(config(issue = "v1"))
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          rows          <- e.repo.sessions.get
          verified      <- e.generator.verify(raw)
        yield assertTrue(
          issued.session.isEmpty,
          rows.isEmpty,
          verified match
            case Verified.V1(_) => true
            case Verified.V2(_) => false
        )
      },

      test("impersonation records the impersonator and dies with them") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Impersonation, Some(admin.details))
          stored        <- e.repo.sessions.get.map(_(issued.session.get))
          resolved      <- e.service.resolve(raw)
          _             <- removeUser(e, admin.details.id)
          exit          <- e.service.resolve(raw).exit
        yield assertTrue(
          stored.kind == SessionKind.Impersonation,
          stored.impersonator.contains(admin.details.id),
          resolved.impersonatedBy.map(_.email).contains(admin.details.email),
          isForbidden(exit)
        )
      },

      test("a service account token outlives the admin who emitted it") {
        for
          e        <- env()
          (_, raw) <- e.service.issue(user, 1, SessionKind.ServiceAccount, Some(admin.details))
          _        <- removeUser(e, admin.details.id)
          resolved <- e.service.resolve(raw)
        yield assertTrue(resolved.user.details.email == user.details.email, resolved.impersonatedBy.isEmpty)
      },

      test("a database failure is not reported as 403") {
        for
          e        <- env()
          (_, raw) <- e.service.issue(user, 1, SessionKind.Login)
          _        <- e.repo.broken.set(true)
          exit     <- e.service.resolve(raw).exit
        yield assertTrue(exit.isFailure, !isForbidden(exit))
      },

      test("sessionOf finds the session of v2 tokens only") {
        for
          e             <- env()
          (issued, raw) <- e.service.issue(user, 1, SessionKind.Login)
          legacy        <- e.generator.asToken(user, 1)
          v1            <- e.generator.encode(legacy)
          ofV2          <- e.service.sessionOf(raw)
          ofV1          <- e.service.sessionOf(v1)
          ofGarbage     <- e.service.sessionOf("not-a-token")
        yield assertTrue(
          ofV2 == Some(CurrentSession(issued.session.get, user.details.id)),
          ofV1.isEmpty,
          ofGarbage.isEmpty
        )
      },
    ),

    test("SessionJanitor deletes sessions that expired more than retentionDays ago") {
      for
        e      <- env()
        _      <- SessionJanitor(e.repo, config(retentionDays = 90)).purge
        cutoff <- e.repo.purged.get
        days   =  cutoff.map(c => JDuration.between(c, LocalDateTime.now()).toDays)
      yield assertTrue(days.contains(90L))
    },

  ) @@ TestAspect.withLiveClock
}
