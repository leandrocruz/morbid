package morbid

import zio.*

object sessions {

  import types.*
  import commands.*
  import domain.*
  import domain.raw.*
  import domain.token.{Token, CompactUser}
  import morbid.config.MorbidConfig
  import repo.Repo
  import tokens.*
  import guara.errors.GuaraError
  import guara.background.BackgroundServices
  import zio.http.Status
  import io.scalaland.chimney.dsl.*
  import morbid.transformers.given
  import java.security.SecureRandom
  import java.util.Base64

  case class CurrentSession(
    id   : SessionId,
    user : UserId
  )

  trait TokenService {

    /**
     * Turns a raw token into the caller's Token as the database sees it now: a revoked or expired session, or an
     * inactive/removed user, is refused with 403. With `app`, only that application is kept (403 if the user lacks it).
     * Database failures are not turned into 403, so an outage doesn't log everybody out.
     */
    def resolve(raw: String, app: Option[ApplicationCode] = None): Task[Token]

    /* Mints a token for `user`. With jwt.issue = v2 a session row is created and the token only carries its id */
    def issue(user: RawUser, days: Int, kind: SessionKind, impersonator: Option[RawUserDetails] = None): Task[(Token, String)]

    /* The session behind a valid v2 token. None for v1, fake or invalid tokens */
    def sessionOf(raw: String): UIO[Option[CurrentSession]]
  }

  object TokenService {
    val layer = ZLayer.fromFunction(DefaultTokenService.apply)
  }

  private val random = new SecureRandom()

  /* 128 random bits, url-safe */
  private def newSessionId: UIO[SessionId] = ZIO.succeed {
    val bytes = new Array[Byte](16)
    random.nextBytes(bytes)
    SessionId.of(Base64.getUrlEncoder.withoutPadding.encodeToString(bytes))
  }

  case class DefaultTokenService(tokens: TokenGenerator, repo: Repo, cfg: MorbidConfig) extends TokenService {

    private def deny[A](message: String): Task[A] = GuaraError.fail(MorbidError.Forbidden, Status.Forbidden, message)

    override def resolve(raw: String, app: Option[ApplicationCode]): Task[Token] = {
      for
        verified <- tokens.verify(raw).mapError(GuaraError.of(MorbidError.Forbidden, Status.Forbidden, "Error verifying token"))
        token    <- verified match
                      case Verified.V1(token)  => fromV1(token)
                      case Verified.V2(claims) => fromV2(claims)
        result   <- scoped(token, app)
      yield result
    }

    private def loadUser(id: UserId): Task[RawUser] = {
      for
        maybe <- repo.exec(FindUserById(id))
        user  <- maybe match
                   case Some(user) => ZIO.succeed(user)
                   case None       => deny(s"User '$id' is inactive or was removed")
      yield user
    }

    /* v1 tokens are trusted for identity and timestamps only. Apps, groups, roles and plans come from the database */
    private def fromV1(token: Token): Task[Token] = {
      if cfg.jwt.fake then ZIO.succeed(token)
      else
        for
          _    <- ZIO.unless(cfg.jwt.acceptV1) { deny("v1 tokens are no longer accepted") }
          user <- loadUser(token.user.details.id)
        yield token.copy(user = user.transformInto[CompactUser])
    }

    private def fromV2(claims: TokenClaims): Task[Token] = {

      def check(session: RawSession, now: java.time.LocalDateTime): Task[Unit] = {
        if      session.revoked.isDefined         then deny(s"Session '${session.id}' was revoked")
        else if !session.expires.isAfter(now)     then deny(s"Session '${session.id}' is expired")
        else if session.user    != claims.user    then deny(s"Session '${session.id}' belongs to another user")
        else if session.account != claims.account then deny(s"Session '${session.id}' belongs to another account")
        else                                           ZIO.unit
      }

      /* An impersonation dies with the impersonator. For other kinds (e.g. a service account token emitted by an admin) it is only informative */
      def impersonator(session: RawSession): Task[Option[RawUserDetails]] = {
        for
          found <- ZIO.foreach(claims.impersonator)(id => repo.exec(FindUserById(id)).map(_.map(_.details)))
          _     <- ZIO.when(session.kind == SessionKind.Impersonation && claims.impersonator.isDefined && found.flatten.isEmpty) {
                     deny(s"Impersonator '${claims.impersonator.getOrElse("")}' is inactive or was removed")
                   }
        yield found.flatten
      }

      for
        now     <- Clock.localDateTime
        maybe   <- repo.exec(FindSession(claims.session))
        session <- ZIO.fromOption(maybe).orElse(deny(s"Session '${claims.session}' not found"))
        _       <- check(session, now)
        user    <- loadUser(claims.user)
        _       <- ZIO.when(user.details.account != claims.account) { deny(s"User '${claims.user}' no longer belongs to account '${claims.account}'") }
        imp     <- impersonator(session)
      yield Token(
        created        = claims.created,
        expires        = Some(claims.expires),
        user           = user.transformInto[CompactUser],
        impersonatedBy = imp,
        session        = Some(claims.session)
      )
    }

    private def scoped(token: Token, app: Option[ApplicationCode]): Task[Token] = {
      app match
        case None       => ZIO.succeed(token)
        case Some(code) =>
          token.user.applications.filter(_.code == code) match
            case Seq() => deny(s"User has no access to application '$code'")
            case found => ZIO.succeed(token.copy(user = token.user.copy(applications = found)))
    }

    override def issue(user: RawUser, days: Int, kind: SessionKind, impersonator: Option[RawUserDetails]): Task[(Token, String)] = {

      def createSession(token: Token): Task[SessionId] = {
        for
          sid     <- newSessionId
          now     <- Clock.localDateTime
          expires =  token.expires.map(_.toLocalDateTime).getOrElse(now.plusDays(days))
          session =  RawSession(
                       id           = sid,
                       created      = now,
                       expires      = expires,
                       user         = user.details.id,
                       account      = user.details.account,
                       kind         = kind,
                       impersonator = impersonator.map(_.id)
                     )
          _       <- repo.exec(CreateSession(session))
          _       <- ZIO.logInfo(s"Session '$sid' ($kind) created for '${user.details.email}' until $expires")
        yield sid
      }

      for
        token   <- tokens.asToken(user, days)
        base    =  token.copy(impersonatedBy = impersonator)
        sid     <- if cfg.jwt.issueV2 then createSession(base).map(Some(_)) else ZIO.none
        result  =  base.copy(session = sid)
        encoded <- tokens.encode(result)
      yield (result, encoded)
    }

    override def sessionOf(raw: String): UIO[Option[CurrentSession]] = {
      tokens
        .verify(raw)
        .map {
          case Verified.V2(claims) => Some(CurrentSession(claims.session, claims.user))
          case Verified.V1(_)      => None
        }
        .orElseSucceed(None)
    }
  }

  /* Deletes sessions that expired more than `sessions.retentionDays` ago, at startup and then once a day */
  case class SessionJanitor(repo: Repo, cfg: MorbidConfig) extends BackgroundServices {

    def purge: Task[Unit] = {
      val days = cfg.sessions.retentionDays
      for
        now   <- Clock.localDateTime
        count <- repo.exec(PurgeSessions(now.minusDays(days)))
        _     <- ZIO.logInfo(s"Purged $count sessions that expired more than $days days ago")
      yield ()
    }

    override def start: UIO[Unit] = {
      purge
        .catchAllCause(cause => ZIO.logErrorCause("Error purging sessions", cause))
        .repeat(Schedule.spaced(1.day))
        .unit
    }
  }

  object SessionJanitor {
    val layer: ZLayer[Repo & MorbidConfig, Nothing, BackgroundServices] = ZLayer.fromFunction(SessionJanitor.apply)
  }
}
