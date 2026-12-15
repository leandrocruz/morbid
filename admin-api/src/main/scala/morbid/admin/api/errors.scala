package morbid.admin.api

import guara.errors.{ReturnResponseError, ReturnUnifiedError}
import guara.uef.UnifiedErrorFormat
import guara.utils.Origin
import morbid.MorbidError
import zio.*
import zio.http.Status
import zio.http.codec.{ContentCodec, HttpCodec, HttpCodecError, HttpCodecType, StatusCodec}
import zio.schema.{DeriveSchema, Schema}

sealed trait ApiError {
  def uef: UnifiedErrorFormat
}

object ApiError {

  private val AdminApi = Origin.of("AdminApi")

  private given Schema[Origin]             = Schema[String].transform(Origin.of, _.toString)
  private given Schema[UnifiedErrorFormat] = DeriveSchema.gen

  case class BadInput     (uef: UnifiedErrorFormat) extends ApiError
  case class Unauthorized (uef: UnifiedErrorFormat) extends ApiError
  case class Forbidden    (uef: UnifiedErrorFormat) extends ApiError
  case class NotFound     (uef: UnifiedErrorFormat) extends ApiError
  case class Conflict     (uef: UnifiedErrorFormat) extends ApiError
  case class Upstream     (uef: UnifiedErrorFormat) extends ApiError
  case class Internal     (uef: UnifiedErrorFormat) extends ApiError

  // O code é o do morbid (MorbidError): a tela escolhe o texto por ele. Erros do próprio admin-api não têm code
  private def uef(message: String, status: Int, code: Option[Int]): UnifiedErrorFormat =
    UnifiedErrorFormat(AdminApi, message, status, code, None)

  def badInput     (message: String, code: Option[Int] = None): BadInput     = BadInput    (uef(message, 400, code))
  def unauthorized (message: String, code: Option[Int] = None): Unauthorized = Unauthorized(uef(message, 401, code))
  def forbidden    (message: String, code: Option[Int] = None): Forbidden    = Forbidden   (uef(message, 403, code))
  def notFound     (message: String, code: Option[Int] = None): NotFound     = NotFound    (uef(message, 404, code))
  def conflict     (message: String, code: Option[Int] = None): Conflict     = Conflict    (uef(message, 409, code))
  def upstream     (message: String, code: Option[Int] = None): Upstream     = Upstream    (uef(message, 502, code))
  def internal     (message: String, code: Option[Int] = None): Internal     = Internal    (uef(message, 500, code))

  given Schema[BadInput]     = summon[Schema[UnifiedErrorFormat]].transform(BadInput.apply    , _.uef)
  given Schema[Unauthorized] = summon[Schema[UnifiedErrorFormat]].transform(Unauthorized.apply, _.uef)
  given Schema[Forbidden]    = summon[Schema[UnifiedErrorFormat]].transform(Forbidden.apply   , _.uef)
  given Schema[NotFound]     = summon[Schema[UnifiedErrorFormat]].transform(NotFound.apply    , _.uef)
  given Schema[Conflict]     = summon[Schema[UnifiedErrorFormat]].transform(Conflict.apply    , _.uef)
  given Schema[Upstream]     = summon[Schema[UnifiedErrorFormat]].transform(Upstream.apply    , _.uef)
  given Schema[Internal]     = summon[Schema[UnifiedErrorFormat]].transform(Internal.apply    , _.uef)

  /** Sem conexão com o morbid: nenhuma resposta chegou, então não é um erro do pedido nem do token. */
  def isUnavailable(error: Throwable): Boolean =
    Iterator.iterate(error)(_.getCause).takeWhile(_ != null).exists {
      case _: java.io.IOException => true
      case _                      => false
    }

  private def fromStatus(status: Int, message: String, code: Option[Int]): ApiError =
    status match
      case 401                           => unauthorized(message, code)
      case 403                           => forbidden(message, code)
      case 404                           => notFound(message, code)
      case 409                           => conflict(message, code)
      case s if s >= 400 && s < 500      => badInput(message, code)
      case 502 | 503 | 504               => upstream(message, code)
      case _ if code.isDefined           => internal(message, code)
      case _                             => internal("Internal error") // sem code é erro inesperado (SQL, por exemplo): o detalhe fica no log

  def from(error: Throwable): ApiError = error match
    case _ if isUnavailable(error) => upstream("Morbid is unavailable", Some(MorbidError.MorbidUnavailable))
    case rue: ReturnUnifiedError   => fromStatus(rue.status, rue.message, rue.code)
    case ReturnResponseError(res)  => fromStatus(res.status.code, s"Morbid returned ${res.status.code}", None)
    case _                         => internal("Internal error")

  extension [A](task: Task[A]) {
    def api: IO[ApiError, A] =
      task
        .tapError {
          case rue: ReturnUnifiedError if rue.status < 500 => ZIO.unit
          case other                                       => ZIO.logErrorCause(s"Morbid failure: ${other.getMessage}", Cause.fail(other))
        }
        .mapError(from)
  }

  val uefCodecError: HttpCodec[HttpCodecType.ResponseType, HttpCodecError] =
    (StatusCodec.BadRequest ++ ContentCodec.content[BadInput])
      .transformOrFail[HttpCodecError] { body => Right(HttpCodecError.CustomError("UEF", body.uef.message)) } {
        error => Right(badInput(error.message))
      }
}
