package morbid.admin

import com.raquo.laminar.api.L.*
import medulla.fetch.{Handler, HandlerOptions, ValidRequest}
import morbid.{InvalidField, MorbidError}
import org.scalajs.dom.Response
import zio.json.*

import scala.concurrent.ExecutionContext
import scala.scalajs.js
import scala.util.{Failure, Try}
import morbid.admin.views.MaterialIcon

/** Erro devolvido pelo admin-api: o status HTTP e a mensagem e o código (MorbidError) do UnifiedErrorFormat. Status 0 = sem resposta. */
case class ApiException(status: Int, message: String, code: Option[Int] = None) extends Exception(message)

private case class ErrorBody(message: String, code: Option[Int] = None)
private given JsonDecoder[ErrorBody] = DeriveJsonDecoder.gen

/** O JsonHandler do medulla ignora o status e tenta decodificar o erro como se fosse a resposta de sucesso.
  * Aqui os erros viram ApiException. O 401 (sessão expirada) segue para o handler, que faz o logout; o 403
  * (sem permissão) é só um erro, sem deslogar. */
case class ApiErrorHandler(handler: Handler) extends Handler {

  override def handle[T](request: ValidRequest[T], options: HandlerOptions, response: Response)(using ExecutionContext): EventStream[Try[T]] = {
    if response.ok || response.status == 401 then handler.handle(request, options, response)
    else EventStream.fromFuture(response.text().toFuture).map { text =>
      val body = text.fromJson[ErrorBody].getOrElse(ErrorBody(s"HTTP ${response.status}"))
      Failure(ApiException(response.status, body.message, body.code))
    }
  }

  // O stop padrão troca a exceção por "Error fetching url ...", escondendo o status e a mensagem do servidor
  override def stop[T](request: ValidRequest[T], options: HandlerOptions, response: Try[T]): Try[T] = {

    def fail(err: ApiException) = {
      options.log.error(s"[Admin] Fetch Failure '${request.path}': ${err.status} ${err.message}")
      options.spinner.stopWithError(err)
      Failure(err)
    }

    response match
      case Failure(err: ApiException)           => fail(err)
      case Failure(err: js.JavaScriptException) => fail(ApiException(0, err.getMessage)) // o fetch nem teve resposta
      case _                                    => handler.stop(request, options, response)
  }
}

object ErrorText {

  // O UnifiedErrorFormat não tem campos extras: o número e o nome da conta do legado vêm entre aspas na mensagem
  private val LegacyNumber = "id '(\\d+)'".r
  private val LegacyName   = "is named '(.*)'$".r

  private val LinkedAccounts = "has (\\d+) linked".r

  def of(err: Throwable)(using dict: Dictionary): String = err match
    case ApiException(403, _, _)                   => dict.errorForbidden
    case ApiException(status, message, Some(code)) => byCode(code, message).getOrElse(byStatus(status, message))
    case ApiException(status, message, None)       => byStatus(status, message)
    case _                                         => err.getMessage

  private def byCode(code: Int, message: String)(using dict: Dictionary): Option[String] = code match
    case MorbidError.TenantNotFound        => Some(dict.errorTenantNotFound)
    case MorbidError.TenantTaken           => Some(dict.errorTaken)
    case MorbidError.TenantInUse           => Some(dict.errorTenantInUse(LinkedAccounts.findFirstMatchIn(message).fold("?")(_.group(1))))
    case MorbidError.ApplicationNotFound   => Some(dict.errorApplicationNotFound)
    case MorbidError.ApplicationTaken      => Some(dict.errorTaken)
    case MorbidError.ApplicationInUse      => Some(dict.errorApplicationInUse(LinkedAccounts.findFirstMatchIn(message).fold("?")(_.group(1))))
    case MorbidError.AccountNotFound       => Some(dict.errorAccountNotFound)
    case MorbidError.IdentifierTaken       => Some(dict.errorIdentifierTaken)
    case MorbidError.AccountAlreadyExists  => Some(dict.errorAccountExists)
    case MorbidError.AccountCodeTaken      => Some(dict.errorAccountCodeTaken)
    case MorbidError.LegacyAccountExists   => Some(dict.errorLegacyAccountExists)
    case MorbidError.LegacyAccountNotFound => Some(dict.errorLegacyAccountNotFound)
    case MorbidError.LegacyAccountMismatch => Some(dict.errorLegacyAccountMismatch(LegacyName.findFirstMatchIn(message).fold("?")(_.group(1))))
    case MorbidError.AccountPending        => Some(dict.errorAccountPending(LegacyNumber.findFirstMatchIn(message).fold("?")(_.group(1))))
    case MorbidError.RootAccountProtected  => Some(dict.errorRootAccount)
    case MorbidError.UserNotFound          => Some(dict.errorUserNotFound)
    case MorbidError.EmailTaken            => Some(dict.errorEmailTaken)
    case MorbidError.UserAlreadyExists     => Some(dict.errorUserExists)
    case MorbidError.LegacyUserExists      => Some(dict.errorLegacyUserExists)
    case MorbidError.LegacyUserMismatch    => Some(dict.errorLegacyUserMismatch(LegacyNumber.findFirstMatchIn(message).fold("?")(_.group(1))))
    case MorbidError.SamlUser              => Some(dict.errorSamlUser)
    case MorbidError.EmailNotEditable      => Some(dict.usersEmailFixed)
    case MorbidError.OwnUser               => Some(dict.errorOwnUser)
    case MorbidError.LoginNotFound         => Some(dict.errorLoginNotFound)
    case MorbidError.GroupNotFound         => Some(dict.errorGroupNotFound)
    case MorbidError.GroupTaken            => Some(dict.errorGroupTaken)
    case MorbidError.RoleNotFound          => Some(dict.errorRoleNotFound)
    case MorbidError.ProviderNotFound      => Some(dict.errorProviderNotFound)
    case MorbidError.ProviderTaken         => Some(dict.errorProviderTaken)
    case MorbidError.GroupError            => Some(dict.errorGroup)
    case MorbidError.LegacyError           => Some(dict.errorLegacy)
    case MorbidError.LegacyUnavailable     => Some(dict.errorLegacyUnavailable)
    case MorbidError.FirebaseError         => Some(dict.errorFirebase)
    case MorbidError.MorbidUnavailable     => Some(dict.errorUnavailable)
    case _                                 => None

  private val NameSize = "Name must have 1 to (\\d+) chars".r
  private val CodeSize = "Code must have 1 to (\\d+) chars".r

  private def invalid(message: String)(using dict: Dictionary): String = {
    val known = message.split(InvalidField.Separator).toSeq.map {
      case InvalidField.Email       => Some(dict.errorInvalidEmail)
      case InvalidField.Password    => Some(dict.errorInvalidPassword)
      case InvalidField.Pin         => Some(dict.errorInvalidPin)
      case InvalidField.Domain      => Some(dict.errorInvalidDomain)
      case InvalidField.CodeChars   => Some(dict.errorInvalidCodeChars)
      case InvalidField.AccountCode => Some(dict.accountsCodeInvalid)
      case NameSize(max)            => Some(dict.errorInvalidName(max))
      case CodeSize(max)            => Some(dict.errorInvalidCode(max))
      case _                        => None
    }
    if known.forall(_.isDefined) then known.flatten.mkString(" ") else s"${dict.errorInvalid}: $message"
  }

  private def byStatus(status: Int, message: String)(using dict: Dictionary): String = status match
    case 400                 => invalid(message)
    case 0 | 502 | 503 | 504 => dict.errorUnavailable
    case s if s >= 500       => dict.errorInternal
    case _                   => message

  def render(err: Throwable)(using Dictionary): HtmlElement = box(of(err))

  def loading(err: Throwable)(using dict: Dictionary): HtmlElement = box(s"${dict.loadError}: ${of(err)}")

  def box(text: String): HtmlElement = {
    div(
      cls("error-box"),
      role("alert"),
      MaterialIcon("error", "text-xl! leading-5! shrink-0"),
      span(text),
    )
  }
}
