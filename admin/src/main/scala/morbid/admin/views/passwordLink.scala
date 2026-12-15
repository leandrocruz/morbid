package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.fetch.Fetcher
import medulla.ui.Buttons
import morbid.admin.*
import morbid.admin.api.*
import morbid.admin.codec.given
import morbid.types.*
import org.scalajs.dom.window

import scala.concurrent.ExecutionContext.Implicits.global
import scala.util.{Failure, Success, Try}

/** Gera o link de senha de um usuário e mostra para copiar. O morbid não envia e-mail. Se falhar, dá para tentar de novo. */
object PasswordLink {

  def render(
    title : String,
    intro : String,
    acc   : AccountId,
    email : Email,
    auto  : Boolean,
    close : Observer[Unit]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val trigger = EventBus[Unit]()
    val link    = Var(Option.empty[Try[PasswordResetResponse]])
    val busy    = Var(false)
    val stream  = trigger.events.flatMapSwitch { _ => fetcher.execute(Endpoints.resetPassword(acc, PasswordResetBody(email))) }
    val start   = if auto then EventStream.fromValue(()) else EventStream.empty

    def renderLink(result: PasswordResetResponse) = {
      val text = Link.value(result.link)
      div(
        cls("flex flex-col gap-2"),
        p(cls("text-sm"), dict.passwordResetInfo),
        div(cls("font-mono text-xs break-all p-3 bg-gray-50 rounded border"), text),
        Buttons.secondary.amend(dict.copyLink, onClick.mapToUnit --> { _ => window.navigator.clipboard.writeText(text) })
      )
    }

    div(
      cls("flex flex-col h-full"),
      trigger.events.mapTo(true) --> busy,
      stream --> { r =>
        busy.set(false)
        link.set(Some(r))
      },
      start --> trigger,
      div(
        cls("flex items-center justify-between p-6 border-b border-gray-200"),
        h2(cls("text-lg font-semibold text-admin-text"), title),
        button(cls("text-admin-muted hover:text-admin-text"), MaterialIcon("close"), onClick.mapToUnit --> close)
      ),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        p(cls("text-sm"), intro),
        div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(email)}"),
        child.maybe <-- link.signal.map(_.map {
          case Success(result) => renderLink(result)
          case Failure(err)    => ErrorText.render(err)
        })
      ),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.close, disabled <-- busy.signal, onClick.mapToUnit --> close),
        child.maybe <-- link.signal.map {
          case Some(Success(_)) => None
          case Some(Failure(_)) => Some(Buttons.primary.amend(dict.passwordLinkRetry, disabled <-- busy.signal, onClick.mapToUnit --> trigger))
          case None             => Some(Buttons.primary.amend(dict.confirm, disabled <-- busy.signal, onClick.mapToUnit --> trigger))
        }
      )
    )
  }
}
