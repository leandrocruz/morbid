package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.ui.Buttons
import morbid.admin.*
import org.scalajs.dom

import scala.util.{Failure, Success, Try}

/** Lixeira com a confirmação em um balão que aponta para ela. Faz o pedido ao servidor, mostra o erro no
  * próprio balão e avisa quando termina. Esc, clique fora e Cancelar fecham, menos durante a gravação.
  *
  * {{{
  * DeleteButton.render(NoticeItem.User, Email.value(u.email))(fetcher.execute(Endpoints.deleteUser(acc, u.code))) {
  *   events.emit(Deleted(u.code))
  * }
  * }}} */
object DeleteButton {

  private val Gap          = 12
  private val TopBarHeight = 64

  def render[A](item: NoticeItem, name: String)(request: => EventStream[Try[A]])(onDeleted: => Unit)(using dict: Dictionary): HtmlElement = {

    val (action, heading, message) = item match {
      case NoticeItem.ApiKey => (dict.apiKeysRevoke, dict.apiKeysRevoke, dict.revokeMessage(name))
      case _                 => (dict.delete       , dict.deleteTitle  , dict.deleteMessage(name))
    }

    val opened  = Var(false)
    val busy    = Var(false)
    val error   = Var(Option.empty[Throwable])
    val trigger = EventBus[Unit]()

    val trash = IconButton.danger("delete", action)(
      aria.expanded <-- opened.signal,
      onClick --> { _ => if !busy.now() then { error.set(None); opened.update(!_) } },
    )

    val container: HtmlElement = div(cls("flex"))

    def isOutside(node: dom.EventTarget) = node match {
      case node: dom.Node => !container.ref.contains(node)
      case _              => false
    }

    def dismiss(): Unit = if !busy.now() then opened.set(false)

    def cancel(): Unit = {
      dismiss()
      trash.ref.focus()
    }

    def finish(result: Try[A]): Unit = {
      busy.set(false)
      result match {
        case Failure(err) => error.set(Some(err))
        case Success(_)   =>
          opened.set(false)
          Notice.deleted(item, name)
          onDeleted
      }
    }

    def balloon: HtmlElement = {

      val confirm = Buttons.primary.amend(cls("is-danger"), dict.confirm, disabled <-- busy.signal, onClick.mapToUnit --> trigger)
      val back    = Buttons.secondary.amend(dict.cancel, disabled <-- busy.signal, onClick --> { _ => cancel() })

      def place(el: HtmlElement): Unit = Floating.place(el.ref, trash.ref, Gap, TopBarHeight)

      val el: HtmlElement = div(
        cls("confirm-balloon"),
        role("alertdialog"),
        aria.label(heading),
        div(
          cls("confirm-content"),
          div(cls("confirm-icon"), MaterialIcon("delete", "text-xl!")),
          div(
            cls("min-w-0"),
            p(cls("confirm-title")  , heading),
            p(cls("confirm-message"), message),
          ),
        ),
        child.maybe <-- error.signal.map(_.map(ErrorText.render)),
        div(cls("confirm-actions"), back, confirm),
      )

      // O foco começa no Cancelar: um Enter sem querer não exclui nada
      el.amend(
        onMountCallback { _ =>
          place(el)
          back.ref.focus(new dom.FocusOptions { preventScroll = true })
        },
        error.signal.changes.delay(0)             --> { _ => place(el) }, // o erro muda a altura
        windowEvents(_.onResize)                  --> { _ => place(el) },
        documentEvents(_.onScroll.useCapture)     --> { _ => place(el) },
        documentEvents(_.onMouseDown).filter(ev => isOutside(ev.target)) --> { _ => dismiss() },
        documentEvents(_.onFocus.useCapture).filter(ev => isOutside(ev.target)) --> { _ => dismiss() },
        documentEvents(_.onKeyDown)  .filter(_.key == "Escape")          --> { _ => if !busy.now() then cancel() },
      )
    }

    container.amend(
      trigger.events --> { _ => busy.set(true); error.set(None) },
      trigger.events.flatMapSwitch(_ => request) --> { r => finish(r) },
      trash,
      child.maybe <-- opened.signal.map(Option.when(_)(balloon)),
    )
  }
}
