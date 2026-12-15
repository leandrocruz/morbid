package morbid.admin

import com.raquo.laminar.api.L.*
import morbid.admin.views.MaterialIcon
import org.scalajs.dom

/** O item citado no aviso. Cada idioma escolhe a palavra e a concordância. */
enum NoticeItem {
  case Account, User, Application, Tenant, Provider, Group, ApiKey
}

/** Balão de aviso do que acabou de acontecer. Fica dentro da barra do topo, no espaço livre à esquerda dos
  * controles: não cobre a tabela nem os botões, e não empurra a página. Um aviso novo substitui o anterior.
  * Erro de formulário continua no painel, junto do campo. */
object Notice {

  private case class Entry(title: String, detail: String, isError: Boolean)

  private val SuccessMillis = 5000
  private val ErrorMillis   = 10000
  private val LeaveMillis   = 200 // o mesmo tempo da animação em tailwind.css

  private val current = Var(Option.empty[Entry])
  private val leaving = Var(false)
  private var timer   = Option.empty[Int]

  def success(title: String, detail: String): Unit = show(Entry(title, detail, isError = false))
  def error  (title: String, detail: String): Unit = show(Entry(title, detail, isError = true))

  def created(item: NoticeItem, name: String)(using dict: Dictionary): Unit = success(dict.noticeCreated(item), name)
  def updated(item: NoticeItem, name: String)(using dict: Dictionary): Unit = success(dict.noticeUpdated(item), name)
  def deleted(item: NoticeItem, name: String)(using dict: Dictionary): Unit = success(dict.noticeDeleted(item), name)

  private def show(entry: Entry): Unit = {
    leaving.set(false)
    current.set(Some(entry))
    startTimer(entry)
  }

  private def schedule(millis: Int)(f: => Unit): Unit = {
    stopTimer()
    timer = Some(dom.window.setTimeout(() => f, millis))
  }

  private def stopTimer(): Unit = {
    timer.foreach(dom.window.clearTimeout)
    timer = None
  }

  private def startTimer(entry: Entry): Unit = schedule(duration(entry))(close())

  private def duration(entry: Entry): Int = if entry.isError then ErrorMillis else SuccessMillis

  private def close(): Unit = {
    leaving.set(true)
    schedule(LeaveMillis)(current.set(None))
  }

  def render(using dict: Dictionary): HtmlElement = {

    def balloon(entry: Entry) = {
      div(
        cls("notice"),
        cls("is-error") := entry.isError,
        cls("is-leaving") <-- leaving.signal,
        // Com o mouse em cima, o aviso espera a leitura
        onMouseEnter --> { _ => if !leaving.now() then stopTimer() },
        onMouseLeave --> { _ => if !leaving.now() then startTimer(entry) },
        div(cls("notice-icon"), MaterialIcon(if entry.isError then "priority_high" else "check", "text-lg!")),
        div(
          cls("notice-text"),
          p(cls("notice-title") , entry.title),
          p(cls("notice-detail"), title(entry.detail), entry.detail),
        ),
        button(typ("button"), cls("notice-close"), Tooltip(dict.close), MaterialIcon("close", "text-base!"), onClick --> { _ => close() }),
        div(cls("notice-time"), styleAttr(s"animation-duration: ${duration(entry)}ms")), // quanto falta para sumir
      )
    }

    div(
      cls("notice-area"),
      role("status"),
      aria.live("polite"),
      child.maybe <-- current.signal.map(_.map(balloon)),
    )
  }
}
