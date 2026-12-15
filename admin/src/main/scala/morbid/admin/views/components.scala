package morbid.admin.views

import com.raquo.laminar.api.L
import com.raquo.laminar.api.L.*
import medulla.ui.inputs.InputVar
import morbid.admin.{Dictionary, Session}

import scala.util.{Failure, Try}

object PageHeader {

  def render(title: String, subtitle: String, actions: HtmlElement*): HtmlElement =
    div(
      cls("page-header"),
      div(
        cls("info"),
        h1(title),
        p(subtitle)
      ),
      div(
        cls("flex items-center gap-2"),
        actions
      )
    )
}

object StatusLabel {

  def text(isActive: Boolean)(using dict: Dictionary): String = if isActive then dict.active else dict.inactive

  def render(isActive: Boolean)(using dict: Dictionary): HtmlElement = {
    span(
      cls("label"),
      cls(if isActive then "active" else "inactive"),
      text(isActive)
    )
  }
}

object Pills {
  def of(pills: Seq[Modifier[HtmlElement]]) = div(cls("flex gap-2"), pills.map(p => span(cls("label bg-green-300"), p)))
}

object SearchBox {

  def render(hint: String, onSearch: String => Unit): HtmlElement =
    div(
      cls("relative"),
      span(
        cls("material-symbols-outlined absolute left-3 top-1/2 -translate-y-1/2 text-admin-muted text-lg"),
        "search"
      ),
      input(
        cls("medulla pl-10"),
        typ("text"),
        placeholder(hint),
        onInput.mapToValue --> { v => onSearch(v) }
      )
    )
}

/** Campo de filtro com um X para limpar. O `pr-9` reserva o espaço do X, então o texto digitado nunca passa por baixo dele. */
object FilterInput {

  def render(hint: String, text: Signal[String])(onText: String => Unit)(using dict: Dictionary): HtmlElement = {

    val field = input(
      cls("w-full rounded border border-gray-300 pl-3 pr-9 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-admin-accent"),
      typ("text"),
      placeholder(hint),
      controlled(
        value <-- text,
        onInput.mapToValue --> { v => onText(v) },
      ),
    )

    def clear = button(
      typ("button"),
      cls("absolute right-2.5 top-1/2 -translate-y-1/2 flex p-0.5 cursor-pointer text-gray-400 hover:text-admin-text"),
      title(dict.filterClearField),
      aria.label(dict.filterClearField),
      MaterialIcon("close", "filter-clear"),
      onClick --> { _ =>
        onText("")
        field.ref.focus()
      },
    )

    div(
      cls("relative w-64"),
      field,
      child.maybe <-- text.map(_.nonEmpty).distinct.map(Option.when(_)(clear)),
    )
  }
}

object MaterialIcon {
  def apply(name: String, extraCls: String = ""): HtmlElement =
    span(cls(s"material-symbols-outlined $extraCls"), name)
}

enum StatusFilter:
  case All, Active, Inactive

  def accepts(active: Boolean): Boolean = this match
    case All      => true
    case Active   => active
    case Inactive => !active

/** Tabela com abas de status. Cada aba mostra quantos itens tem e filtra a lista. Filtros e tabela ficam no mesmo quadro. */
object StatusTable {

  /** `items` já vem com os outros filtros aplicados, então a contagem de cada aba é o que se vê ao clicar nela.
    * `feminine` só muda o texto: "Ativas" (contas) ou "Ativos" (usuários). */
  def render[T](
    items    : Signal[Seq[T]],
    feminine : Boolean             = false,
    filters  : Option[HtmlElement] = None,
  )(isActive: T => Boolean)(table: Signal[Seq[T]] => HtmlElement)(using dict: Dictionary): HtmlElement = {

    val status = Var(StatusFilter.All)
    val rows   = items.combineWith(status.signal).map((all, st) => all.filter(it => st.accepts(isActive(it))))

    def tab(st: StatusFilter, label: String, countCls: String) = {
      val selected = status.signal.map(_ == st)
      button(
        typ("button"),
        cls("flex items-center gap-2 py-3 -mb-px border-b-2 text-sm cursor-pointer transition-colors"),
        cls("border-admin-accent text-admin-text font-medium")             <-- selected,
        cls("border-transparent text-admin-muted hover:text-admin-text")   <-- selected.map(!_),
        aria.pressed                                                       <-- selected.map(_.toString),
        label,
        span(
          cls(s"min-w-6 px-1.5 py-0.5 rounded-full text-xs text-center tabular-nums $countCls"),
          child.text <-- items.map(_.count(it => st.accepts(isActive(it))).toString)
        ),
        onClick.mapTo(st) --> status,
      )
    }

    div(
      cls("admin-card !p-0"),
      div(
        cls("flex gap-6 px-6 border-b border-admin-border"),
        tab(StatusFilter.All     , dict.filterStatusAll     (feminine), "bg-admin-bg"),
        tab(StatusFilter.Active  , dict.filterStatusActive  (feminine), "bg-admin-success-bg text-admin-success-fg"),
        tab(StatusFilter.Inactive, dict.filterStatusInactive(feminine), "bg-admin-error-bg text-admin-error-fg"),
      ),
      filters.map(_.amend(cls("flex flex-wrap items-center gap-3 px-6 pt-4"))),
      div(
        cls("px-6 pt-2 pb-6 overflow-x-auto"),
        table(rows),
        child.maybe <-- rows.map(_.isEmpty).distinct.map(Option.when(_)(
          div(cls("text-sm text-admin-muted text-center pt-6"), dict.filterNoResults)
        )),
      ),
    )
  }
}

/** Interruptor de liga e desliga. Continua sendo um checkbox, então funciona com o teclado (espaço). O desenho está em tailwind.css. */
object Switch {

  def apply(isOn: Signal[Boolean], isDisabled: Signal[Boolean] = Signal.fromValue(false))(onToggle: Boolean => Unit): HtmlElement = {
    input(
      typ("checkbox"),
      role("switch"),
      cls("switch"),
      disabled <-- isDisabled,
      controlled(checked <-- isOn, onInput.mapToChecked --> { on => onToggle(on) }),
    )
  }

  /** Com o texto ao lado, que também liga e desliga. */
  def labeled(in: InputVar[Boolean], text: String): HtmlElement = {
    label(
      cls("flex items-center gap-3 w-fit cursor-pointer text-sm text-admin-text"),
      Switch(in.must.map(_.getOrElse(false)))(on => in.set(Some(if on then "sim" else "não"))), // ver SafeConverter[Boolean], do medulla
      text,
    )
  }
}

object TextSearch {

  /** Sem acentos e em minúsculas, para comparar textos de busca. */
  def normalize(text: String): String = {
    java.text.Normalizer.normalize(text.trim, java.text.Normalizer.Form.NFD).replaceAll("[\u0300-\u036f]", "").toLowerCase
  }
}

/** Listas que dependem da aplicação escolhida no topo. */
object AppScoped {

  /** Carrega ao abrir e de novo a cada troca de aplicação. */
  def load[T](fetch: => EventStream[Try[T]])(using dict: Dictionary): EventStream[Option[Try[T]]] = {
    Session.selectedApp.signal.flatMapSwitch {
      case None    => EventStream.fromValue(Some(Failure(Exception(dict.selectAppFirst))))
      case Some(_) => EventStream.merge(EventStream.fromValue(None), fetch.map(Some(_)))
    }
  }

  /** Alterações feitas na tela desde a última carga. A lista nova já vem com as anteriores. */
  def changes[E](events: EventStream[E]): Signal[Seq[E]] = {
    EventStream.merge(events.map(Some(_)), Session.selectedApp.signal.changes.map(_ => None)).scanLeft(Seq.empty[E]) {
      case (all, Some(event)) => all :+ event
      case (_  , None)        => Seq.empty
    }
  }
}
