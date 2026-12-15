package morbid.admin.views

import com.raquo.laminar.api.L.*
import morbid.admin.*

/** Rodapé das tabelas: intervalo exibido, itens por página e números das páginas. Some quando tudo cabe na menor página. */
object Pager {

  private val Sizes = Seq(10, 25, 50, 100)

  /** Itens por página. Vale para todas as tabelas, até recarregar. */
  val size: Var[Int] = Var(10)

  def lastPage(total: Int, size: Int): Int = ((total - 1) max 0) / size

  /** Primeira, última e as vizinhas da atual. `None` é o "…". */
  private def pages(current: Int, last: Int): Seq[Option[Int]] = {
    val from  = (current - 1) min (last - 3) max 0
    val to    = (current + 1) max 3          min last
    val shown = (Seq(0, last) ++ (from to to)).distinct.sorted
    shown.zip(-1 +: shown).flatMap { (page, previous) => Option.when(page - previous > 1)(None).toSeq :+ Some(page) }
  }

  /** `page` começa em zero e já vem dentro do limite. */
  def render(total: Signal[Int], page: Signal[Int])(goTo: Int => Unit)(using dict: Dictionary): HtmlElement = {

    val state = total.combineWith(page, size.signal).distinct

    def arrow(icon: String, label: String, target: Int, enabled: Boolean) = {
      button(
        typ("button"),
        cls("page"),
        title(label),
        aria.label(label),
        disabled(!enabled),
        MaterialIcon(icon),
        onClick --> { _ => goTo(target) },
      )
    }

    def number(current: Int)(item: Option[Int]): HtmlElement = item match
      case None    => span(cls("px-1"), "…")
      case Some(p) =>
        button(
          typ("button"),
          cls(if p == current then "page active" else "page"),
          aria.label(dict.pagerPage(p + 1)),
          if p == current then aria.current("page") else emptyMod,
          (p + 1).toString,
          onClick --> { _ => goTo(p) },
        )

    def buttons(count: Int, current: Int, perPage: Int): Seq[HtmlElement] = {
      val last = lastPage(count, perPage)
      if last == 0 then Seq.empty
      else arrow("chevron_left", dict.pagerPrevious, current - 1, current > 0) +:
        pages(current, last).map(number(current)) :+
        arrow("chevron_right", dict.pagerNext, current + 1, current < last)
    }

    div(
      cls("pager"),
      cls("hidden") <-- total.map(_ <= Sizes.head),
      span(
        cls("tabular-nums"),
        child.text <-- state.map((count, current, perPage) => dict.pagerRange(current * perPage + 1, ((current + 1) * perPage) min count, count))
      ),
      label(
        cls("flex items-center gap-2"),
        dict.pagerSize,
        select(
          cls("rounded border border-gray-300 px-2 py-1 text-sm bg-admin-card focus:outline-none focus:ring-2 focus:ring-admin-accent"),
          Sizes.map(s => option(value(s.toString), s.toString)),
          value <-- size.signal.map(_.toString),
          onChange.mapToValue.map(_.toInt) --> size,
        )
      ),
      navTag(
        cls("flex items-center gap-1 ml-auto"),
        aria.label(dict.pagerLabel),
        children <-- state.map(buttons)
      ),
    )
  }
}
