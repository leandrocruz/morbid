package morbid.admin.views

import com.raquo.laminar.api.L.*
import morbid.admin.*
import org.scalajs.dom

import scala.collection.mutable
import scala.scalajs.js

/** Tabela com páginas (`Pager`) e ordenação ao clicar no título da coluna. Mesma forma de uso do `DataTable` do medulla, que não permite
  * mexer no cabeçalho. Só as colunas com `sortBy` ordenam. Começa pela primeira coluna, crescente. */
object DataTable {

  case class Column[V](
    header : String,
    render : V => HtmlElement,
    cls    : String              = "",
    sort   : Option[V => String] = None,
  ) {
    def sortBy(text: V => String): Column[V] = copy(sort = Some(text))
  }

  case class RowState(highlighted: Var[Boolean]) {
    def highlight(active: Boolean): Unit = highlighted.set(active)
  }

  private case class Sort(column: Int, ascending: Boolean)

  // Ignora maiúsculas e acentos, e põe "Conta 2" antes de "Conta 10" (serve também para os números)
  private val collator = js.Dynamic.newInstance(js.Dynamic.global.Intl.Collator)("pt-BR", js.Dynamic.literal(numeric = true, sensitivity = "base"))

  private val textOrdering: Ordering[String] = (a, b) => collator.compare(a, b).asInstanceOf[Double].toInt

  def simple[K, V](columns: Seq[Column[V]], key: V => K)(using Dictionary): Table[K, V] = new Table(columns, key)

  class Table[K, V](columns: Seq[Column[V]], key: V => K)(using Dictionary) {

    private val cache = mutable.Map.empty[K, RowState]
    private val sort  = Var(Sort(0, ascending = true))
    private val page  = Var(0)

    private def ensureRow(key: K): RowState = cache.getOrElseUpdate(key, RowState(Var(false)))

    def row(key: K): Option[RowState] = cache.get(key)

    private def sorted(items: Seq[V], by: Sort): Seq[V] = columns(by.column).sort match
      case None       => items
      case Some(text) => items.sortBy(text)(using if by.ascending then textOrdering else textOrdering.reverse)

    private def renderHeader(col: Column[V], index: Int): HtmlElement = {

      def toggle(current: Sort) = if current.column == index then current.copy(ascending = !current.ascending) else Sort(index, ascending = true)

      val active = sort.signal.map(s => Option.when(s.column == index)(s.ascending))

      col.sort match
        case None    => th(cls(col.cls), col.header)
        case Some(_) =>
          th(
            cls(col.cls),
            aria.sort <-- active.map(_.fold("none")(asc => if asc then "ascending" else "descending")),
            button(
              typ("button"),
              cls("sort"),
              cls("active") <-- active.map(_.isDefined),
              col.header,
              child <-- active.map(asc => MaterialIcon(if asc.getOrElse(true) then "arrow_upward" else "arrow_downward")),
              onClick --> { _ => sort.update(toggle); page.set(0) },
            )
          )
    }

    private def renderRow(key: K, initial: V, value: Signal[V]): HtmlElement = {
      tr(
        cls("medulla"),
        cls("highlight") <-- ensureRow(key).highlighted,
        columns.map(col => td(cls("medulla"), cls(col.cls), child <-- value.map(col.render)))
      )
    }

    /** Item novo: vai para a página dele. Item excluído ou editado: fica onde está. Outra lista (filtro, aba): volta ao início. */
    private def follow(before: Seq[K], now: Seq[K]): Unit = {
      val added   = now.toSet -- before
      val removed = before.toSet -- now
      if      added.size == 1 && removed.isEmpty  then page.set(now.indexOf(added.head) / Pager.size.now())
      else if added.nonEmpty  || removed.size > 1 then page.set(0)
    }

    // Troca de página pelo rodapé: se o começo da tabela saiu da tela, volta para ele
    private def goTo(root: => dom.Element)(target: Int): Unit = {
      page.set(target)
      if root.getBoundingClientRect().top < 0 then root.scrollIntoView(true)
    }

    def render(items: Signal[Seq[V]]): HtmlElement = {

      val ordered = items.combineWith(sort.signal).map(sorted)
      val total   = ordered.map(_.size)
      val current = total.combineWith(page.signal, Pager.size.signal).map((count, p, size) => p min Pager.lastPage(count, size)) // a última página pode sumir
      val visible = ordered.combineWith(current, Pager.size.signal).map((all, p, size) => all.slice(p * size, (p + 1) * size))

      var keys = Seq.empty[K]

      lazy val root: HtmlElement = div(
        cls("scroll-mt-20"),
        ordered.map(_.map(key)) --> { now => follow(keys, now); keys = now },
        Pager.size.signal.changes --> { _ => page.set(0) },
        table(
          cls("medulla"),
          thead(tr(columns.zipWithIndex.map(renderHeader))),
          tbody(children <-- visible.split(key)(renderRow)),
        ),
        Pager.render(total, current)(goTo(root.ref)),
      )

      root
    }
  }
}
