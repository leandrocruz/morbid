package morbid.admin

import com.raquo.laminar.api.L.*
import morbid.admin.views.Floating
import org.scalajs.dom

/** Explica os botões que só têm ícone. Há um balão só, no <body>: assim ele não é cortado pela rolagem da
  * tabela ou do painel, e aparece mais rápido que o `title` do navegador. Também aparece com o foco do teclado. */
object Tooltip {

  private val Attr        = "data-tip"
  private val DelayMillis = 150
  private val Gap         = 8

  private val tip = dataAttr("tip")

  private lazy val balloon = {
    val el = dom.document.createElement("div").asInstanceOf[dom.HTMLElement]
    el.className = "tooltip"
    el.setAttribute("aria-hidden", "true") // o leitor de tela usa o aria-label do botão
    dom.document.body.appendChild(el)
    el
  }

  private var current = Option.empty[dom.Element]
  private var timer   = Option.empty[Int]

  def apply(text: String): Modifier[HtmlElement]         = Seq(tip(text), aria.label(text))
  def apply(text: Signal[String]): Modifier[HtmlElement] = Seq(tip <-- text, aria.label <-- text)

  def install(): Unit = {
    dom.document.addEventListener("mouseover", (e: dom.Event) => follow(targetOf(e)))
    dom.document.addEventListener("focusin"  , (e: dom.Event) => follow(targetOf(e).filter(_.matches(":focus-visible"))))
    dom.document.addEventListener("focusout" , (_: dom.Event) => hide())
    dom.document.addEventListener("click"    , (_: dom.Event) => hide(), true)
    dom.document.addEventListener("scroll"   , (_: dom.Event) => hide(), true)
    dom.document.addEventListener("keydown"  , (_: dom.Event) => hide(), true)
  }

  private def targetOf(e: dom.Event): Option[dom.Element] = e.target match {
    case el: dom.Element => Option(el.closest(s"[$Attr]:not([aria-expanded=true])")) // com o balão do botão aberto, o tooltip atrapalha
    case _               => None
  }

  private def follow(target: Option[dom.Element]): Unit = {
    if target != current then {
      hide()
      current = target
      timer   = target.map(el => dom.window.setTimeout(() => show(el), DelayMillis))
    }
  }

  private def hide(): Unit = {
    timer.foreach(dom.window.clearTimeout)
    timer   = None
    current = None
    balloon.classList.remove("is-visible")
  }

  private def show(el: dom.Element): Unit = {
    if dom.document.body.contains(el) then {
      balloon.textContent = el.getAttribute(Attr)
      Floating.place(balloon, el, Gap)
      balloon.classList.add("is-visible")
    }
  }
}
