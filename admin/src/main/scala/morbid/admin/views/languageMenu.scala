package morbid.admin.views

import com.raquo.laminar.api.L.*
import morbid.admin.*
import org.scalajs.dom

/** Escolha do idioma com bandeiras. Não é um <select>, que não aceita imagens nas opções. */
object LanguageMenu {

  private val languages = Seq(
    (pt_BR, "br", "Português"),
    (en_US, "us", "English"),
  )

  private def flag(code: String) = img(cls("w-5 rounded-[2px] shrink-0"), src(s"/flags/$code.png"), alt(""))

  def render(using dict: Dictionary): HtmlElement = {

    val opened                 = Var(false)
    val (_, code, name)        = languages.find(_._1 == I18n.lang.now()).getOrElse(languages.head)
    val container: HtmlElement = div(cls("relative text-sm"))

    def isOutside(ev: dom.MouseEvent) = ev.target match
      case node: dom.Node => !container.ref.contains(node)
      case _              => false

    def item(lang: Language, code: String, name: String) =
      button(
        typ("button"),
        cls("flex items-center gap-2 w-full px-3 py-2 text-left cursor-pointer hover:bg-admin-hover/50"),
        cls("font-medium") := (lang == I18n.lang.now()),
        flag(code),
        name,
        onClick --> { _ =>
          opened.set(false)
          I18n.setLang(lang)
        },
      )

    container.amend(
      documentEvents(_.onMouseDown).filter(isOutside)          .mapTo(false) --> opened,
      documentEvents(_.onKeyDown)  .filter(_.key == "Escape")  .mapTo(false) --> opened,
      button(
        typ("button"),
        cls("flex items-center gap-2 border border-admin-border rounded-sm px-2 py-1 bg-admin-card cursor-pointer"),
        aria.label(dict.chooseLanguage),
        aria.expanded <-- opened.signal,
        flag(code),
        name,
        MaterialIcon("expand_more", "language-arrow text-admin-muted"),
        onClick --> { _ => opened.update(!_) },
      ),
      child.maybe <-- opened.signal.map(Option.when(_)(
        div(
          cls("absolute right-0 top-full mt-1 min-w-full py-1 bg-admin-card border border-admin-border rounded-sm shadow-lg z-20"),
          languages.map(item),
        )
      )),
    )
  }
}
