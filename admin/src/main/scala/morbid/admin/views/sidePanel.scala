package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.ui.Buttons
import medulla.ui.overlay.Overlay
import morbid.admin.Dictionary
import org.scalajs.dom

/** Painel lateral direito. Esc e clique fora acionam o botão `cancel` do painel: se ele estiver desabilitado
  * (gravação em andamento) ou não existir (a chave de API só aparece uma vez), o painel continua aberto. */
object SidePanel {

  private val dismissAttr = dataAttr("dismiss")

  def cancel = Buttons.secondary.amend(dismissAttr("true"))

  /** Título e botão de fechar. */
  def header(title: String)(close: Modifier[HtmlElement])(using Dictionary): HtmlElement = {
    div(
      cls("panel-header"),
      h2(title),
      IconButton.close(close),
    )
  }

  def apply(opened: Signal[Boolean], content: Signal[HtmlElement]): Signal[Option[HtmlElement]] = opened.map(Option.when(_)(render(content)))

  // O cursor já começa no primeiro campo de texto que dá para editar. Nos cadastros, o primeiro campo é sempre obrigatório
  private def focusFirst(panel: dom.Element): Unit = panel.querySelector("input:not([type=checkbox]):not([readonly]):not([disabled])") match
    case field: dom.html.Input => field.focus()
    case _                     => ()

  private def render(content: Signal[HtmlElement]): HtmlElement = {

    val panel = div(cls("fixed top-0 right-0 h-full bg-admin-card w-md max-w-full"), child <-- content.map(_.amend(onMountCallback(ctx => focusFirst(ctx.thisNode.ref)))))

    def dismiss() = panel.ref.querySelector("button[data-dismiss]") match
      case btn: dom.html.Button => btn.click()
      case _                    => ()

    def isOutside(ev: dom.MouseEvent) = ev.target match
      case node: dom.Node => !panel.ref.contains(node)
      case _              => false

    // No mousedown, e não no click: selecionar um texto e soltar o mouse fora do painel não pode fechá-lo
    Overlay(panel).amend(
      onMouseDown.filter(ev => ev.button == 0 && isOutside(ev)) --> { _ => dismiss() },
      documentEvents(_.onKeyDown).filter(_.key == "Escape")     --> { _ => dismiss() },
    )
  }
}
