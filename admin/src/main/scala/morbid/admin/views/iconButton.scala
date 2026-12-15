package morbid.admin.views

import com.raquo.laminar.api.L.*
import morbid.admin.{Dictionary, Tooltip}

/** Botão que só tem ícone. O texto é obrigatório: aparece no tooltip e é lido pelo leitor de tela.
  *
  * {{{
  * IconButton("lock_reset", dict.passwordTitle)(onClick.mapTo(PasswordMode(u)) --> mode)
  * IconButton.edit(onClick.mapTo(EditMode(u)) --> mode)
  * }}}
  *
  * Para excluir, use o [[DeleteButton]], que já traz a confirmação. */
object IconButton {

  private def render(icon: String, text: String, kind: String)(mods: Seq[Modifier[HtmlElement]]): HtmlElement = {
    button(
      typ("button"),
      cls(s"icon-button $kind"),
      Tooltip(text),
      MaterialIcon(icon),
      mods,
    )
  }

  def apply (icon: String, text: String)(mods: Modifier[HtmlElement]*): HtmlElement = render(icon, text, "")(mods)
  def danger(icon: String, text: String)(mods: Modifier[HtmlElement]*): HtmlElement = render(icon, text, "is-danger")(mods)

  def edit  (mods: Modifier[HtmlElement]*)(using dict: Dictionary): HtmlElement = render("edit"  , dict.edit  , "")(mods)
  def close (mods: Modifier[HtmlElement]*)(using dict: Dictionary): HtmlElement = render("close" , dict.close , "")(mods)
}

/** Botões da coluna de ações. Só aparecem para quem pode alterar. */
object RowActions {
  def render(allowed: Signal[Boolean])(actions: HtmlElement*): HtmlElement = {
    div(
      cls("row-actions"),
      children <-- allowed.map(if _ then actions else Seq.empty),
    )
  }
}
