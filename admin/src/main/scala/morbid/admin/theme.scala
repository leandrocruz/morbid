package morbid.admin

import com.raquo.laminar.api.L.*
import org.scalajs.dom

/** Modo claro ou escuro. A classe `dark` no <html> troca as cores (ver tailwind.css).
  * O index.html já põe a classe antes de a tela carregar, para não piscar em branco. */
object Theme {

  private val StorageKey = "morbid-admin-theme"

  val isDark: Var[Boolean] = Var(dom.window.localStorage.getItem(StorageKey) == "dark")

  def toggle(): Unit = {
    isDark.update(!_)
    dom.window.localStorage.setItem(StorageKey, if isDark.now() then "dark" else "light")
    applyClass()
  }

  def applyClass(): Unit = {
    if isDark.now() then dom.document.documentElement.classList.add("dark")
    else dom.document.documentElement.classList.remove("dark")
  }
}
