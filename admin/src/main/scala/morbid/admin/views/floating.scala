package morbid.admin.views

import org.scalajs.dom

/** Posiciona um balão `fixed` apontando para um elemento. Prefere ficar acima dele; sem espaço, vai para baixo.
  * O CSS usa a classe `is-below` e a variável `--arrow` (posição da seta) para desenhar a ponta. */
object Floating {

  private val Margin = 8

  /** `top` é o espaço reservado no alto da tela, por exemplo para a barra do topo. */
  def place(balloon: dom.HTMLElement, target: dom.Element, gap: Int, top: Int = 0): Unit = {
    val box    = target.getBoundingClientRect()
    val screen = dom.document.documentElement
    val center = box.left + box.width / 2
    val left   = (center - balloon.offsetWidth / 2.0).min(screen.clientWidth - balloon.offsetWidth - Margin).max(Margin)
    val above  = box.top - balloon.offsetHeight - gap
    val below  = above < top + Margin
    val lowest = (screen.clientHeight - balloon.offsetHeight - Margin).max(top + Margin) // janela baixa demais: melhor cobrir o botão que sair da tela
    balloon.style.left = s"${left}px"
    balloon.style.top  = s"${if below then (box.bottom + gap).min(lowest) else above}px"
    balloon.style.setProperty("--arrow", s"${center - left}px")
    balloon.classList.toggle("is-below", below)
  }
}
