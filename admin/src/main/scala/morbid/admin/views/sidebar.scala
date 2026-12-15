package morbid.admin.views

import com.raquo.laminar.api.L.*
import morbid.admin.*

object Sidebar {

  case class SidebarSection(label: String, links: Seq[(String, String, Page)])

  def render(using dict: Dictionary): HtmlElement = {

    val sections = Seq(
      SidebarSection(
        dict.sidebarManagement,
        Seq(
          (dict.sidebarApps,     "apps",           ApplicationsPage),
          (dict.sidebarAccounts, "apartment",      AccountsPage),
          (dict.sidebarTenants,  "corporate_fare", TenantsPage),
        )
      ),
    )

    navTag(
      cls("flex flex-col gap-6"),
      sections.map(renderSection)
    )
  }

  /** Marca no canto da tela. Leva para a página inicial. */
  def logo: HtmlElement = {
    a(
      cls("admin-logo"),
      AdminRouter.instance.linkTo(DashboardPage),
      span(cls("mark"), MaterialIcon("shield_person")),
      span(
        cls("flex flex-col leading-none"),
        span(cls("name"), "Morbid"),
        span(cls("tag"), "Admin"),
      )
    )
  }

  private def renderSection(section: SidebarSection): HtmlElement = {
    div(
      cls("sidebar-section"),
      div(cls("section-header"), section.label),
      div(
        cls("section-links"),
        section.links.map { (label, icon, page) =>
          a(
            cls("nav-link"),
            cls("active") <-- AdminRouter.instance.page.map(Breadcrumb.isWithin(_, page)),
            AdminRouter.instance.linkTo(page),
            MaterialIcon(icon),
            span(label)
          )
        }
      )
    )
  }
}
