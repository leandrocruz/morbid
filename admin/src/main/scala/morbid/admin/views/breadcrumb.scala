package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.fetch.Fetcher
import morbid.admin.*
import morbid.admin.api.*
import morbid.admin.codec.given
import morbid.types.*

import scala.concurrent.ExecutionContext.Implicits.global
import scala.util.Success

/** Nomes das contas já carregadas, para as telas internas dizerem de qual conta são. */
object AccountNames {

  private val names = Var(Map.empty[AccountId, AccountName])

  def remember(items: Seq[AccountResponse]): Unit = names.update(_ ++ items.map(a => a.id -> a.name))

  def isKnown(acc: AccountId): Boolean = names.now().contains(acc)

  def of(acc: AccountId)(using dict: Dictionary): Signal[String] = {
    names.signal.map(_.get(acc).map(AccountName.value).getOrElse(s"${dict.account} ${AccountId.value(acc)}"))
  }
}

/** Caminho de volta, acima do título das telas internas: "← Contas / Acme". */
object Breadcrumb {

  /** A tela de onde se chega em cada tela interna. */
  def parentOf(page: Page): Option[Page] = page match
    case AccountUsersPage(_)       => Some(AccountsPage)
    case AccountProvidersPage(_)   => Some(AccountsPage)
    case AccountApiKeysPage(_)     => Some(AccountsPage)
    case AccountAppsPage(_)        => Some(AccountsPage)
    case AccountGroupsPage(_)      => Some(AccountsPage)
    case GroupUsersPage(acc, _, _) => Some(AccountGroupsPage(acc))
    case AppRolesPage(_)           => Some(ApplicationsPage)
    case _                         => None

  /** Se `page` é `other` ou fica dentro dela. */
  def isWithin(page: Page, other: Page): Boolean = page == other || parentOf(page).exists(isWithin(_, other))

  def render(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    def link(page: Page, text: String)        = a(cls("hover:text-admin-text hover:underline"), AdminRouter.instance.linkTo(page), text)
    def current(text: Modifier[HtmlElement]) = span(cls("font-medium text-admin-text"), text)

    def accountOf(page: Page): Option[AccountId] = page match
      case AccountUsersPage(acc)     => Some(acc)
      case AccountProvidersPage(acc) => Some(acc)
      case AccountApiKeysPage(acc)   => Some(acc)
      case AccountAppsPage(acc)      => Some(acc)
      case AccountGroupsPage(acc)    => Some(acc)
      case GroupUsersPage(acc, _, _) => Some(acc)
      case _                         => None

    def account(page: Page) = accountOf(page).toSeq.flatMap { acc =>
      Seq(link(AccountsPage, dict.sidebarAccounts), current(child.text <-- AccountNames.of(acc)))
    }

    def trail(page: Page): Seq[HtmlElement] = page match
      case GroupUsersPage(acc, _, grp) => account(page) ++ Seq(link(AccountGroupsPage(acc), dict.groupsTitle), current(GroupCode.value(grp)))
      case AppRolesPage(app)           => Seq(link(ApplicationsPage, dict.sidebarApps), current(ApplicationCode.value(app)))
      case _                           => account(page)

    // Quem abre o endereço direto (ou dá F5) não passou pela lista de contas
    def loadName(page: Page): Modifier[HtmlElement] = {
      if accountOf(page).forall(AccountNames.isKnown) then emptyMod
      else fetcher.execute(Endpoints.listAccounts).collect { case Success(items) => items } --> AccountNames.remember
    }

    div(
      child.maybe <-- AdminRouter.instance.page.map { page =>
        parentOf(page).map { parent =>
          navTag(
            cls("flex items-center gap-2 mb-3 text-sm text-admin-muted"),
            loadName(page),
            a(
              cls("flex rounded p-1 -ml-1 hover:bg-admin-hover hover:text-admin-text"),
              AdminRouter.instance.linkTo(parent),
              title(dict.back),
              aria.label(dict.back),
              MaterialIcon("arrow_back", "breadcrumb-back"),
            ),
            trail(page).zipWithIndex.flatMap { (item, i) => Option.when(i > 0)(span("/")).toSeq :+ item },
          )
        }
      }
    )
  }
}
