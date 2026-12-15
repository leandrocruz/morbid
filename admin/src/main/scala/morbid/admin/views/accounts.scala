package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.fetch.Fetcher
import medulla.ui.inputs.{InputVar, given}
import medulla.ui.{Buttons, Input, Select}
import medulla.utils.{Mediator, Signals}
import morbid.admin.*
import morbid.admin.api.*
import morbid.admin.codec.given
import morbid.admin.converters.given
import morbid.types.*

import scala.concurrent.ExecutionContext.Implicits.global
import scala.scalajs.js
import scala.util.{Failure, Success, Try}

object AccountsView {

  sealed trait CrudEvent
  case class Created(item: AccountResponse) extends CrudEvent
  case class Updated(item: AccountResponse) extends CrudEvent
  case class Deleted(id: AccountId)         extends CrudEvent

  private sealed trait ModalMode
  private case object Closed     extends ModalMode
  private case object CreateMode extends ModalMode
  private case class EditMode  (acc: AccountResponse) extends ModalMode
  private case class DeleteMode(acc: AccountResponse) extends ModalMode
  private case class LinkMode  (acc: AccountResponse, admin: Email) extends ModalMode

  private case class Filters(
    name   : String                = "",
    tenant : Option[TenantId]       = None,
  ) {
    def isEmpty: Boolean = name.isEmpty && tenant.isEmpty
  }

  private def applyFilters(items: Seq[AccountResponse], f: Filters): Seq[AccountResponse] = {
    val q = TextSearch.normalize(f.name)
    items
      .filter(a => q.isEmpty || TextSearch.normalize(AccountName.value(a.name)).contains(q))
      .filter(a => f.tenant.forall(_ == a.tenant))
  }

  def render(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    // Larguras fixas. O nome fica com o que sobra
    def columns(mode: Var[ModalMode]) = Seq(
      DataTable.Column[AccountResponse](dict.columnName   , it => span(AccountName.value(it.name))).sortBy(it => AccountName.value(it.name)),
      DataTable.Column[AccountResponse](dict.columnCode   , it => span(cls("font-mono text-xs"), AccountCode.value(it.code)), "w-[7.5%]").sortBy(it => AccountCode.value(it.code)),
      DataTable.Column[AccountResponse](dict.columnId     , it => span(AccountId.value(it.id)), "w-[5.5%]").sortBy(it => AccountId.value(it.id).toString),
      DataTable.Column[AccountResponse](dict.columnStatus , it => StatusLabel.render(it.active), "w-[8.7%]").sortBy(it => StatusLabel.text(it.active)),
      DataTable.Column[AccountResponse](dict.usersTitle   , it =>
        a(
          cls("inline-flex items-center gap-1 text-admin-muted hover:text-admin-text cursor-pointer"),
          AdminRouter.instance.linkTo(AccountUsersPage(it.id)),
          MaterialIcon("people", "text-lg"),
          span(cls("text-sm"), dict.usersTitle),
        ),
        "w-[11.7%]",
      ),
      DataTable.Column[AccountResponse](dict.groupsTitle  , it =>
        a(
          cls("inline-flex items-center gap-1 text-admin-muted hover:text-admin-text cursor-pointer"),
          AdminRouter.instance.linkTo(AccountGroupsPage(it.id)),
          MaterialIcon("groups", "text-lg"),
          span(cls("text-sm"), dict.groups),
        ),
        "w-[10.8%]",
      ),
      DataTable.Column[AccountResponse](dict.providersTitle, it =>
        a(
          cls("inline-flex items-center gap-1 text-admin-muted hover:text-admin-text cursor-pointer"),
          AdminRouter.instance.linkTo(AccountProvidersPage(it.id)),
          MaterialIcon("vpn_key", "text-lg"),
          span(cls("text-sm"), dict.sidebarProviders),
        ),
        "w-[13.2%]",
      ),
      DataTable.Column[AccountResponse](dict.apiKeysTitle , it =>
        a(
          cls("inline-flex items-center gap-1 text-admin-muted hover:text-admin-text cursor-pointer"),
          AdminRouter.instance.linkTo(AccountApiKeysPage(it.id)),
          MaterialIcon("api", "text-lg"),
          span(cls("text-sm"), dict.sidebarApiKeys),
        ),
        "w-[10.5%]",
      ),
      DataTable.Column[AccountResponse](dict.accountAppsTitle, it =>
        a(
          cls("inline-flex items-center gap-1 text-admin-muted hover:text-admin-text cursor-pointer"),
          AdminRouter.instance.linkTo(AccountAppsPage(it.id)),
          MaterialIcon("apps", "text-lg"),
          span(cls("text-sm"), dict.sidebarApps),
        ),
        "w-[13%]",
      ),
      DataTable.Column[AccountResponse](dict.columnActions, it =>
        div(
          cls("flex items-center gap-2"),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-text")    , MaterialIcon("edit",   "text-lg"), onClick.mapTo(EditMode(it))   --> mode)
          )),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-error-fg"), MaterialIcon("delete", "text-lg"), onClick.mapTo(DeleteMode(it)) --> mode)
          )),
        ),
        "w-[9%]",
      ),
    )

    def applyChanges(tbl: DataTable.Table[AccountId, AccountResponse])(changes: Seq[CrudEvent], items: Seq[AccountResponse]): Seq[AccountResponse] = {
      changes.foldLeft(items) { (buffer, change) =>
        change match
          case Deleted(id)   => buffer.filterNot(_.id == id)
          case Created(item) => buffer :+ item
          case Updated(item) =>
            tbl.row(item.id).foreach { row =>
              row.highlight(true)
              js.timers.setTimeout(1500)(row.highlight(false))
            }
            buffer.filterNot(_.id == item.id) :+ item
      }
    }

    val data    = Var(Option.empty[Try[Seq[AccountResponse]]])
    val mode    = Var(Closed.asInstanceOf[ModalMode])
    val filters = Var(Filters())
    val events  = EventBus[CrudEvent]()
    val changes = AppScoped.changes(events.events)

    /** Re-fetch whenever the TopBar app selector changes. With an app picked,
      * the admin-api `/accounts` call carries `X-Admin-App` and the server
      * filters by `account_to_app`; without a pick, the header is dropped and
      * admin-api returns every account in the system. */
    val loadTrigger  = EventBus[Option[ApplicationCode]]()
    val accountsFlow: EventStream[Option[Try[Seq[AccountResponse]]]] =
      loadTrigger.events.flatMapSwitch { _ =>
        fetcher.execute(Endpoints.listAccounts).map(Some(_))
      }
    val tbl     = DataTable.simple(columns(mode), _.id)
    val all     = changes.combineWith(data).map {
      case (chs, Some(Success(items))) => applyChanges(tbl)(chs, items).sortBy(a => AccountName.value(a.name))
      case _                           => Seq.empty[AccountResponse]
    }
    val rows    = all.combineWith(filters.signal).map((items, f) => applyFilters(items, f))
    val tenants = all.map(_.map(_.tenant).distinct.sortBy(TenantId.value))
    val known   = Var(Option.empty[Try[Seq[TenantResponse]]])

    val opened  = mode.signal.map {
      case Closed => false
      case _      => true
    }

    val status = data.signal.map {
      case None               => (false, Some(div(dict.loading)))
      case Some(Failure(err)) => (false, Some(div(s"${dict.loadError}: ${ErrorText.of(err)}")))
      case _                  => (true , None)
    }

    val modalContent = mode.signal.map {
      case Closed          => div()
      case CreateMode      => renderCreateModal(known.signal, mode, events)
      case LinkMode(a, e)  => PasswordLink.render(dict.accountsCreated, dict.accountsCreatedInfo(AccountName.value(a.name), AccountId.value(a.id)), a.id, e, auto = true, mode.writer.contramap(_ => Closed))
      case EditMode(acc)   => renderEditModal  (acc, mode, events)
      case DeleteMode(acc) => renderDeleteModal(acc, mode, events)
    }

    def renderFilters = {
      val nameInput = FilterInput.render(dict.filterByName, filters.signal.map(_.name)) { v => filters.update(_.copy(name = v)) }

      val tenantSelect = select(
        cls("rounded border border-gray-300 px-3 py-2 text-sm bg-admin-card focus:outline-none focus:ring-2 focus:ring-admin-accent"),
        value <-- filters.signal.map(_.tenant.map(TenantId.value(_).toString).getOrElse("")),
        onChange.mapToValue --> { v =>
          val t = if v.isEmpty then None else Try(TenantId.of(v.toLong)).toOption
          filters.update(_.copy(tenant = t))
        },
        option(value(""), dict.filterTenantAll),
        children <-- tenants.combineWith(known.signal).map { (ids, all) =>
          val names = all.flatMap(_.toOption).getOrElse(Seq.empty).map(t => t.id -> TenantName.value(t.name)).toMap
          ids.map(t => option(value(TenantId.value(t).toString), names.getOrElse(t, s"${dict.filterTenant} ${TenantId.value(t)}")))
        },
      )

      val clearButton = Buttons.secondary.amend(
        dict.filterClear,
        disabled <-- filters.signal.map(_.isEmpty),
        onClick --> { _ => filters.set(Filters()) },
      )

      div(
        nameInput,
        tenantSelect,
        clearButton,
      )
    }

    def renderTable(loaded: Boolean) = Option.when(loaded) {
      StatusTable.render(rows, feminine = true, filters = Some(renderFilters))(_.active)(tbl.render)
    }

    div(
      /* subscribe to the flow BEFORE emitting the initial trigger: the EventBus has
       * no replay, so an emission before accountsFlow is subscribed would be lost
       * (causing a permanent loading state on fresh mount). */
      accountsFlow --> data,
      all --> AccountNames.remember,
      fetcher.execute(Endpoints.listTenants).map(Some(_)) --> known,
      onMountCallback { _ => loadTrigger.emit(Session.selectedApp.now()) },
      Session.selectedApp.signal.changes --> loadTrigger.writer,
      PageHeader.render(dict.accountsTitle, dict.accountsSubtitle, div(
        child.maybe <-- Session.isAdmin.map(Option.when(_)(
          Buttons.primary.amend(dict.accountsNew, onClick.mapTo(CreateMode) --> mode)
        ))
      )),
      child.maybe <-- status.map(_._2),
      child.maybe <-- status.map(_._1).map(renderTable),
      child.maybe <-- SidePanel(opened, modalContent),
    )
  }

  private def validCode(code: String): Boolean = code.matches("[a-zA-Z0-9_]{1,16}") // a mesma regra do servidor

  private def renderCreateModal(
    tenants : Signal[Option[Try[Seq[TenantResponse]]]],
    mode    : Var[ModalMode],
    events  : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val name   = InputVar.of[AccountName](AccountName.of(""))
    val code   = InputVar.of[AccountCode](AccountCode.of(""))
    val tenant = InputVar.of[String]("1")
    val number = InputVar.of[String]("") // id da conta no legado (console4)
    val admin  = InputVar.of[String]("")

    val numberId = number.maybe.map(_.flatMap {
      case None      => Success(None)
      case Some(str) => str.trim.toLongOption.filter(_ > 0).map(id => Success(Some(AccountId.of(id)))).getOrElse(Failure(Exception(dict.accountsNumberInvalid)))
    })

    val adminEmail = admin.maybe.map(_.flatMap {
      case None      => Success(None)
      case Some(str) => if str.trim.matches("[^\\s@]+@[^\\s@.]+(\\.[^\\s@.]+)+") then Success(Some(Email.of(str.trim))) else Failure(Exception(dict.usersEmailInvalid))
    })

    val req = InputVar.combine(Failure(Exception("")))(name.must, code.must, tenant.must, numberId, adminEmail) { (theName, theCode, theTenantStr, theId, theAdmin) =>
      (AccountName.value(theName).isBlank, AccountCode.value(theCode), Try(theTenantStr.toLong)) match
        case (true, _, _)               => Failure(Exception(dict.accountsNameRequired))
        case (_, c, _) if c.isBlank     => Failure(Exception(dict.accountsCodeRequired))
        case (_, c, _) if !validCode(c) => Failure(Exception(dict.accountsCodeInvalid))
        case (_, _, Failure(_))         => Failure(Exception(dict.accountsTenantRequired))
        case (_, _, Success(tenantId))  => Success(CreateAccountBody(TenantId.of(tenantId), theCode, theName, active = true, id = theId, admin = theAdmin))
    }

    // Com o formulário inválido o Salvar fica desabilitado, então o motivo precisa aparecer no campo
    val codeHint = code.must.map(_.toOption.map(AccountCode.value).filter(c => !c.isBlank && !validCode(c)).map { _ =>
      div(cls("text-xs text-admin-error-fg mt-1"), dict.accountsCodeInvalid)
    })

    def hint(value: Signal[Try[Any]], text: String) = value.map {
      case Failure(err) => div(cls("text-xs text-admin-error-fg mt-1"), err.getMessage)
      case _            => div(cls("text-xs text-admin-muted mt-1"), text)
    }

    // Só monta a lista depois de carregada: antes disso, o valor escolhido não existe nela
    val tenantSelect = tenants.map {
      case None               => div(cls("text-sm text-admin-muted"), dict.loading)
      case Some(Failure(err)) => ErrorText.render(err)
      case Some(Success(all)) =>
        val items = all.filter(_.active).sortBy(it => TenantId.value(it.id))
        def id(it: TenantResponse) = TenantId.value(it.id).toString
        if !items.exists(it => tenant.now.contains(id(it))) then tenant.set(items.headOption.map(id))
        Select.basic(
          items.map(it => option(value(id(it)), s"${TenantName.value(it.name)} (${TenantCode.value(it.code)})")),
          controlled(value <-- tenant.read, onChange.mapToValue --> tenant.write),
        )
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.createAccount(r)))

    div(
      med.wire,
      med.onlySuccesses.map(Created(_)) --> events,
      med.onlySuccesses.withCurrentValueOf(adminEmail).map {
        case (acc, Success(Some(email))) => LinkMode(acc, email)
        case _                           => Closed
      } --> mode,
      cls("flex flex-col h-full"),
      div(
        cls("flex items-center justify-between p-6 border-b border-gray-200"),
        h2(cls("text-lg font-semibold text-admin-text"), dict.accountsNew),
        button(cls("text-admin-muted hover:text-admin-text"), MaterialIcon("close"), onClick.mapTo(Closed) --> mode)
      ),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode), Input.basic(code), child.maybe <-- codeHint),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnTenant), child <-- tenantSelect),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.accountsAdmin), Input.basic(admin), child <-- hint(adminEmail, dict.accountsAdminHint)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.accountsNumber), Input.basic(number), child <-- hint(numberId, dict.accountsNumberHint)),
      ),
      child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
        Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
      )
    )
  }

  private def renderEditModal(
    acc    : AccountResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val name   = InputVar.of[AccountName](acc.name)
    val active = InputVar.of[Boolean](acc.active)

    val req = InputVar.combine(Failure(Exception("")))(name.must, active.must) { (theName, isActive) =>
      if AccountName.value(theName).isBlank then Failure(Exception(dict.accountsNameRequired))
      else Success(UpdateAccountBody(theName, isActive))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.updateAccount(acc.id, r)))

    div(
      med.wire,
      med.onlySuccesses.map(Updated(_)) --> events,
      med.onlySuccesses.mapTo(Closed) --> mode,
      cls("flex flex-col h-full"),
      div(
        cls("flex items-center justify-between p-6 border-b border-gray-200"),
        h2(cls("text-lg font-semibold text-admin-text"), dict.edit),
        button(cls("text-admin-muted hover:text-admin-text"), MaterialIcon("close"), onClick.mapTo(Closed) --> mode)
      ),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(
          label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode),
          div(cls("font-mono text-sm text-admin-muted bg-gray-50 rounded px-3 py-2"), AccountCode.value(acc.code))
        ),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
        Switch.labeled(active, dict.active),
      ),
      child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
        Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
      )
    )
  }

  private def renderDeleteModal(
    acc    : AccountResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val trigger = EventBus[Unit]()
    val result  = trigger.events.flatMapSwitch { _ => fetcher.execute(Endpoints.deleteAccount(acc.id)) }
    val busy    = Var(false)
    val error   = Var(Option.empty[Throwable])

    div(
      trigger.events.mapTo(true) --> busy,
      trigger.events.mapTo(None) --> error,
      result --> { r =>
        busy.set(false)
        r match
          case Success(_)   => events.emit(Deleted(acc.id)); mode.set(Closed)
          case Failure(err) => error.set(Some(err))
      },
      cls("flex flex-col h-full"),
      div(
        cls("flex items-center justify-between p-6 border-b border-gray-200"),
        h2(cls("text-lg font-semibold text-admin-error-fg"), dict.deleteTitle),
        button(cls("text-admin-muted hover:text-admin-text"), MaterialIcon("close"), onClick.mapTo(Closed) --> mode)
      ),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(
          cls("flex items-center gap-3 p-4 bg-red-50 rounded-lg"),
          MaterialIcon("warning", "text-admin-error-fg text-2xl"),
          p(cls("text-sm text-admin-text"), dict.deleteMessage(AccountName.value(acc.name)))
        ),
        child.maybe <-- error.signal.map(_.map(ErrorText.render)),
      ),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.cancel, disabled <-- busy.signal, onClick.mapTo(Closed) --> mode),
        Buttons.primary.amend(cls("!bg-admin-error-fg hover:!bg-red-700"), dict.confirm, disabled <-- busy.signal, onClick.mapToUnit --> trigger),
      )
    )
  }
}
