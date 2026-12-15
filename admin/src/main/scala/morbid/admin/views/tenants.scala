package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.fetch.Fetcher
import medulla.ui.inputs.{InputVar, given}
import medulla.ui.{Buttons, Input}
import medulla.utils.Mediator
import morbid.admin.*
import morbid.admin.api.*
import morbid.admin.codec.given
import morbid.admin.converters.given
import morbid.types.*

import scala.concurrent.ExecutionContext.Implicits.global
import scala.scalajs.js
import scala.util.{Failure, Success, Try}

object TenantsView {

  sealed trait CrudEvent
  case class Created(item: TenantResponse) extends CrudEvent
  case class Updated(item: TenantResponse) extends CrudEvent
  case class Deleted(id: TenantId)         extends CrudEvent

  private sealed trait ModalMode
  private case object Closed                             extends ModalMode
  private case object CreateMode                         extends ModalMode
  private case class  EditMode   (item: TenantResponse)  extends ModalMode

  def render(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    def actionBtns(mode: Var[ModalMode], events: EventBus[CrudEvent], it: TenantResponse) = {
      RowActions.render(Session.isAdminAnywhere)(
        IconButton.edit  (onClick.mapTo(EditMode(it))   --> mode),
        DeleteButton.render(NoticeItem.Tenant, TenantName.value(it.name))(fetcher.execute(Endpoints.deleteTenant(it.id))) { events.emit(Deleted(it.id)) },
      )
    }

    def columns(mode: Var[ModalMode], events: EventBus[CrudEvent]) = Seq(
      DataTable.Column[TenantResponse](dict.columnCode   , it => span(cls("font-mono text-xs"), TenantCode.value(it.code))).sortBy(it => TenantCode.value(it.code)),
      DataTable.Column[TenantResponse](dict.columnName   , it => span(TenantName.value(it.name))).sortBy(it => TenantName.value(it.name)),
      DataTable.Column[TenantResponse](dict.columnStatus , it => StatusLabel.render(it.active)).sortBy(it => StatusLabel.text(it.active)),
      DataTable.Column[TenantResponse](dict.columnId     , it => span(TenantId.value(it.id))).sortBy(it => TenantId.value(it.id).toString),
      DataTable.Column[TenantResponse](dict.columnActions, it => actionBtns(mode, events, it)),
    )

    def applyChanges(tbl: DataTable.Table[TenantId, TenantResponse])(changes: Seq[CrudEvent], items: Seq[TenantResponse]): Seq[TenantResponse] =
      changes.foldLeft(items) { (buf, ev) =>
        ev match
          case Created(it) => buf :+ it
          case Updated(it) =>
            tbl.row(it.id).foreach { row =>
              row.highlight(true)
              js.timers.setTimeout(1500)(row.highlight(false))
            }
            buf.filterNot(_.id == it.id) :+ it
          case Deleted(id) => buf.filterNot(_.id == id)
      }

    val data    = Var(Option.empty[Try[Seq[TenantResponse]]])
    val mode    = Var(Closed.asInstanceOf[ModalMode])
    val events  = EventBus[CrudEvent]()
    val changes = events.events.scanLeft(Seq.empty[CrudEvent])(_ :+ _)
    val tbl     = DataTable.simple(columns(mode, events), _.id)
    val rows    = changes.combineWith(data).map {
      case (chs, Some(Success(items))) => applyChanges(tbl)(chs, items).sortBy(t => TenantCode.value(t.code))
      case _                           => Seq.empty[TenantResponse]
    }
    val opened  = mode.signal.map {
      case Closed => false
      case _      => true
    }

    val status = data.signal.map {
      case None               => (false, Some(div(dict.loading)))
      case Some(Failure(err)) => (false, Some(ErrorText.loading(err)))
      case _                  => (true , None)
    }

    val modalContent = mode.signal.map {
      case Closed         => div()
      case CreateMode     => renderCreateModal(mode, events)
      case EditMode(it)   => renderEditModal(it, mode, events)
    }

    def renderTable(loaded: Boolean) = Option.when(loaded) {
      StatusTable.render(rows)(_.active)(tbl.render)
    }

    val headerAction = div(
      child.maybe <-- Session.isAdminAnywhere.map(Option.when(_)(
        Buttons.primary.amend(dict.tenantsNew, onClick.mapTo(CreateMode) --> mode)
      ))
    )

    div(
      fetcher.execute(Endpoints.listTenants).map(Some(_)) --> data,
      PageHeader.render(dict.tenantsTitle, dict.tenantsSubtitle, headerAction),
      child.maybe <-- status.map(_._2),
      child.maybe <-- status.map(_._1).map(renderTable),
      child.maybe <-- SidePanel(opened, modalContent),
    )
  }

  private def renderCreateModal(
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val code = InputVar.of[TenantCode](TenantCode.of(""))
    val name = InputVar.of[TenantName](TenantName.of(""))

    val req = InputVar.combine(Failure(Exception("")))(code.must, name.must) { (theCode, theName) =>
      (TenantCode.value(theCode).isBlank, TenantName.value(theName).isBlank) match
        case (true, _) => Failure(Exception(dict.tenantsCodeRequired))
        case (_, true) => Failure(Exception(dict.tenantsNameRequired))
        case _         => Success(CreateTenantBody(theCode, theName))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.createTenant(r)))

    div(
      med.wire,
      med.onlySuccesses.map(Created(_)) --> events,
      med.onlySuccesses --> { it => Notice.created(NoticeItem.Tenant, TenantName.value(it.name)) },
      med.onlySuccesses.mapTo(Closed) --> mode,
      cls("flex flex-col h-full"),
      SidePanel.header(dict.tenantsNew)(onClick.mapTo(Closed) --> mode),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode), Input.basic(code)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
      ),
      child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
        Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
      )
    )
  }

  private def renderEditModal(
    item   : TenantResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val code   = InputVar.of[TenantCode](item.code)
    val name   = InputVar.of[TenantName](item.name)
    val active = InputVar.of[Boolean](item.active)

    val req = InputVar.combine(Failure(Exception("")))(code.must, name.must, active.must) { (theCode, theName, isActive) =>
      (TenantCode.value(theCode).isBlank, TenantName.value(theName).isBlank) match
        case (true, _) => Failure(Exception(dict.tenantsCodeRequired))
        case (_, true) => Failure(Exception(dict.tenantsNameRequired))
        case _         => Success(UpdateTenantBody(theCode, theName, isActive))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.updateTenant(item.id, r)))

    div(
      med.wire,
      med.onlySuccesses.map(Updated(_)) --> events,
      med.onlySuccesses --> { it => Notice.updated(NoticeItem.Tenant, TenantName.value(it.name)) },
      med.onlySuccesses.mapTo(Closed) --> mode,
      cls("flex flex-col h-full"),
      SidePanel.header(dict.edit)(onClick.mapTo(Closed) --> mode),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode), Input.basic(code)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
        Switch.labeled(active, dict.active),
      ),
      child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
      div(
        cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
        SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
        Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
      )
    )
  }
}
