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
import morbid.domain.ProviderKind
import morbid.types.*

import scala.concurrent.ExecutionContext.Implicits.global
import scala.scalajs.js
import scala.util.{Failure, Success, Try}

object ProvidersView {

  sealed trait CrudEvent
  case class Created(item: ProviderResponse) extends CrudEvent
  case class Updated(item: ProviderResponse) extends CrudEvent
  case class Deleted(id: ProviderId)         extends CrudEvent

  private sealed trait ModalMode
  private case object Closed                               extends ModalMode
  private case object CreateMode                           extends ModalMode
  private case class  EditMode   (item: ProviderResponse)  extends ModalMode

  private def kindLabel(kind: ProviderKind)(using dict: Dictionary): String = kind match
    case ProviderKind.UP   => dict.providersKindUP
    case ProviderKind.SAML => dict.providersKindSAML

  def render(acc: AccountId)(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    def actionBtns(mode: Var[ModalMode], events: EventBus[CrudEvent], it: ProviderResponse) = {
      RowActions.render(Session.isAdmin)(
        IconButton.edit  (onClick.mapTo(EditMode(it))   --> mode),
        DeleteButton.render(NoticeItem.Provider, ProviderName.value(it.name))(fetcher.execute(Endpoints.deleteProvider(acc, it.id))) { events.emit(Deleted(it.id)) },
      )
    }

    def columns(mode: Var[ModalMode], events: EventBus[CrudEvent]) = Seq(
      DataTable.Column[ProviderResponse](dict.columnName          , it => span(ProviderName.value(it.name))).sortBy(it => ProviderName.value(it.name)),
      DataTable.Column[ProviderResponse](dict.columnCode          , it => span(cls("font-mono text-xs"), ProviderCode.value(it.code))).sortBy(it => ProviderCode.value(it.code)),
      DataTable.Column[ProviderResponse](dict.providersDomain     , it => span(Domain.value(it.domain))).sortBy(it => Domain.value(it.domain)),
      DataTable.Column[ProviderResponse](dict.providersKind       , it => span(kindLabel(it.kind))).sortBy(it => kindLabel(it.kind)),
      DataTable.Column[ProviderResponse](dict.columnStatus        , it => StatusLabel.render(it.active)).sortBy(it => StatusLabel.text(it.active)),
      DataTable.Column[ProviderResponse](dict.columnActions       , it => actionBtns(mode, events, it)),
    )

    def applyChanges(tbl: DataTable.Table[ProviderId, ProviderResponse])(changes: Seq[CrudEvent], items: Seq[ProviderResponse]): Seq[ProviderResponse] =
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

    val data    = Var(Option.empty[Try[Seq[ProviderResponse]]])
    val mode    = Var(Closed.asInstanceOf[ModalMode])
    val events  = EventBus[CrudEvent]()
    val changes = AppScoped.changes(events.events)
    val tbl     = DataTable.simple(columns(mode, events), _.id)
    val rows    = changes.combineWith(data).map {
      case (chs, Some(Success(items))) => applyChanges(tbl)(chs, items).sortBy(p => ProviderName.value(p.name))
      case _                           => Seq.empty[ProviderResponse]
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
      case CreateMode     => renderCreateModal(acc, mode, events)
      case EditMode(it)   => renderEditModal(acc, it, mode, events)
    }

    def renderTable(loaded: Boolean) = Option.when(loaded) {
      StatusTable.render(rows)(_.active)(tbl.render)
    }

    val headerAction = div(
      child.maybe <-- Session.isAdmin.map(Option.when(_)(
        Buttons.primary.amend(dict.providersNew, onClick.mapTo(CreateMode) --> mode)
      ))
    )

    div(
      AppScoped.load(fetcher.execute(Endpoints.listProviders(acc))) --> data,
      PageHeader.render(dict.providersTitle, s"${dict.providersSubtitle} (acc #${AccountId.value(acc)})", headerAction),
      child.maybe <-- status.map(_._2),
      child.maybe <-- status.map(_._1).map(renderTable),
      child.maybe <-- SidePanel(opened, modalContent),
    )
  }

  private def kindSelect(current: Var[ProviderKind])(using dict: Dictionary): HtmlElement =
    select(
      cls("medulla"),
      option(value("UP"),   dict.providersKindUP),
      option(value("SAML"), dict.providersKindSAML),
      controlled(
        value <-- current.signal.map(_.toString),
        onChange.mapToValue --> { v => current.set(ProviderKind.valueOf(v)) }
      )
    )

  private def renderCreateModal(
    acc    : AccountId,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val code   = InputVar.of[ProviderCode](ProviderCode.of(""))
    val name   = InputVar.of[ProviderName](ProviderName.of(""))
    val domain = InputVar.of[Domain](Domain.of(""))
    val kind   = Var(ProviderKind.UP)
    val active = InputVar.of[Boolean](true)

    val req = InputVar.combine(Failure(Exception("")))(code.must, name.must, domain.must, active.must) { (theCode, theName, theDomain, isActive) =>
      (ProviderCode.value(theCode).isBlank, ProviderName.value(theName).isBlank, Domain.value(theDomain).isBlank) match
        case (true, _, _) => Failure(Exception(dict.providersCodeRequired))
        case (_, true, _) => Failure(Exception(dict.providersNameRequired))
        case (_, _, true) => Failure(Exception(dict.providersDomainRequired))
        case _            => Success(CreateProviderBody(theCode, theName, theDomain, kind.now(), isActive))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.createProvider(acc, r)))

    div(
      med.wire,
      med.onlySuccesses.map(Created(_)) --> events,
      med.onlySuccesses --> { it => Notice.created(NoticeItem.Provider, ProviderName.value(it.name)) },
      med.onlySuccesses.mapTo(Closed) --> mode,
      cls("flex flex-col h-full"),
      SidePanel.header(dict.providersNew)(onClick.mapTo(Closed) --> mode),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode), Input.basic(code)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.providersDomain), Input.basic(domain)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.providersKind), kindSelect(kind)),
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

  private def renderEditModal(
    acc    : AccountId,
    item   : ProviderResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val code   = InputVar.of[ProviderCode](item.code)
    val name   = InputVar.of[ProviderName](item.name)
    val domain = InputVar.of[Domain](item.domain)
    val kind   = Var(item.kind)
    val active = InputVar.of[Boolean](item.active)

    val req = InputVar.combine(Failure(Exception("")))(code.must, name.must, domain.must, active.must) { (theCode, theName, theDomain, isActive) =>
      (ProviderCode.value(theCode).isBlank, ProviderName.value(theName).isBlank, Domain.value(theDomain).isBlank) match
        case (true, _, _) => Failure(Exception(dict.providersCodeRequired))
        case (_, true, _) => Failure(Exception(dict.providersNameRequired))
        case (_, _, true) => Failure(Exception(dict.providersDomainRequired))
        case _            => Success(UpdateProviderBody(theCode, theName, theDomain, kind.now(), isActive))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.updateProvider(acc, item.id, r)))

    div(
      med.wire,
      med.onlySuccesses.map(Updated(_)) --> events,
      med.onlySuccesses --> { it => Notice.updated(NoticeItem.Provider, ProviderName.value(it.name)) },
      med.onlySuccesses.mapTo(Closed) --> mode,
      cls("flex flex-col h-full"),
      SidePanel.header(dict.edit)(onClick.mapTo(Closed) --> mode),
      div(
        cls("flex flex-col gap-4 p-6 flex-1"),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode), Input.basic(code)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnName), Input.basic(name)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.providersDomain), Input.basic(domain)),
        div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.providersKind), kindSelect(kind)),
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
