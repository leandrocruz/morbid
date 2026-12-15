package morbid.admin.views

import com.raquo.laminar.api.L.*
import medulla.fetch.Fetcher
import medulla.ui.inputs.{InputType, InputVar, given}
import medulla.ui.{Buttons, Input}
import medulla.utils.Mediator
import morbid.admin.*
import morbid.admin.api.*
import morbid.admin.codec.given
import morbid.admin.converters.given
import morbid.domain.UserKind
import morbid.types.*

import scala.concurrent.ExecutionContext.Implicits.global
import scala.scalajs.js
import scala.util.{Failure, Success, Try}

object UsersView {

  sealed trait CrudEvent
  case class Created(item: UserResponse) extends CrudEvent
  case class Updated(item: UserResponse) extends CrudEvent
  case class Deleted(code: UserCode)     extends CrudEvent

  private sealed trait ModalMode
  private case object Closed                                      extends ModalMode
  private case object CreateMode                                  extends ModalMode
  private case class  EditMode    (user: UserResponse)            extends ModalMode
  private case class  PasswordMode(user: UserResponse)            extends ModalMode
  private case class  ResetMode   (user: UserResponse)            extends ModalMode
  private case class  PinMode     (user: UserResponse)            extends ModalMode

  private enum KindFilter:
    case All, Regular, Service

  private case class Filters(
    email  : String                 = "",
    kind   : KindFilter             = KindFilter.All,
  ) {
    def isEmpty: Boolean = email.isEmpty && kind == KindFilter.All
  }

  private def applyFilters(items: Seq[UserResponse], f: Filters): Seq[UserResponse] = {
    val q = TextSearch.normalize(f.email)
    items
      .filter(u => q.isEmpty || TextSearch.normalize(Email.value(u.email)).contains(q))
      .filter(u => f.kind match
        case KindFilter.All     => true
        case KindFilter.Regular => u.kind.forall(_ == UserKind.RE)
        case KindFilter.Service => u.kind.contains(UserKind.SA)
      )
  }

  def renderForAccount(acc: AccountId)(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    def columns(mode: Var[ModalMode], events: EventBus[CrudEvent]) = Seq(
      DataTable.Column[UserResponse](dict.columnEmail  , u => span(Email.value(u.email))).sortBy(u => Email.value(u.email)),
      DataTable.Column[UserResponse](dict.columnCode   , u => span(cls("font-mono text-xs"), UserCode.value(u.code))).sortBy(u => UserCode.value(u.code)),
      DataTable.Column[UserResponse](dict.columnStatus , u => StatusLabel.render(u.active)).sortBy(it => StatusLabel.text(it.active)),
      DataTable.Column[UserResponse](dict.columnActions, u =>
        RowActions.render(Session.isAdmin)(
          IconButton.edit                             (onClick.mapTo(EditMode(u))     --> mode),
          IconButton("lock_reset", dict.passwordTitle)(onClick.mapTo(PasswordMode(u)) --> mode),
          IconButton("mail", dict.tipPasswordLink)    (onClick.mapTo(ResetMode(u))    --> mode),
          IconButton("pin", dict.pinTitle)            (onClick.mapTo(PinMode(u))      --> mode),
          DeleteButton.render(NoticeItem.User, Email.value(u.email))(fetcher.execute(Endpoints.deleteUser(acc, u.code))) { events.emit(Deleted(u.code)) },
        )
      ),
    )

    def applyChanges(tbl: DataTable.Table[UserId, UserResponse])(changes: Seq[CrudEvent], items: Seq[UserResponse]): Seq[UserResponse] = {
      changes.foldLeft(items) { (buffer, change) =>
        change match
          case Deleted(code) => buffer.filterNot(_.code == code)
          case Created(item) => buffer :+ item
          case Updated(item) =>
            tbl.row(item.id).foreach { row =>
              row.highlight(true)
              js.timers.setTimeout(1500)(row.highlight(false))
            }
            buffer.filterNot(_.id == item.id) :+ item
      }
    }

    val data    = Var(Option.empty[Try[Seq[UserResponse]]])
    val mode    = Var(Closed.asInstanceOf[ModalMode])
    val filters = Var(Filters())
    val events  = EventBus[CrudEvent]()
    val changes = AppScoped.changes(events.events)
    val tbl     = DataTable.simple(columns(mode, events), _.id)
    val all     = changes.combineWith(data).map {
      case (chs, Some(Success(items))) => applyChanges(tbl)(chs, items).sortBy(u => Email.value(u.email))
      case _                           => Seq.empty[UserResponse]
    }
    val rows    = all.combineWith(filters.signal).map((items, f) => applyFilters(items, f))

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
      case Closed             => div()
      case CreateMode         => renderCreateModal(acc, mode, events)
      case EditMode(u)        => renderEditModal(acc, u, mode, events)
      case PasswordMode(u)    => renderPasswordModal(acc, u, mode)
      case ResetMode(u)       => PasswordLink.render(dict.passwordResetTitle, dict.passwordResetMessage, acc, u.email, auto = false, mode.writer.contramap(_ => Closed))
      case PinMode(u)         => renderPinModal(acc, u, mode)
    }

    def renderFilters = {
      val emailInput = FilterInput.render(dict.filterByEmail, filters.signal.map(_.email)) { v => filters.update(_.copy(email = v)) }

      val kindSelect = select(
        cls("rounded border border-gray-300 px-3 py-2 text-sm bg-admin-card focus:outline-none focus:ring-2 focus:ring-admin-accent"),
        value <-- filters.signal.map(_.kind.toString),
        onChange.mapToValue --> { v =>
          val k = KindFilter.values.find(_.toString == v).getOrElse(KindFilter.All)
          filters.update(_.copy(kind = k))
        },
        option(value(KindFilter.All.toString)    , dict.filterKindAll),
        option(value(KindFilter.Regular.toString), dict.filterKindRegular),
        option(value(KindFilter.Service.toString), dict.filterKindService),
      )

      val clearButton = Buttons.secondary.amend(
        dict.filterClear,
        disabled <-- filters.signal.map(_.isEmpty),
        onClick --> { _ => filters.set(Filters()) },
      )

      div(
        emailInput,
        kindSelect,
        clearButton,
      )
    }

    def renderTable(loaded: Boolean) = Option.when(loaded) {
      StatusTable.render(rows, filters = Some(renderFilters))(_.active)(tbl.render)
    }

    div(
      AppScoped.load(fetcher.execute(Endpoints.listUsers(acc))) --> data,
      PageHeader.render(dict.usersTitle, dict.usersSubtitle, div(
        child.maybe <-- Session.isAdmin.map(Option.when(_)(
          Buttons.primary.amend(dict.usersNew, onClick.mapTo(CreateMode) --> mode)
        ))
      )),
      child.maybe <-- status.map(_._2),
      child.maybe <-- status.map(_._1).map(renderTable),
      child.maybe <-- SidePanel(opened, modalContent),
    )
  }

  private def modalFrame(title: String, mode: Var[ModalMode])(content: HtmlElement)(using dict: Dictionary): HtmlElement =
    div(
      cls("flex flex-col h-full"),
      SidePanel.header(title)(onClick.mapTo(Closed) --> mode),
      content
    )

  private def renderCreateModal(
    acc    : AccountId,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val email = InputVar.of[Email](Email.of(""))

    val req = email.must.map {
      case Failure(_)    => Failure(Exception(dict.usersEmailRequired))
      case Success(theEmail) =>
        if Email.value(theEmail).isBlank then Failure(Exception(dict.usersEmailRequired))
        else Success(CreateUserBody(theEmail, None, active = true))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.createUser(acc, r)))

    modalFrame(dict.usersNew, mode)(
      div(
        cls("contents"),
        med.wire,
        med.onlySuccesses.map(Created(_)) --> events,
        med.onlySuccesses --> { it => Notice.created(NoticeItem.User, Email.value(it.email)) },
        med.onlySuccesses.mapTo(Closed) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnEmail), Input.basic(email)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }

  private def renderEditModal(
    acc    : AccountId,
    user   : UserResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val active = InputVar.of[Boolean](user.active)

    val req = active.must.map(_.map(UpdateUserBody(user.email, _)))

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.updateUser(acc, user.code, r)))

    modalFrame(dict.edit, mode)(
      div(
        cls("contents"),
        med.wire,
        med.onlySuccesses.map(Updated(_)) --> events,
        med.onlySuccesses --> { it => Notice.updated(NoticeItem.User, Email.value(it.email)) },
        med.onlySuccesses.mapTo(Closed) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(
            label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnCode),
            div(cls("font-mono text-sm text-admin-muted bg-gray-50 rounded px-3 py-2"), UserCode.value(user.code))
          ),
          div(
            label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnEmail),
            div(cls("text-sm text-admin-muted bg-gray-50 rounded px-3 py-2"), Email.value(user.email)),
            div(cls("text-xs text-admin-muted mt-1"), dict.usersEmailFixed),
          ),
          Switch.labeled(active, dict.active),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }

  private def renderPasswordModal(
    acc  : AccountId,
    user : UserResponse,
    mode : Var[ModalMode],
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val password = InputVar.of[Password](Password.of(""))

    val req = password.must.map {
      case Failure(_)   => Failure(Exception(dict.passwordRequired))
      case Success(pwd) =>
        val raw = Password.value(pwd)
        if raw.length < 6 then Failure(Exception(dict.passwordMinLength))
        else Success(ChangePasswordBody(user.email, pwd))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.changePassword(acc, r)))

    modalFrame(dict.passwordTitle, mode)(
      div(
        cls("contents"),
        med.wire,
        med.onlySuccesses --> { _ => Notice.success(dict.noticePassword, Email.value(user.email)) },
        med.onlySuccesses.mapTo(Closed) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(user.email)}"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnPassword), Input.basic(password, kind = Signal.fromValue(InputType.password)).modify(autoComplete("new-password")), div(cls("text-xs text-admin-muted mt-1"), dict.passwordMinLength)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }

  private def renderPinModal(
    acc  : AccountId,
    user : UserResponse,
    mode : Var[ModalMode],
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val pin = InputVar.of[Pin](Pin.of(""))

    val req = pin.must.map {
      case Failure(_)      => Failure(Exception(dict.pinMinLength))
      case Success(thePin) =>
        val raw = Pin.value(thePin)
        if raw.length < 4 then Failure(Exception(dict.pinMinLength))
        else Success(SetPinBody(user.email, thePin))
    }

    val med = Mediator.make(req, r => fetcher.execute(Endpoints.setPin(acc, r)))

    modalFrame(dict.pinTitle, mode)(
      div(
        cls("contents"),
        med.wire,
        med.onlySuccesses --> { _ => Notice.success(dict.noticePin, Email.value(user.email)) },
        med.onlySuccesses.mapTo(Closed) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(user.email)}"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnPin), Input.basic(pin, kind = Signal.fromValue(InputType.password)).modify(autoComplete("new-password")), div(cls("text-xs text-admin-muted mt-1"), dict.pinMinLength)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 pb-6"), ErrorText.render(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }
}
