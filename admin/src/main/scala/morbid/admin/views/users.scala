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
  private case class  DeleteMode  (user: UserResponse)            extends ModalMode
  private case class  PasswordMode(user: UserResponse)            extends ModalMode
  private case class  ResetMode   (user: UserResponse)            extends ModalMode
  private case class  PinMode     (user: UserResponse)            extends ModalMode
  private case class  DoneMode    (title: String, message: String, user: UserResponse) extends ModalMode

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

    def columns(mode: Var[ModalMode]) = Seq(
      DataTable.Column[UserResponse](dict.columnEmail  , u => span(Email.value(u.email))).sortBy(u => Email.value(u.email)),
      DataTable.Column[UserResponse](dict.columnCode   , u => span(cls("font-mono text-xs"), UserCode.value(u.code))).sortBy(u => UserCode.value(u.code)),
      DataTable.Column[UserResponse](dict.columnStatus , u => StatusLabel.render(u.active)).sortBy(it => StatusLabel.text(it.active)),
      DataTable.Column[UserResponse](dict.columnActions, u =>
        div(
          cls("flex items-center gap-2"),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-text")  , MaterialIcon("edit",         "text-lg"), onClick.mapTo(EditMode(u))     --> mode)
          )),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-text")  , MaterialIcon("lock_reset",   "text-lg"), onClick.mapTo(PasswordMode(u)) --> mode)
          )),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-text")  , MaterialIcon("mail",         "text-lg"), onClick.mapTo(ResetMode(u))    --> mode)
          )),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-text")  , MaterialIcon("pin",          "text-lg"), onClick.mapTo(PinMode(u))      --> mode)
          )),
          child.maybe <-- Session.isAdmin.map(Option.when(_)(
            button(cls("cursor-pointer text-admin-muted hover:text-admin-error-fg"), MaterialIcon("delete",     "text-lg"), onClick.mapTo(DeleteMode(u))   --> mode)
          )),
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
    val tbl     = DataTable.simple(columns(mode), _.id)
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
      case Some(Failure(err)) => (false, Some(div(s"${dict.loadError}: ${ErrorText.of(err)}")))
      case _                  => (true , None)
    }

    val modalContent = mode.signal.map {
      case Closed             => div()
      case CreateMode         => renderCreateModal(acc, mode, events)
      case EditMode(u)        => renderEditModal(acc, u, mode, events)
      case DeleteMode(u)      => renderDeleteModal(acc, u, mode, events)
      case PasswordMode(u)    => renderPasswordModal(acc, u, mode)
      case ResetMode(u)       => PasswordLink.render(dict.passwordResetTitle, dict.passwordResetMessage, acc, u.email, auto = false, mode.writer.contramap(_ => Closed))
      case PinMode(u)         => renderPinModal(acc, u, mode)
      case DoneMode(t, m, u)  => renderDoneModal(t, m, u, mode)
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
      div(
        cls("flex items-center justify-between p-6 border-b border-gray-200"),
        h2(cls("text-lg font-semibold text-admin-text"), title),
        button(cls("text-admin-muted hover:text-admin-text"), MaterialIcon("close"), onClick.mapTo(Closed) --> mode)
      ),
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
        med.onlySuccesses.mapTo(Closed) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnEmail), Input.basic(email)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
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
        child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }

  private def renderDeleteModal(
    acc    : AccountId,
    user   : UserResponse,
    mode   : Var[ModalMode],
    events : EventBus[CrudEvent]
  )(using dict: Dictionary, fetcher: Fetcher): HtmlElement = {

    val trigger = EventBus[Unit]()
    val result  = trigger.events.flatMapSwitch { _ => fetcher.execute(Endpoints.deleteUser(acc, user.code)) }
    val busy    = Var(false)
    val error   = Var(Option.empty[Throwable])

    modalFrame(dict.deleteTitle, mode)(
      div(
        cls("contents"),
        trigger.events.mapTo(true) --> busy,
        trigger.events.mapTo(None) --> error,
        result --> { r =>
          busy.set(false)
          r match
            case Success(_)   => events.emit(Deleted(user.code)); mode.set(Closed)
            case Failure(err) => error.set(Some(err))
        },
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(
            cls("flex items-center gap-3 p-4 bg-red-50 rounded-lg"),
            MaterialIcon("warning", "text-admin-error-fg text-2xl"),
            p(cls("text-sm text-admin-text"), dict.deleteMessage(Email.value(user.email)))
          ),
          child.maybe <-- error.signal.map(_.map(ErrorText.render)),
        ),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- busy.signal, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(cls("!bg-admin-error-fg hover:!bg-red-700"), dict.confirm, disabled <-- busy.signal, onClick.mapToUnit --> trigger),
        )
      )
    )
  }

  private def renderDoneModal(
    title   : String,
    message : String,
    user    : UserResponse,
    mode    : Var[ModalMode],
  )(using dict: Dictionary): HtmlElement = {
    modalFrame(title, mode)(
      div(
        cls("contents"),
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(user.email)}"),
          div(
            cls("flex items-center gap-3 p-4 bg-green-50 rounded-lg"),
            MaterialIcon("check_circle", "text-green-800 text-2xl"),
            p(cls("text-sm text-admin-text"), message)
          ),
        ),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.close, onClick.mapTo(Closed) --> mode),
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
        med.onlySuccesses.mapTo(DoneMode(dict.passwordTitle, dict.passwordChanged, user)) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(user.email)}"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnPassword), Input.basic(password, kind = Signal.fromValue(InputType.password)).modify(autoComplete("new-password")), div(cls("text-xs text-admin-muted mt-1"), dict.passwordMinLength)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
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
        med.onlySuccesses.mapTo(DoneMode(dict.pinTitle, dict.pinChanged, user)) --> mode,
        div(
          cls("flex flex-col gap-4 p-6 flex-1"),
          div(cls("text-sm text-admin-muted"), s"${dict.columnEmail}: ${Email.value(user.email)}"),
          div(label(cls("block text-sm font-medium text-admin-text mb-1"), dict.columnPin), Input.basic(pin, kind = Signal.fromValue(InputType.password)).modify(autoComplete("new-password")), div(cls("text-xs text-admin-muted mt-1"), dict.pinMinLength)),
        ),
        child <-- med.onlyErrors.map(err => div(cls("px-6 text-sm text-admin-error-fg"), ErrorText.of(err))),
        div(
          cls("flex items-center justify-end gap-2 p-6 border-t border-gray-200"),
          SidePanel.cancel.amend(dict.cancel, disabled <-- med.working, onClick.mapTo(Closed) --> mode),
          Buttons.primary.amend(dict.save, disabled <-- med.disabled, onClick.mapToUnit --> med.trigger),
        )
      )
    )
  }
}
