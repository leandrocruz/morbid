package morbid

object errors {

  import morbid.MorbidError.*
  import guara.errors.GuaraError.{fail, of}
  import morbid.types.*
  import zio.http.Status

  case class EmailTakenException(email: Email, cause: Throwable = null) extends Exception(s"Email '${Email.value(email)}' already exists", cause)
  case class IdentifierTakenException(identifier: AccountIdentifier, cause: Throwable = null) extends Exception(s"Identifier '${AccountIdentifier.value(identifier)}' already exists", cause)

  def badRequest(message: String)(cause: Throwable) = of  (code = BadRequest     , status = Status.BadRequest   , message = message + ": " + cause.getMessage)(cause)
  def badMagic                                      = fail(code = BadMagic       , status = Status.Unauthorized , message = "bad magic"                      )
  def emailTakenError     (email: Email)            = of  (code = EmailTaken     , status = Status.Conflict     , message = s"Email '$email' already taken"  )
  def identifierTakenError(id: AccountIdentifier)   = of  (code = IdentifierTaken, status = Status.Conflict     , message = s"Identifier '$id' already taken")
  def accountExistsError  (id: AccountId)           = of  (code = AccountAlreadyExists, status = Status.Conflict, message = s"Account '$id' already exists")
  def accountCodeTakenError(code: AccountCode)      = of  (code = AccountCodeTaken    , status = Status.Conflict, message = s"Account code '$code' already taken")
  def userExistsError     (id: UserId)              = of  (code = UserAlreadyExists   , status = Status.Conflict, message = s"User '$id' already exists")
  def emailTaken     (email: Email)                 = zio.ZIO.fail(emailTakenError(email))
  def identifierTaken(id: AccountIdentifier)        = zio.ZIO.fail(identifierTakenError(id))
  def tenantInUseError(id: TenantId, accounts: Long) = of(code = TenantInUse, status = Status.Conflict, message = s"Tenant '$id' has $accounts linked accounts")
  def applicationInUseError(id: ApplicationId, accounts: Long) = of(code = ApplicationInUse, status = Status.Conflict, message = s"Application '$id' has $accounts linked accounts")
  def legacyAccountNotFoundError(id: AccountId)     = of  (code = LegacyAccountNotFound, status = Status.NotFound, message = s"Can't find account '$id' in legacy morbid (console4)")
  def legacyAccountMismatchError(id: AccountId, name: AccountName) = of(code = LegacyAccountMismatch, status = Status.Conflict, message = s"Legacy account '$id' is named '$name'")
  def legacyUserMismatchError(email: Email, id: AccountId) = of(code = LegacyUserMismatch, status = Status.Conflict, message = s"Legacy user '$email' belongs to the account with id '$id'")
  def accountPendingError (id: AccountId)(cause: Throwable) = of(code = AccountPending, status = Status.InternalServerError, message = s"Account created in legacy morbid (console4) with id '$id', but not stored in morbid")(cause)
  def rootAccountError                              = of  (code = RootAccountProtected, status = Status.Conflict, message = "The root account can't be removed or deactivated")
  def ownUserError                                  = of  (code = OwnUser             , status = Status.Conflict, message = "You can't remove or deactivate your own user")
  def emailNotEditableError(email: Email)           = of  (code = EmailNotEditable    , status = Status.Conflict, message = s"The email of user '$email' can't be changed")
  def accountNotFoundError(id: AccountId)           = of  (code = AccountNotFound     , status = Status.NotFound, message = s"Can't find account '$id'")
  def tenantNotFoundError     (id: TenantId)        = of  (code = TenantNotFound      , status = Status.NotFound, message = s"Can't find tenant '$id'")
  def applicationNotFoundError(id: ApplicationId)   = of  (code = ApplicationNotFound , status = Status.NotFound, message = s"Can't find application '$id'")
  def providerNotFoundError   (id: ProviderId)      = of  (code = ProviderNotFound    , status = Status.NotFound, message = s"Can't find provider '$id'")
  def groupNotFoundError      (code: GroupCode)     = of  (code = GroupNotFound       , status = Status.NotFound, message = s"Can't find group '$code'")
  def roleNotFoundError       (code: RoleCode)      = of  (code = RoleNotFound        , status = Status.NotFound, message = s"Can't find role '$code'")
  def userNotFoundError   (code: UserCode)          = of  (code = UserNotFound        , status = Status.NotFound, message = s"Can't find user '$code'")
  def userNotFound   (message: String)              = fail(code = UserNotFound   , status = Status.NotFound     , message = message)
  def notAuthorized  (message: String)              = fail(code = Unauthorized   , status = Status.Unauthorized , message = message)
}