package morbid

/** Códigos de erro do UnifiedErrorFormat. Fica em shared porque o admin (JS) escolhe o texto da tela pelo código. */
object MorbidError {

  val Forbidden           = 1
  val Unauthorized        = 2
  val BadRequest          = 3
  val TokenError          = 98
  val BadMagic            = 99

  val TenantError    = 100
  val TenantNotFound = 101
  val TenantTaken    = 102
  val TenantInUse    = 103

  val ApplicationError    = 200
  val ApplicationNotFound = 201
  val ApplicationTaken    = 202
  val ApplicationInUse    = 203

  val AccountError          = 300
  val AccountNotFound       = 301
  val LegacyAccountNotFound = 302
  val IdentifierTaken       = 303
  val AccountAlreadyExists  = 304
  val AccountCodeTaken      = 305
  val LegacyAccountExists   = 306
  val LegacyAccountMismatch = 307
  val AccountPending        = 308
  val RootAccountProtected  = 309

  val UsersError         = 400
  val UserNotFound       = 401
  val LegacyUserNotFound = 402
  val EmailTaken         = 403
  val UserAlreadyExists  = 404
  val LegacyUserExists   = 405
  val LegacyUserMismatch = 406
  val SamlUser           = 407
  val EmailNotEditable   = 408
  val OwnUser            = 409

  val PlanError    = 500
  val PlanNotFound = 501

  val GroupError    = 600
  val GroupNotFound = 601
  val GroupTaken    = 602
  val RoleNotFound  = 603

  val MorbidUnavailable = 700

  val LegacyError       = 800
  val LegacyUnavailable = 801

  val FirebaseError = 900
  val LoginNotFound = 901

  val ProviderNotFound = 1001
  val ProviderTaken    = 1002
}

/** Mensagens de campo inválido (BadRequest). Mais de uma vai na mesma resposta, separadas por "; ". O admin traduz cada uma. */
object InvalidField {

  val Separator = "; "

  val Email       = "Invalid email"
  val Password    = "Password must have at least 6 chars"
  val Pin         = "PIN must have at least 4 digits"
  val Domain      = "Invalid domain"
  val CodeChars   = "Code must have only letters, numbers, '.', '_' or '-'"
  val AccountCode = "Account code must have 1 to 16 letters, numbers or '_'"

  def name(max: Int) = s"Name must have 1 to $max chars"
  def code(max: Int) = s"Code must have 1 to $max chars"
}