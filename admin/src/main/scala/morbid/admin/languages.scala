package morbid.admin

import com.raquo.laminar.api.L.*
import org.scalajs.dom

sealed trait Language
case object en    extends Language
case object en_US extends Language
case object pt    extends Language
case object pt_BR extends Language

object Language {
  def of(name: String): Language = name match
    case s if s.startsWith("pt") => pt_BR
    case s if s.startsWith("en") => en_US
    case _                       => pt_BR
}

trait Dictionary {

  def language: Language

  // Login
  def loginTitle         = "Sign In"
  def loginSubtitle      = "Access the admin panel"
  def loginEmail         = "Email"
  def loginPassword      = "Password"
  def loginButton        = "Sign In"
  def loginContinue      = "Continue"
  def loginSso           = "Sign in with SSO"
  def loginCancel        = "Cancel"
  def loginForgot        = "Forgot your password?"
  def loginProviderError = "Could not resolve your login provider. Check your email and try again."

  // Sidebar
  def sidebarManagement  = "Management"
  def sidebarAccounts    = "Accounts"
  def sidebarUsers       = "Users"
  def sidebarGroups      = "Groups"
  def sidebarApps        = "Applications"
  def sidebarSecurity    = "Security"
  def sidebarProviders   = "Providers"
  def sidebarRoles       = "Roles"
  def sidebarTenants     = "Tenants"
  def sidebarApiKeys     = "API Keys"

  // Accounts
  def accountsTitle      = "Accounts"
  def accountsSubtitle   = "Manage system accounts"
  def accountsNew        = "New Account"

  // Users
  def usersTitle         = "Users"
  def usersSubtitle      = "Manage system users"
  def usersNew           = "New User"

  // Applications
  def appsTitle          = "Applications"
  def appsSubtitle       = "Manage system applications"
  def appsNew            = "New Application"

  // Tenants
  def tenantsTitle       = "Tenants"
  def tenantsSubtitle    = "Manage system tenants"
  def tenantsNew         = "New Tenant"
  def tenantsNameRequired = "Tenant name is required"
  def tenantsCodeRequired = "Tenant code is required"

  // Providers (per account)
  def providersTitle     = "Identity Providers"
  def providersSubtitle  = "Manage identity providers for this account"
  def providersNew       = "New Provider"
  def providersDomain    = "Domain"
  def providersKind      = "Kind"
  def providersKindUP    = "Username + Password"
  def providersKindSAML  = "SAML"
  def providersCodeRequired   = "Provider code is required"
  def providersNameRequired   = "Provider name is required"
  def providersDomainRequired = "Provider domain is required"

  // API Keys (service accounts per account)
  def apiKeysTitle       = "API Keys"
  def apiKeysSubtitle    = "Service accounts and tokens for this account"
  def apiKeysNew         = "New API Key"
  def apiKeysDays        = "Valid for (days)"
  def apiKeysDaysHint    = "Leave blank for the default (365 days)"
  def apiKeysDaysInvalid(max: Int) = s"Use a whole number from 1 to $max, or leave it blank"
  def apiKeysIssued      = "API key issued"
  def apiKeysIssuedHint  = "Copy the token now. It will not be shown again."
  def apiKeysCopyToken   = "Copy token"
  def apiKeysRevoke      = "Revoke"
  def apiKeysRevoked     = "API key revoked"
  def apiKeysGroups      = "Groups"
  def apiKeysGroupsHint  = "Pick the groups this service account belongs to. If empty, it joins only 'all'."
  def apiKeysGroupsEmpty = "No groups available for this application on this account."
  def apiKeysSelectAppFirst = "Pick an application in the top bar to see the available groups."

  // Account apps (per-account enable/disable)
  def accountAppsTitle   = "Apps"
  def accountAppsSubtitle= "Applications enabled for this account"
  def accountAppsEnabled = "Enabled"

  // Groups
  def groupsTitle        = "Groups"
  def groupsSubtitle     = "Manage user groups"
  def groupsNew          = "New Group"
  def groupsNoApps       = "This account is not linked to any application"

  // Roles
  def rolesSubtitle      = "Roles available on this application"

  // App selector (top bar)
  def selectApp          = "Select an application"
  def chooseLanguage     = "Choose the language"
  def themeDark          = "Dark mode"
  def themeLight         = "Light mode"
  def selectAppFirst     = "Select an application in the top bar"
  def selectAccount      = "Select an account"
  def noAppSelected      = "No application selected"
  def noAppSelectedHint  = "Pick an application in the top bar to start working."

  // Filters
  def filterByName         = "Filter by name..."
  def filterByEmail        = "Filter by email..."
  def filterStatus         = "Status"
  def filterStatusAll     (feminine: Boolean) = "All"
  def filterStatusActive  (feminine: Boolean) = "Active"
  def filterStatusInactive(feminine: Boolean) = "Inactive"
  def filterTenant         = "Tenant"
  def filterTenantAll      = "All tenants"
  def filterKind           = "Kind"
  def filterKindAll        = "All kinds"
  def filterKindRegular    = "Regular"
  def filterKindService    = "Service account"
  def filterClear          = "Clear filters"
  def pagerLabel           = "Pages"
  def pagerPrevious        = "Previous page"
  def pagerNext            = "Next page"
  def pagerSize            = "Per page"
  def pagerPage (page: Int) = s"Page $page"
  def pagerRange(from: Int, to: Int, total: Int) = s"$from–$to of $total"
  def filterClearField     = "Clear"
  def filterNoResults      = "No results found"

  // Table
  def columnApps         = "Applications"
  def columnActions      = "Actions"
  def columnCode         = "Code"
  def columnCreated      = "Created"
  def columnEmail        = "Email"
  def columnGroups       = "Groups"
  def columnId           = "Id"
  def columnName         = "Name"
  def columnRoles        = "Roles"
  def columnStatus       = "Status"

  // Columns
  def columnTenant       = "Tenant"
  def columnUser         = "User"
  def columnPin          = "PIN"
  def columnPassword     = "Password"
  def columnKind         = "Kind"

  // Group users page
  def groupUsersTitle    = "Group users"

  // Account validation
  def accountsNameRequired   = "Account name is required"
  def accountsCodeRequired   = "Account code is required"
  def accountsTenantRequired = "Tenant is required"
  def accountsCodeInvalid    = "The code must have 1 to 16 letters (no accents), numbers or '_'"
  def accountsNumberInvalid  = "The number must have digits only"
  def accountsNumber         = "Account number in console4 (optional)"
  def accountsNumberHint     = "Fill it in if the account already exists there. If empty, a new one is created in console4."
  def accountsAdmin          = "Administrator email (optional)"
  def accountsAdminHint      = "Gets administrator access. After saving, the screen shows the link to create the password."
  def accountsCreated        = "Account created"
  def accountsCreatedInfo(name: String, id: Long) = s"Account '$name' was created with number $id. The link below lets the administrator create the password."

  // User validation
  def usersEmailRequired     = "Email is required"
  def usersEmailInvalid      = "Email is invalid"
  def usersEmailFixed        = "The email can't be changed. To use another one, delete this user and create a new one."

  // Group validation
  def groupsNameRequired     = "Group name is required"

  // Application validation
  def appsNameRequired       = "Application name is required"
  def appsCodeRequired       = "Application code is required"

  // Password and PIN
  def passwordTitle          = "Change Password"
  def passwordSubtitle       = "Choose a new password"
  def passwordRequired       = "Password is required"
  def passwordMinLength      = "Password must have at least 6 characters"
  def passwordReset          = "Reset Password"
  def passwordResetTitle     = "Reset Password"
  def passwordResetMessage   = "Clicking the button below will generate a password reset link."
  def passwordResetInfo      = "Link created. Send it to the user so they can reset their password."
  def passwordLinkRetry      = "Generate again"
  def tipPasswordLink        = "Generate password link"
  def pinTitle               = "Set PIN"
  def pinMinLength           = "PIN must have at least 4 digits"
  def copyLink               = "Copy Link"

  // Permissions / access
  def accessDenied           = "Access denied"
  def accessOnlyRoot         = "Only users of the root account can use the admin console"
  def loginErrorGeneric      = "Login error. Please check your credentials."

  // Common
  def active             = "Active"
  def inactive           = "Inactive"
  def edit               = "Edit"
  def delete             = "Delete"
  def save               = "Save"
  def cancel             = "Cancel"
  def close              = "Close"
  def back               = "Back"
  def account            = "Account"
  def confirm            = "Confirm"
  def deleteTitle        = "Delete Confirmation"
  def revokeMessage(name: String) = s"Are you sure you want to revoke the API key '$name'? This action cannot be undone."
  def deleteMessage(name: String) = s"Are you sure you want to delete '$name'? This action cannot be undone."
  def groups             = "Groups"
  def search             = "Search..."
  def showing(n: Int)    = s"Showing $n records"
  def noRecords          = "No records found"
  def loading            = "Loading..."
  def errorForbidden     = "You don't have permission for this operation"

  // Errors
  def loadError                = "Load error"
  def errorInvalid             = "Invalid data"
  private def noticeItem(item: NoticeItem) = item match {
    case NoticeItem.Account     => "Account"
    case NoticeItem.User        => "User"
    case NoticeItem.Application => "Application"
    case NoticeItem.Tenant      => "Tenant"
    case NoticeItem.Provider    => "Provider"
    case NoticeItem.Group       => "Group"
    case NoticeItem.ApiKey      => "API key"
  }

  def noticeCreated(item: NoticeItem) = s"${noticeItem(item)} created!"
  def noticeUpdated(item: NoticeItem) = s"${noticeItem(item)} saved!"
  def noticeDeleted(item: NoticeItem) = s"${noticeItem(item)} ${if item == NoticeItem.ApiKey then "revoked" else "deleted"}!"
  def noticePassword                  = "Password changed!"
  def noticePin                       = "PIN changed!"
  def noticeApp(enabled: Boolean)     = s"App ${if enabled then "enabled" else "disabled"}!"
  def noticeError                     = "That did not work"

  def errorInvalidEmail        = "This email is not valid. Example: name@company.com."
  def errorInvalidPassword     = "The password must have at least 6 characters."
  def errorInvalidPin          = "The PIN must have at least 4 digits."
  def errorInvalidDomain       = "This domain is not valid. Example: company.com."
  def errorInvalidCodeChars    = "The code can only have unaccented letters, numbers, dot, hyphen and underscore, with no spaces."
  def errorInvalidName(max: String) = s"The name is required and can have up to $max characters."
  def errorInvalidCode(max: String) = s"The code is required and can have up to $max characters."
  def errorGroupNotFound       = "This group does not exist or was deleted. Refresh the page."
  def errorGroupTaken          = "There is already a group with this code or name. If it is not on the list, it was deleted: use another one."
  def errorRoleNotFound        = "One of the selected roles does not exist. Refresh the page."
  def errorProviderNotFound    = "This provider does not exist or was deleted. Refresh the page."
  def errorProviderTaken       = "There is already a provider with this code or domain. If it is not on the list, it was deleted or belongs to another account: use another one."
  def errorInternal            = "Unexpected error. Try again; if it persists, contact the dev team."
  def errorUnavailable         = "The server is not responding. Try again in a few minutes."
  def errorTenantNotFound      = "This tenant does not exist, was deleted or is inactive. Refresh the page."
  def errorApplicationNotFound = "This application does not exist or was deleted. Refresh the page."
  def errorTaken               = "This code or name is already in use, possibly by a deleted record"
  def errorApplicationInUse(count: String) = s"This application has linked accounts ($count). Unlink them before deleting it."
  def errorTenantInUse(count: String) = s"This tenant has accounts ($count), so it can't be deleted."
  def errorAccountNotFound     = "This account does not exist, was deleted or is inactive. Refresh the page."
  def errorIdentifierTaken     = "Another account already uses this identifier"
  def errorAccountExists       = "This account already exists in Morbid, or was deleted"
  def errorAccountCodeTaken    = "This code is already used by another account, possibly a deleted one"
  def errorLegacyAccountExists = "An account with this name already exists in console4"
  def errorLegacyAccountNotFound = "There is no account with this number in console4"
  def errorLegacyAccountMismatch(name: String) = s"In console4, this number belongs to '$name'. Check the number and the name."
  def errorAccountPending(id: String) = s"The account was created in console4 with number $id, but could not be saved in Morbid. Fill in the number $id and save again."
  def errorUserNotFound        = "This user no longer exists. Refresh the page."
  def errorRootAccount         = "The root account can't be deleted or deactivated"
  def errorOwnUser             = "You can't delete or deactivate your own user"
  def errorEmailTaken          = "This email is already used by another user"
  def errorUserExists          = "This user already exists"
  def errorLegacyUserExists    = "A user with this email already exists in console4"
  def errorLegacyUserMismatch(id: String) = s"In console4, this email belongs to account number $id. If it is the same account, fill in the number; otherwise, use another email."
  def errorSamlUser            = "This user signs in with the company login (SAML) and has no password here"
  def errorLoginNotFound       = "This user has no login in Firebase. Edit and save the user to create it, then try again."
  def errorGroup               = "Could not add the user to the group. The user may have been saved: check the list before trying again."
  def errorLegacy              = "console4 refused the operation. Contact the dev team."
  def errorLegacyUnavailable   = "console4 is down or failing. Try again in a few minutes."
  def errorFirebase            = "Firebase (login) refused or failed. Check the email and try again."

  def logout             = "Logout"
}

case class English(language: Language) extends Dictionary

case class Portuguese(language: Language) extends Dictionary {

  // Login
  override def loginTitle         = "Entrar"
  override def loginSubtitle      = "Acesse o painel administrativo"
  override def loginEmail         = "Email"
  override def loginPassword      = "Senha"
  override def loginButton        = "Entrar"
  override def loginContinue      = "Avançar"
  override def loginSso           = "Entrar via SSO"
  override def loginCancel        = "Cancelar"
  override def loginForgot        = "Esqueceu a senha?"
  override def loginProviderError = "Não foi possível identificar seu provedor de login. Verifique o email e tente de novo."

  // Sidebar
  override def sidebarManagement  = "Gerenciamento"
  override def sidebarAccounts    = "Contas"
  override def sidebarUsers       = "Usuários"
  override def sidebarGroups      = "Grupos"
  override def sidebarApps        = "Aplicações"
  override def sidebarSecurity    = "Segurança"
  override def sidebarProviders   = "Provedores"
  override def sidebarRoles       = "Papéis"
  override def sidebarTenants     = "Tenants"
  override def sidebarApiKeys     = "Chaves de API"

  // Accounts
  override def accountsTitle      = "Contas"
  override def accountsSubtitle   = "Gerencie as contas do sistema"
  override def accountsNew        = "Nova Conta"

  // Users
  override def usersTitle         = "Usuários"
  override def usersSubtitle      = "Gerencie os usuários do sistema"
  override def usersNew           = "Novo Usuário"

  // Applications
  override def appsTitle          = "Aplicações"
  override def appsSubtitle       = "Gerencie as aplicações do sistema"
  override def appsNew            = "Nova Aplicação"

  // Account apps (por conta)
  override def accountAppsTitle    = "Apps"
  override def accountAppsSubtitle = "Aplicações habilitadas nesta conta"
  override def accountAppsEnabled  = "Habilitada"

  // Groups
  override def groupsTitle        = "Grupos"
  override def groupsSubtitle     = "Gerencie os grupos de usuários"
  override def groupsNew          = "Novo Grupo"
  override def groupsNoApps       = "Esta conta não está vinculada a nenhuma aplicação"

  // Roles
  override def rolesSubtitle      = "Papéis disponíveis nesta aplicação"

  // App selector (top bar)
  override def selectApp          = "Selecione uma aplicação"
  override def chooseLanguage     = "Escolher o idioma"
  override def themeDark          = "Modo escuro"
  override def themeLight         = "Modo claro"
  override def selectAppFirst     = "Selecione uma aplicação na barra superior"
  override def selectAccount      = "Selecione uma conta"
  override def noAppSelected      = "Nenhuma aplicação selecionada"
  override def noAppSelectedHint  = "Escolha uma aplicação na barra superior para começar."

  // Filters
  override def filterByName         = "Filtrar por nome..."
  override def filterByEmail        = "Filtrar por email..."
  override def filterStatus         = "Status"
  override def filterStatusAll     (feminine: Boolean) = if feminine then "Todas" else "Todos"
  override def filterStatusActive  (feminine: Boolean) = if feminine then "Ativas" else "Ativos"
  override def filterStatusInactive(feminine: Boolean) = if feminine then "Inativas" else "Inativos"
  override def filterTenant         = "Tenant"
  override def filterTenantAll      = "Todos os tenants"
  override def filterKind           = "Tipo"
  override def filterKindAll        = "Todos os tipos"
  override def filterKindRegular    = "Regular"
  override def filterKindService    = "Conta de serviço"
  override def filterClear          = "Limpar filtros"
  override def pagerLabel           = "Páginas"
  override def pagerPrevious        = "Página anterior"
  override def pagerNext            = "Próxima página"
  override def pagerSize            = "Por página"
  override def pagerPage (page: Int) = s"Página $page"
  override def pagerRange(from: Int, to: Int, total: Int) = s"$from–$to de $total"
  override def filterClearField     = "Limpar"
  override def filterNoResults      = "Nenhum resultado encontrado"

  // Table
  override def columnApps         = "Aplicações"
  override def columnName         = "Nome"
  override def columnCode         = "Código"
  override def columnRoles        = "Papéis"
  override def columnEmail        = "Email"
  override def columnStatus       = "Status"
  override def columnActions      = "Ações"
  override def columnCreated      = "Criado em"

  // Common
  override def active             = "Ativo"
  override def inactive           = "Inativo"
  override def edit               = "Editar"
  override def delete             = "Excluir"
  override def save               = "Salvar"
  override def cancel             = "Cancelar"
  override def close              = "Fechar"
  override def back               = "Voltar"
  override def account            = "Conta"
  override def groups             = "Grupos"
  override def confirm            = "Confirmar"
  override def deleteTitle        = "Confirmação de Exclusão"
  override def revokeMessage(name: String) = s"Tem certeza que deseja revogar a chave de API '$name'? Esta ação não pode ser desfeita."
  override def deleteMessage(name: String) = s"Tem certeza que deseja excluir '$name'? Esta ação não pode ser desfeita."
  override def search             = "Buscar..."
  override def showing(n: Int)    = s"Exibindo $n registros"
  override def noRecords          = "Nenhum registro encontrado"
  override def loading            = "Carregando..."
  override def errorForbidden     = "Você não tem permissão para esta operação"

  // Erros
  override def loadError                = "Falha ao carregar"
  override def errorInvalid             = "Dados inválidos"
  private def noticeItem(item: NoticeItem) = item match { // (nome, final do particípio)
    case NoticeItem.Account     => ("Conta"       , "a")
    case NoticeItem.User        => ("Usuário"     , "o")
    case NoticeItem.Application => ("Aplicação"   , "a")
    case NoticeItem.Tenant      => ("Tenant"      , "o")
    case NoticeItem.Provider    => ("Provedor"    , "o")
    case NoticeItem.Group       => ("Grupo"       , "o")
    case NoticeItem.ApiKey      => ("Chave de API", "a")
  }

  private def notice(item: NoticeItem, verb: String) = {
    val (noun, end) = noticeItem(item)
    s"$noun $verb$end!"
  }

  override def noticeCreated(item: NoticeItem) = notice(item, "criad")
  override def noticeUpdated(item: NoticeItem) = notice(item, "salv")
  override def noticeDeleted(item: NoticeItem) = notice(item, if item == NoticeItem.ApiKey then "revogad" else "excluíd")
  override def noticePassword                  = "Senha alterada!"
  override def noticePin                       = "PIN alterado!"
  override def noticeApp(enabled: Boolean)     = s"App ${if enabled then "ativado" else "desativado"}!"
  override def noticeError                     = "Não deu certo"

  override def errorInvalidEmail        = "Este email não é válido. Exemplo: nome@empresa.com.br."
  override def errorInvalidPassword     = "A senha precisa ter pelo menos 6 caracteres."
  override def errorInvalidPin          = "O PIN precisa ter pelo menos 4 números."
  override def errorInvalidDomain       = "Este domínio não é válido. Exemplo: empresa.com.br."
  override def errorInvalidCodeChars    = "O código só pode ter letras sem acento, números, ponto, hífen e sublinhado, sem espaços."
  override def errorInvalidName(max: String) = s"O nome é obrigatório e pode ter até $max caracteres."
  override def errorInvalidCode(max: String) = s"O código é obrigatório e pode ter até $max caracteres."
  override def errorGroupNotFound       = "Este grupo não existe ou foi excluído. Atualize a página."
  override def errorGroupTaken          = "Já existe um grupo com este código ou nome. Se ele não aparece na lista, foi excluído: use outro."
  override def errorRoleNotFound        = "Um dos papéis escolhidos não existe. Atualize a página."
  override def errorProviderNotFound    = "Este provedor não existe ou foi excluído. Atualize a página."
  override def errorProviderTaken       = "Já existe um provedor com este código ou domínio. Se ele não aparece na lista, foi excluído ou é de outra conta: use outro."
  override def errorInternal            = "Erro inesperado. Tente de novo; se continuar, avise a equipe de desenvolvimento."
  override def errorUnavailable         = "O servidor não está respondendo. Tente de novo em alguns minutos."
  override def errorTenantNotFound      = "Este tenant não existe, foi excluído ou está inativo. Atualize a página."
  override def errorApplicationNotFound = "Esta aplicação não existe ou foi excluída. Atualize a página."
  override def errorTaken               = "Este código ou nome já está em uso, talvez por um registro excluído"
  override def errorApplicationInUse(count: String) = s"Esta aplicação tem contas ligadas ($count). Desligue todas antes de excluir."
  override def errorTenantInUse(count: String) = s"Este tenant tem contas ($count) e não pode ser excluído."
  override def errorAccountNotFound     = "Esta conta não existe, foi excluída ou está inativa. Atualize a página."
  override def errorIdentifierTaken     = "Outra conta já usa este identificador"
  override def errorAccountExists       = "Esta conta já existe no Morbid, ou foi excluída"
  override def errorAccountCodeTaken    = "Este código já é usado por outra conta, que pode estar excluída"
  override def errorLegacyAccountExists = "Já existe uma conta com este nome no console4"
  override def errorLegacyAccountNotFound = "Não existe conta com este número no console4"
  override def errorLegacyAccountMismatch(name: String) = s"No console4, este número é da conta '$name'. Confira o número e o nome."
  override def errorAccountPending(id: String) = s"A conta foi criada no console4 com o número $id, mas não foi gravada no Morbid. Preencha o número $id e salve de novo."
  override def errorUserNotFound        = "Este usuário não existe mais. Atualize a página."
  override def errorRootAccount         = "A conta principal não pode ser excluída nem desativada"
  override def errorOwnUser             = "Você não pode excluir nem desativar o seu próprio usuário"
  override def errorEmailTaken          = "Este email já é usado por outro usuário"
  override def errorUserExists          = "Este usuário já existe"
  override def errorLegacyUserExists    = "Já existe um usuário com este email no console4"
  override def errorLegacyUserMismatch(id: String) = s"No console4, este email é da conta número $id. Se for a mesma conta, preencha o número; se não, use outro email."
  override def errorSamlUser            = "Este usuário entra pelo login da empresa (SAML) e não tem senha aqui"
  override def errorLoginNotFound       = "Este usuário não tem login no Firebase. Edite e salve o usuário para criar o login, e tente de novo."
  override def errorGroup               = "Não foi possível colocar o usuário no grupo. Ele pode ter sido gravado: confira a lista antes de tentar de novo."
  override def errorLegacy              = "O console4 recusou a operação. Avise a equipe de desenvolvimento."
  override def errorLegacyUnavailable   = "O console4 está fora do ar ou com erro. Tente de novo em alguns minutos."
  override def errorFirebase            = "O Firebase (login) recusou ou falhou. Confira o email e tente de novo."

  override def logout             = "Sair"

  // Columns
  override def columnTenant       = "Tenant"
  override def columnUser         = "Usuário"
  override def columnPin          = "PIN"
  override def columnPassword     = "Senha"
  override def columnKind         = "Tipo"

  // Group users page
  override def groupUsersTitle    = "Usuários do grupo"

  // Account validation
  override def accountsNameRequired   = "Nome da conta é obrigatório"
  override def accountsCodeRequired   = "Código da conta é obrigatório"
  override def accountsTenantRequired = "Tenant é obrigatório"
  override def accountsCodeInvalid    = "O código deve ter de 1 a 16 letras (sem acento), números ou '_'"
  override def accountsNumberInvalid  = "O número deve ter só dígitos"
  override def accountsNumber         = "Número da conta no console4 (opcional)"
  override def accountsNumberHint     = "Preencha se a conta já existe lá. Em branco, uma conta nova é criada no console4."
  override def accountsAdmin          = "Email do administrador (opcional)"
  override def accountsAdminHint      = "Recebe acesso de administrador. Depois de salvar, a tela mostra o link para criar a senha."
  override def accountsCreated        = "Conta criada"
  override def accountsCreatedInfo(name: String, id: Long) = s"A conta '$name' foi criada com o número $id. Com o link abaixo, o administrador cria a senha."

  // User validation
  override def usersEmailRequired     = "Email é obrigatório"
  override def usersEmailInvalid      = "Email inválido"
  override def usersEmailFixed        = "O e-mail não pode ser alterado. Para usar outro, exclua este usuário e cadastre de novo."

  // Group validation
  override def groupsNameRequired     = "Nome do grupo é obrigatório"

  // Application validation
  override def appsNameRequired       = "Nome da aplicação é obrigatório"
  override def appsCodeRequired       = "Código da aplicação é obrigatório"

  // Password and PIN
  override def passwordTitle          = "Alterar senha"
  override def passwordSubtitle       = "Escolha uma nova senha"
  override def passwordRequired       = "Senha é obrigatória"
  override def passwordMinLength      = "A senha deve ter pelo menos 6 caracteres"
  override def passwordReset          = "Redefinir senha"
  override def passwordResetTitle     = "Redefinir senha"
  override def passwordResetMessage   = "Ao clicar no botão abaixo, o link para redefinição de senha será gerado."
  override def passwordResetInfo      = "Link criado. Envie-o para o usuário redefinir a senha."
  override def passwordLinkRetry      = "Gerar de novo"
  override def tipPasswordLink        = "Gerar link de senha"
  override def pinTitle               = "Definir PIN"
  override def pinMinLength           = "O PIN deve ter ao menos 4 dígitos"
  override def copyLink               = "Copiar link"

  // Permissions / access
  override def accessDenied           = "Acesso negado"
  override def accessOnlyRoot         = "Somente usuários da conta raiz podem usar o console de administração"
  override def loginErrorGeneric      = "Erro de login. Verifique suas credenciais."

  // Tenants
  override def tenantsTitle           = "Tenants"
  override def tenantsSubtitle        = "Gerencie os tenants do sistema"
  override def tenantsNew             = "Novo Tenant"
  override def tenantsNameRequired    = "Nome do tenant é obrigatório"
  override def tenantsCodeRequired    = "Código do tenant é obrigatório"

  // Providers
  override def providersTitle         = "Provedores de Identidade"
  override def providersSubtitle      = "Gerencie os provedores de identidade desta conta"
  override def providersNew           = "Novo Provedor"
  override def providersDomain        = "Domínio"
  override def providersKind          = "Tipo"
  override def providersKindUP        = "Usuário + Senha"
  override def providersKindSAML      = "SAML"
  override def providersCodeRequired  = "Código do provedor é obrigatório"
  override def providersNameRequired  = "Nome do provedor é obrigatório"
  override def providersDomainRequired = "Domínio do provedor é obrigatório"

  // API Keys
  override def apiKeysTitle           = "Chaves de API"
  override def apiKeysSubtitle        = "Contas de serviço e tokens desta conta"
  override def apiKeysNew             = "Nova Chave"
  override def apiKeysDays            = "Validade (dias)"
  override def apiKeysDaysHint        = "Deixe em branco para o padrão (365 dias)"
  override def apiKeysDaysInvalid(max: Int) = s"Use um número inteiro de 1 a $max, ou deixe em branco"
  override def apiKeysIssued          = "Chave de API emitida"
  override def apiKeysIssuedHint      = "Copie o token agora. Ele não será mostrado novamente."
  override def apiKeysCopyToken       = "Copiar token"
  override def apiKeysRevoke          = "Revogar"
  override def apiKeysRevoked         = "Chave de API revogada"
  override def apiKeysGroups          = "Grupos"
  override def apiKeysGroupsHint      = "Selecione os grupos aos quais esta conta de serviço pertence. Se vazio, entra apenas no grupo 'all'."
  override def apiKeysGroupsEmpty     = "Nenhum grupo disponível para esta aplicação nesta conta."
  override def apiKeysSelectAppFirst  = "Selecione uma aplicação na barra superior para ver os grupos disponíveis."
}

object Dictionary {
  def of(lang: Language): Dictionary = lang match
    case `en` | `en_US` => English(lang)
    case `pt` | `pt_BR` => Portuguese(lang)
}

object I18n {

  private val StorageKey = "morbid-admin-lang"

  val lang: Var[Language] = Var(detectLang)

  val dictionary: Signal[Dictionary] = lang.signal.map(Dictionary.of)

  def setLang(l: Language): Unit = {
    dom.window.localStorage.setItem(StorageKey, l.toString)
    lang.set(l)
  }

  private def detectLang: Language =
    Option(dom.window.localStorage.getItem(StorageKey))
      .map(Language.of)
      .getOrElse(Language.of(dom.window.navigator.language))
}
