"use client";

import type { ReactNode } from "react";
import { createContext, useContext, useMemo } from "react";

// Keep existing spelling for embedded apps that rely on these labels.
// cspell:words organisation
const english = {
	recoverySent:
		"If this account supports password recovery, check your inbox for a reset link.",
	recoveryTitle: "Password recovery",
	resetTitle: "Reset your password",
	resetDescription: "Enter your email address and we’ll send you a reset link.",
	email: "Email address",
	emailPlaceholder: "Enter your email address",
	requesting: "Requesting…",
	sendReset: "Send reset link",
	backToSignIn: "Back to sign in",
	passwordRulesLoading: "Password rules are still loading. Try again shortly.",
	passwordMismatch: "The passwords must match.",
	resetLinkRequired: "Open the reset link from your email.",
	newPassword: "New password",
	choosePassword: "Choose a new password",
	passwordDescription: "Set a new password for your account.",
	passwordSaved: "Password changed. Sign in with your new password.",
	confirmPassword: "Confirm password",
	confirmPasswordPlaceholder: "Confirm your new password",
	saving: "Saving…",
	changePassword: "Change password",
	loading: "Loading…",
	retry: "Try again",
	loadingOptions: "Loading sign-in options…",
	contactSupport: "Contact support",
	securedByAllAuth: "Secured by AllAuth",
	securedBy: "Secured by",
	password: "Password",
	newPasswordPlaceholder: "Create a password",
	passwordPlaceholder: "Enter your password",
	hidePassword: "Hide password",
	showPassword: "Show password",
	apple: "Continue with Apple",
	microsoft: "Continue with Microsoft",
	connecting: "Connecting…",
	google: "Continue with Google",
	verificationFailed:
		"Unable to verify this code. Try again or restart sign-in.",
	verifySignInTitle: "Verify your sign-in",
	backupHelp: "Enter one unused backup code.",
	authenticatorHelp: "Enter the code from your authenticator app.",
	backupCode: "Backup code",
	authenticationCode: "Authentication code",
	verifying: "Verifying…",
	verify: "Verify",
	backupRequired: "Use a backup code to complete this sign-in.",
	useAuthenticator: "Use authenticator code",
	useBackup: "Use a backup code",
	restartSignIn: "Start sign-in again",
	enterpriseMissing:
		"There is no enterprise sign-in provider for this email address.",
	enterpriseFailed: "Enterprise sign-in could not be started.",
	linkFailed: "The sign-in link could not be requested.",
	emailCodeFailed: "The email code could not be requested.",
	signInFailed: "Sign-in could not be confirmed.",
	linkSent: "Check your inbox for a sign-in link.",
	emailCodeSent: "Check your inbox for a six-digit code.",
	emailCode: "Email code",
	workEmail: "Work email address",
	pleaseWait: "Please wait…",
	verifyCode: "Verify code",
	continue: "Continue",
	sendLink: "Send sign-in link",
	sendCode: "Send code",
	resendLink: "Resend link",
	resendCode: "Resend code",
	anotherMethod: "Use another method",
	resetRequired:
		"Reset your password before signing in. Use the password recovery option for this account.",
	passkeyFailed: "Passkey sign-in could not be confirmed. Please try again.",
	signIn: "Sign in",
	passwordStep: "Enter your password to continue.",
	welcome: "Welcome back! Please sign in to continue.",
	openPopup: "Open provider sign-in in a new window",
	passkey: "Sign in with a passkey",
	or: "or",
	changeIdentifier: "Change identifier",
	changeEmail: "Change email",
	forgotPassword: "Forgot your password?",
	identifier: "Email address or username",
	identifierPlaceholder: "Enter your email or username",
	signingIn: "Signing in…",
	noSignIn: "No sign-in methods are enabled for this app.",
	noAccount: "Don’t have an account?",
	signUp: "Sign up",
	registrationUnavailable: "Registration settings could not be loaded.",
	waitlist: "Join the waitlist",
	reviewTerms: "Review the terms",
	retryRequest: "Please request access again.",
	refreshTerms: "Reload this page to review the current terms.",
	waitlistHelp: "Request access with your email address.",
	termsHelp: "Finish signing up in this browser within 15 minutes.",
	requestReceived:
		"Request received. An administrator can review eligible requests.",
	requestAccess: "Request access",
	alreadyInvited: "I have an invitation or approval",
	acceptTerms: "I agree to the",
	terms: "terms of service",
	hasAccount: "Already have an account?",
	firstNameRequired: "Enter your first name.",
	usernameInvalid:
		"Use 3–30 letters, numbers, underscores or dots for your username.",
	fullNameTooLong: "Your full name must be 200 characters or fewer.",
	verifyEmailSent:
		"Check your email for a verification link. Open it to verify your address and continue.",
	verifySignIn: "Verify sign-in",
	checkEmail: "Check your email",
	createAnAccount: "Create an account",
	verifyAddress: "Verify your address to continue.",
	createYourAccount: "Create your account",
	welcomeSignUp: "Welcome! Please fill in the details to get started.",
	noSignUp: "Account creation is not enabled for this app.",
	approvedEmail: "Use the email address your administrator approved.",
	firstName: "First name",
	lastNameOptional: "Last name (optional)",
	lastName: "Last name",
	usernameOptional: "Username (optional)",
	creatingAccount: "Creating account…",
	alreadyVerified: "Already verified?",
	taskUnavailable: "The next sign-in step is unavailable.",
	completeSignIn: "Complete sign-in",
	verifyPhone: "Verify your phone",
	chooseOrganization: "Choose an organisation",
	setupAuthenticator: "Set up an authenticator",
	noOrganizations: "No eligible organisation is available.",
	previous: "Previous",
	next: "Next",
	setupHelp:
		"Have your authenticator app ready. You’ll need to save backup codes before continuing.",
	startSetup: "Start setup",
	manualKeyHelp:
		"Add this time-based key manually in your authenticator app. Keep it private.",
	manualKey: "Manual setup key",
	saveBackupCodes:
		"Save these one-time backup codes somewhere safe. They won’t be shown again.",
	backupCodesSaved: "I saved my backup codes",
	authenticatorCode: "Authenticator code",
	verifyContinue: "Verify and continue",
	cancelSignIn: "Cancel sign-in",
	botLoadError:
		"The bot check could not load. Reload this page or try another sign-in method.",
	botUnavailable: "Bot checks are unavailable. Choose another sign-in method.",
	botRequired: "Could not load the required bot check.",
	retryBot: "Retry bot check",
	loadingBot: "Loading bot check…",
	retrySms: "Retry SMS options",
	retryLater: "Try again later.",
	smsTitle: "SMS sign-in",
	verifySecondFactor: "Verify a phone to receive a second sign-in code by SMS.",
	verifyPhoneHelp:
		"Verify a phone to sign in with SMS. This does not change MFA or account recovery.",
	smsSignIn: "Sign in with SMS",
	removePhone: "Remove phone",
	addPhone: "Verify a phone",
	removePhoneQuestion: "Remove this number from your account?",
	disableSmsQuestion:
		"Remove this number and disable SMS sign-in for this account?",
	smsExpires:
		"If this number is eligible, enter the code sent to your phone within five minutes.",
	smsCode: "SMS code",
	phone: "Phone with country code",
	confirmRemoval: "Confirm removal",
	sendSms: "Send SMS code",
	cancel: "Cancel",
	loadingSms: "Loading SMS options…",
	smsUnavailable: "SMS verification is unavailable.",
	smsFailed: "SMS verification could not be completed.",
	smsSignUpHelp:
		"Verify your phone, then confirm an email address to finish creating your account.",
	smsSent: "If the number is eligible, check your phone for the text message.",
	verifySms: "Verify SMS code",
	reenterPhone: "Enter phone again",
	smsSignUp: "Sign up with SMS",
	phoneFailed: "Your phone could not be verified.",
	emailFailed: "Email verification could not start.",
	creationUnconfirmed: "Account creation could not be confirmed.",
	creationFailed: "Account creation could not be completed.",
	continuingSignIn: "Continuing sign-in…",
	phoneVerified:
		"Phone verified. Confirm your email to finish creating your account.",
	fullName: "Full name",
	createAccount: "Create account",
	sendEmailCode: "Send email code",
	signInTo: "Sign in to {name}",
	signUpTo: "Create your {name} account",
	resetFor: "Reset your {name} password",
	passwordFor: "Set a new password for your {name} account.",
	logo: "{name} logo",
	continueWith: "Continue with {name}",
	emailOtp: "Continue with email code",
	magicLink: "Continue with email link",
	enterpriseSSO: "Continue with enterprise SSO",
	termsVersion: "(version {version}).",
	enrolledPhone: "Verified phone ending in {suffix}",
	phonePrompt:
		"Enter the phone number ending in {suffix} to receive a sign-in code.",
	emailPrompt: "Enter the six-digit code sent to {email}.",
	passwordLength: "Use {min}–{max} characters.",
	passwordRequirements: "Use {min}–{max} characters, including {requirements}.",
	uppercase: "an uppercase letter",
	lowercase: "a lowercase letter",
	number: "a number",
	symbol: "a symbol",
	passwordShort: "Password must be at least {min} characters.",
	passwordLong: "Password must be at most {max} characters.",
	needsUppercase: "Password must include an uppercase letter.",
	needsLowercase: "Password must include a lowercase letter.",
	needsNumber: "Password must include a number.",
	needsSymbol: "Password must include a symbol.",
} as const;

/** A translated label or announcement in the authentication forms. */
export type AllAuthMessageKey = keyof typeof english;
/** Optional BCP 47 language tag, text direction and application-owned copy. Overrides are plain text. */
export type AllAuthLocalization = {
	locale?: string;
	direction?: "ltr" | "rtl" | "auto";
	messages?: Partial<Record<AllAuthMessageKey, string>>;
	/** Custom text for known public server error codes. Unmapped errors retain their server message. */
	errors?: Readonly<Record<string, string>>;
};

// Spanish UI copy is outside the English spelling dictionary.
// cspell:disable
const spanish = {
	recoverySent:
		"Si esta cuenta admite recuperación de contraseña, revisa tu correo para encontrar el enlace.",
	recoveryTitle: "Recuperación de contraseña",
	resetTitle: "Restablece tu contraseña",
	resetDescription:
		"Escribe tu correo electrónico y te enviaremos un enlace para restablecer tu contraseña.",
	email: "Correo electrónico",
	emailPlaceholder: "Escribe tu correo electrónico",
	requesting: "Solicitando…",
	sendReset: "Enviar enlace de recuperación",
	backToSignIn: "Volver al inicio de sesión",
	passwordRulesLoading:
		"Estamos cargando los requisitos de la contraseña. Inténtalo de nuevo en unos instantes.",
	passwordMismatch: "Las contraseñas deben coincidir.",
	resetLinkRequired: "Abre el enlace de recuperación que recibiste por correo.",
	newPassword: "Nueva contraseña",
	choosePassword: "Elige una nueva contraseña",
	passwordDescription: "Crea una nueva contraseña para tu cuenta.",
	passwordSaved:
		"Contraseña actualizada. Inicia sesión con tu nueva contraseña.",
	confirmPassword: "Confirmar contraseña",
	confirmPasswordPlaceholder: "Confirma tu nueva contraseña",
	saving: "Guardando…",
	changePassword: "Cambiar contraseña",
	loading: "Cargando…",
	retry: "Volver a intentar",
	loadingOptions: "Cargando opciones de inicio de sesión…",
	contactSupport: "Contactar con soporte",
	securedByAllAuth: "Protegido por AllAuth",
	securedBy: "Protegido por",
	password: "Contraseña",
	newPasswordPlaceholder: "Crea una contraseña",
	passwordPlaceholder: "Escribe tu contraseña",
	hidePassword: "Ocultar contraseña",
	showPassword: "Mostrar contraseña",
	apple: "Continuar con Apple",
	microsoft: "Continuar con Microsoft",
	connecting: "Conectando…",
	google: "Continuar con Google",
	verificationFailed:
		"No se pudo verificar este código. Inténtalo de nuevo o vuelve a iniciar sesión.",
	verifySignInTitle: "Verifica tu inicio de sesión",
	backupHelp: "Introduce un código de recuperación que no hayas usado.",
	authenticatorHelp: "Introduce el código de tu aplicación de autenticación.",
	backupCode: "Código de recuperación",
	authenticationCode: "Código de autenticación",
	verifying: "Verificando…",
	verify: "Verificar",
	backupRequired:
		"Usa un código de recuperación para completar el inicio de sesión.",
	useAuthenticator: "Usar un código de la aplicación de autenticación",
	useBackup: "Usar un código de recuperación",
	restartSignIn: "Volver a iniciar sesión",
	enterpriseMissing:
		"No hay un proveedor de inicio de sesión empresarial para este correo.",
	enterpriseFailed: "No se pudo iniciar la sesión empresarial.",
	linkFailed: "No se pudo solicitar el enlace de inicio de sesión.",
	emailCodeFailed: "No se pudo solicitar el código por correo.",
	signInFailed: "No se pudo confirmar el inicio de sesión.",
	linkSent: "Revisa tu correo para encontrar el enlace de inicio de sesión.",
	emailCodeSent: "Revisa tu correo para encontrar el código de seis dígitos.",
	emailCode: "Código del correo electrónico",
	workEmail: "Correo electrónico de trabajo",
	pleaseWait: "Espera un momento…",
	verifyCode: "Verificar código",
	continue: "Continuar",
	sendLink: "Enviar enlace de inicio de sesión",
	sendCode: "Enviar código",
	resendLink: "Volver a enviar el enlace",
	resendCode: "Volver a enviar el código",
	anotherMethod: "Usar otro método",
	resetRequired:
		"Antes de iniciar sesión, restablece tu contraseña con la opción de recuperación de esta cuenta.",
	passkeyFailed:
		"No se pudo confirmar el inicio de sesión con la clave de acceso. Inténtalo de nuevo.",
	signIn: "Iniciar sesión",
	passwordStep: "Escribe tu contraseña para continuar.",
	welcome: "¡Qué bueno verte de nuevo! Inicia sesión para continuar.",
	openPopup: "Abrir el inicio de sesión del proveedor en una ventana nueva",
	passkey: "Iniciar sesión con una clave de acceso",
	or: "o",
	changeIdentifier: "Cambiar identificador",
	changeEmail: "Cambiar correo electrónico",
	forgotPassword: "¿Olvidaste tu contraseña?",
	identifier: "Correo electrónico o nombre de usuario",
	identifierPlaceholder: "Escribe tu correo electrónico o nombre de usuario",
	signingIn: "Iniciando sesión…",
	noSignIn: "Esta aplicación no tiene métodos de inicio de sesión habilitados.",
	noAccount: "¿No tienes cuenta?",
	signUp: "Registrarse",
	registrationUnavailable: "No se pudo cargar la configuración de registro.",
	waitlist: "Unirse a la lista de espera",
	reviewTerms: "Revisar las condiciones",
	retryRequest: "Vuelve a solicitar acceso.",
	refreshTerms: "Recarga esta página para consultar las condiciones vigentes.",
	waitlistHelp: "Solicita acceso con tu correo electrónico.",
	termsHelp:
		"Completa el registro en este navegador en un plazo de 15 minutos.",
	requestReceived:
		"Solicitud recibida. Un administrador podrá revisar las solicitudes que cumplan los requisitos.",
	requestAccess: "Solicitar acceso",
	alreadyInvited: "Ya tengo una invitación o aprobación",
	acceptTerms: "Acepto las",
	terms: "condiciones del servicio",
	hasAccount: "¿Ya tienes cuenta?",
	firstNameRequired: "Escribe tu nombre.",
	usernameInvalid:
		"Usa entre 3 y 30 letras, números, guiones bajos o puntos en tu nombre de usuario.",
	fullNameTooLong: "El nombre completo debe tener un máximo de 200 caracteres.",
	verifyEmailSent:
		"Revisa tu correo y abre el enlace de verificación para confirmar tu dirección y continuar.",
	verifySignIn: "Verificar inicio de sesión",
	checkEmail: "Revisa tu correo",
	createAnAccount: "Crear una cuenta",
	verifyAddress: "Verifica tu dirección para continuar.",
	createYourAccount: "Crea tu cuenta",
	welcomeSignUp: "¡Te damos la bienvenida! Completa los datos para comenzar.",
	noSignUp: "Esta aplicación no permite crear cuentas.",
	approvedEmail: "Usa el correo electrónico aprobado por tu administrador.",
	firstName: "Nombre",
	lastNameOptional: "Apellidos (opcional)",
	lastName: "Apellidos",
	usernameOptional: "Nombre de usuario (opcional)",
	creatingAccount: "Creando cuenta…",
	alreadyVerified: "¿Ya verificaste tu dirección?",
	taskUnavailable: "El siguiente paso del inicio de sesión no está disponible.",
	completeSignIn: "Completar inicio de sesión",
	verifyPhone: "Verifica tu teléfono",
	chooseOrganization: "Elige una organización",
	setupAuthenticator: "Configura tu aplicación de autenticación",
	noOrganizations: "No hay organizaciones disponibles.",
	previous: "Anterior",
	next: "Siguiente",
	setupHelp:
		"Ten a mano tu aplicación de autenticación. Deberás guardar los códigos de recuperación antes de continuar.",
	startSetup: "Iniciar configuración",
	manualKeyHelp:
		"Introduce manualmente esta clave temporal en tu aplicación de autenticación. Mantenla en secreto.",
	manualKey: "Clave de configuración manual",
	saveBackupCodes:
		"Guarda estos códigos de recuperación de un solo uso en un lugar seguro. No se volverán a mostrar.",
	backupCodesSaved: "He guardado mis códigos de recuperación",
	authenticatorCode: "Código de la aplicación de autenticación",
	verifyContinue: "Verificar y continuar",
	cancelSignIn: "Cancelar inicio de sesión",
	botLoadError:
		"No se pudo cargar la verificación de seguridad. Recarga la página o usa otro método de inicio de sesión.",
	botUnavailable:
		"La verificación de seguridad no está disponible. Elige otro método de inicio de sesión.",
	botRequired: "No se pudo cargar la verificación de seguridad obligatoria.",
	retryBot: "Reintentar verificación de seguridad",
	loadingBot: "Cargando verificación de seguridad…",
	retrySms: "Volver a cargar las opciones de SMS",
	retryLater: "Inténtalo más tarde.",
	smsTitle: "Inicio de sesión por SMS",
	verifySecondFactor:
		"Verifica tu teléfono para recibir un segundo código de inicio de sesión por SMS.",
	verifyPhoneHelp:
		"Verifica un teléfono para iniciar sesión por SMS. Esto no cambia la autenticación multifactor ni la recuperación de la cuenta.",
	smsSignIn: "Iniciar sesión por SMS",
	removePhone: "Eliminar teléfono",
	addPhone: "Verificar un teléfono",
	removePhoneQuestion: "¿Quieres eliminar este número de tu cuenta?",
	disableSmsQuestion:
		"¿Quieres eliminar este número y desactivar el inicio de sesión por SMS en esta cuenta?",
	smsExpires:
		"Si el número cumple los requisitos, introduce el código enviado a tu teléfono en los próximos cinco minutos.",
	smsCode: "Código por SMS",
	phone: "Teléfono con prefijo internacional",
	confirmRemoval: "Confirmar eliminación",
	sendSms: "Enviar código por SMS",
	cancel: "Cancelar",
	loadingSms: "Cargando opciones de SMS…",
	smsUnavailable: "La verificación por SMS no está disponible.",
	smsFailed: "No se pudo completar la verificación por SMS.",
	smsSignUpHelp:
		"Verifica tu teléfono y confirma un correo electrónico para terminar de crear tu cuenta.",
	smsSent:
		"Si el número cumple los requisitos, recibirás un mensaje de texto en tu teléfono.",
	verifySms: "Verificar código por SMS",
	reenterPhone: "Volver a introducir el teléfono",
	smsSignUp: "Registrarse por SMS",
	phoneFailed: "No se pudo verificar tu teléfono.",
	emailFailed: "No se pudo iniciar la verificación del correo electrónico.",
	creationUnconfirmed: "No se pudo confirmar la creación de tu cuenta.",
	creationFailed: "No se pudo crear la cuenta.",
	continuingSignIn: "Continuando con el inicio de sesión…",
	phoneVerified:
		"Teléfono verificado. Confirma tu correo electrónico para terminar de crear tu cuenta.",
	fullName: "Nombre completo",
	createAccount: "Crear cuenta",
	sendEmailCode: "Enviar código por correo electrónico",
	signInTo: "Iniciar sesión en {name}",
	signUpTo: "Crea tu cuenta de {name}",
	resetFor: "Restablece tu contraseña de {name}",
	passwordFor: "Crea una nueva contraseña para tu cuenta de {name}.",
	logo: "Logotipo de {name}",
	continueWith: "Continuar con {name}",
	emailOtp: "Continuar con un código por correo",
	magicLink: "Continuar con un enlace por correo",
	enterpriseSSO: "Continuar con inicio de sesión único empresarial",
	termsVersion: "(versión {version}).",
	enrolledPhone: "Teléfono verificado terminado en {suffix}",
	phonePrompt:
		"Escribe el teléfono terminado en {suffix} para recibir un código de inicio de sesión.",
	emailPrompt: "Introduce el código de seis dígitos enviado a {email}.",
	passwordLength: "Usa entre {min} y {max} caracteres.",
	passwordRequirements:
		"Usa entre {min} y {max} caracteres, incluyendo {requirements}.",
	uppercase: "una letra mayúscula",
	lowercase: "una letra minúscula",
	number: "un número",
	symbol: "un símbolo",
	passwordShort: "La contraseña debe tener al menos {min} caracteres.",
	passwordLong: "La contraseña debe tener un máximo de {max} caracteres.",
	needsUppercase: "La contraseña debe incluir una letra mayúscula.",
	needsLowercase: "La contraseña debe incluir una letra minúscula.",
	needsNumber: "La contraseña debe incluir un número.",
	needsSymbol: "La contraseña debe incluir un símbolo.",
} satisfies Record<AllAuthMessageKey, string>;
const spanishErrors: Readonly<Record<string, string>> = {
	SESSION_TASK_EXPIRED:
		"El inicio de sesión ha caducado. Vuelve a iniciar sesión.",
	INVALID_SESSION_TASK:
		"Este paso ya no está disponible. Vuelve a iniciar sesión.",
	INVALID_MEMBERSHIP:
		"Elige una organización a la que pertenezcas o vuelve a iniciar sesión.",
	EMAIL_NOT_VERIFIED: "Verifica tu correo electrónico para continuar.",
	INVALID_CODE: "El código es incorrecto o ha caducado.",
	INVALID_EMAIL_OR_PASSWORD: "Correo electrónico o contraseña incorrectos.",
	INVALID_PHONE_SIGN_UP:
		"Comprueba los códigos o inicia sesión con una cuenta existente.",
	TOO_MANY_REQUESTS: "Espera un momento antes de intentarlo de nuevo.",
	NETWORK_ERROR: "No se pudo conectar con AllAuth. Vuelve a intentarlo.",
};
// cspell:enable

type Variables<T extends string> =
	T extends `${string}{${infer Name}}${infer Rest}`
		? Name | Variables<Rest>
		: never;
type Arguments<K extends AllAuthMessageKey> =
	Variables<(typeof english)[K]> extends never
		? []
		: [Record<Variables<(typeof english)[K]>, string | number>];

function valid(text: unknown): text is string {
	return (
		typeof text === "string" &&
		!!text.trim() &&
		text.length <= 2048 &&
		!/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text)
	);
}

function languageTag(locale?: string) {
	if (typeof locale !== "string" || locale.length > 64) return;
	try {
		return Intl.getCanonicalLocales(locale)[0];
	} catch {
		return;
	}
}

function placeholders(value: string) {
	return (value.match(/\{[^{}]*\}/g) ?? []).sort().join();
}

function resolveLocalization(options?: AllAuthLocalization) {
	const tag = languageTag(options?.locale);
	const translated = tag?.split("-")[0] === "es";
	const base = translated ? spanish : english;
	const direction = options?.direction;
	const attributes = {
		lang:
			tag && (translated || tag.split("-")[0] === "en" || options?.messages)
				? tag
				: options?.locale
					? "en"
					: undefined,
		dir:
			direction === "ltr" || direction === "rtl" || direction === "auto"
				? direction
				: undefined,
	};
	function t<K extends AllAuthMessageKey>(
		key: K,
		...args: Arguments<K>
	): string {
		const fallback = base[key];
		const messages = options?.messages;
		const message =
			messages && Object.hasOwn(messages, key) ? messages[key] : undefined;
		const template =
			valid(message) && placeholders(message) === placeholders(fallback)
				? message
				: fallback;
		const params: Record<string, string | number> | undefined = args[0];
		return params
			? template.replace(/\{(\w+)\}/g, (_, name: string) =>
					String(params[name]),
				)
			: template;
	}
	function errorText(cause: unknown, fallback: string) {
		const code =
			cause && typeof cause === "object" && "code" in cause ? cause.code : null;
		if (typeof code !== "string") return fallback;
		const errors = options?.errors;
		if (errors && Object.hasOwn(errors, code) && valid(errors[code]))
			return errors[code];
		if (translated && code === "PASSWORD_RESET_REQUIRED")
			return t("resetRequired");
		if (translated && Object.hasOwn(spanishErrors, code))
			return spanishErrors[code];
		return fallback;
	}
	return { t, attributes, errorText };
}

const Context = createContext(resolveLocalization());

/** Localize standalone phone controls or override the surrounding provider's language for a subtree. */
export function AllAuthLocalizationProvider({
	localization,
	children,
}: {
	localization?: AllAuthLocalization;
	children: ReactNode;
}) {
	const parent = useContext(Context);
	const value = useMemo(
		() => (localization ? resolveLocalization(localization) : parent),
		[localization, parent],
	);
	return <Context.Provider value={value}>{children}</Context.Provider>;
}

/** Get the current typed translator and matching lang and dir attributes for a custom form. */
export function useAllAuthLocalization() {
	return useContext(Context);
}
