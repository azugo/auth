package contract

import (
	"encoding/pem"
	"os"
	"time"

	"azugo.io/core/config"
	"azugo.io/core/validation"
	"github.com/spf13/viper"
)

// LogoutPolicy is what GET /logout must carry before it ends a session.
type LogoutPolicy string

// LogoutPolicy values.
const (
	// LogoutPolicyCookie ends the session on the presented cookie alone.
	LogoutPolicyCookie LogoutPolicy = ""
	// LogoutPolicyConfirm requires an id_token_hint this server issued for the session, or the
	// user confirming from a page of this origin, which a cross-site form cannot do.
	LogoutPolicyConfirm LogoutPolicy = "confirm"
	// LogoutPolicyIDTokenHint requires an id_token_hint and offers no confirmation path, so a
	// relying party must identify the session it is ending.
	LogoutPolicyIDTokenHint LogoutPolicy = "id_token_hint"
)

// Configuration is the authentication configuration section.
type Configuration struct {
	Secret string `mapstructure:"secret" validate:"required,min=32"`
	// FallbackSecrets holds previous PASETO local secrets, kept for decryption/verification only,
	// enabling zero-downtime rotation of Secret. New tokens are always sealed with Secret;
	// decryption falls back to this.
	FallbackSecrets []string `mapstructure:"fallback_secrets" validate:"dive,min=32"`
	// SameSite pins the cookie SameSite mode, defaults to strict.
	SameSite   string `mapstructure:"same_site" validate:"omitempty,oneof=strict lax none"`
	CookieName string `mapstructure:"cookie_name"` // default: "session"
	CookiePath string `mapstructure:"cookie_path"` // default: base path + auth mount prefix (see CookieCtx.PathFor)
	// LogoutKeepsCookie makes logout clear the browser cookie only, leaving the session and its
	// JTI valid; set it only when a cookie shared across apps must survive one app's logout.
	LogoutKeepsCookie bool `mapstructure:"logout_keeps_cookie"`
	// LogoutPolicy is what GET /logout must carry before it ends a session. Unset accepts the
	// cookie alone; relax SameSite from strict only with a stricter policy than that.
	LogoutPolicy   LogoutPolicy  `mapstructure:"logout_policy"     validate:"omitempty,oneof=confirm id_token_hint"`
	AccessTokenTTL time.Duration `mapstructure:"access_token_ttl" validate:"required"` // default: 20m
	SessionTTL     time.Duration `mapstructure:"session_ttl"      validate:"required"` // default: 8h
	// SessionIdleTTL ends an active session that goes this long without a refresh, login,
	// switch or re-authentication.
	SessionIdleTTL time.Duration `mapstructure:"session_idle_ttl" validate:"omitempty,gtfield=AccessTokenTTL"`
	CodeTTL        time.Duration `mapstructure:"code_ttl"` // authorization-code lifetime; default: 60s
	// PendingTTL bounds a login, or a session switch, waiting on its steps, and its step token, and
	// an authorization request waiting for the user's consent.
	// Default 30m, so a mailed verification code can arrive meanwhile.
	PendingTTL time.Duration `mapstructure:"pending_ttl"`
	// ConsentURI is the app's page, a local path or an absolute URL, that asks the user to approve a
	// third-party client; it is opened with the request's handle in the consent query parameter.
	ConsentURI string `mapstructure:"consent_uri"`
	// ExternalStateTTL bounds one external IdP round-trip, from redirect to callback.
	ExternalStateTTL time.Duration `mapstructure:"external_state_ttl"`
	// AuthenticatorStateTTL bounds one passwordless sign-in, from begin to finish. Default 15m.
	AuthenticatorStateTTL time.Duration `mapstructure:"authenticator_state_ttl"`
	// AuthenticatorCredentialMax caps the passwordless credentials one user may enroll. Default 20.
	AuthenticatorCredentialMax int `mapstructure:"authenticator_credential_max" validate:"omitempty,min=1"`
	// DeliveryShutdownTimeout is how long app shutdown waits for mails and messages in flight.
	// Default 10s.
	DeliveryShutdownTimeout time.Duration `mapstructure:"delivery_shutdown_timeout"`
	// PasswordResetTTL is the lifetime of a password-reset token. Default 1h.
	PasswordResetTTL time.Duration `mapstructure:"password_reset_ttl"`
	// ContactVerificationTTL is the lifetime of a contact verification request. Default 24h.
	ContactVerificationTTL time.Duration `mapstructure:"contact_verification_ttl"`
	// ClockSkew is the leeway allowed on external id_token time claims, inherited by every
	// provider that does not set its own, and on the max_age of an authorization request.
	// Default 1m when loaded from config; 0 validates strictly. Keep it under 2m.
	ClockSkew time.Duration `mapstructure:"clock_skew"`
	// DPoPProofWindow is how far a DPoP proof's iat may lie from the current time, past or
	// future. Default 1m; keep it under 2m.
	DPoPProofWindow time.Duration `mapstructure:"dpop_proof_window"`
	// DPoPNonceWindow is how long a DPoP server nonce stays current; the previous one is accepted
	// too. Where a nonce is required, it bounds the proof age instead of DPoPProofWindow.
	// Default 1m.
	DPoPNonceWindow time.Duration `mapstructure:"dpop_nonce_window"`
	// DPoPResourceNonce requires a current server nonce in the proof presenting a DPoP-bound access
	// token (RFC 9449 section 9). Default false.
	DPoPResourceNonce bool `mapstructure:"dpop_resource_nonce"`
	// BaseURL pins the public base URL used to resolve the issuer and the default cookie
	// path instead of deriving them from the incoming request (proxies, split origin).
	BaseURL string `mapstructure:"base_url" validate:"omitempty,url"`
	// Issuer is the OIDC issuer identifier (iss claim, discovery document base).
	Issuer string `mapstructure:"issuer" validate:"omitempty,url"`
	// Keys is the JWT/JWKS signing key set. Nil = introspect-only mode (no JWKS endpoint,
	// no id_token issuance); supply it (or the KeyProvider() option) to enable JWT tokens.
	Keys           *KeySetConfig            `mapstructure:"keys"           validate:"omitempty"`
	Providers      []ExternalProviderConfig `mapstructure:"providers"      validate:"omitempty,dive"`
	Authenticators []AuthenticatorConfig    `mapstructure:"authenticators" validate:"omitempty,dive"` // passwordless primary methods
	ACRLevels      []ACRLevelConfig         `mapstructure:"acr_levels"     validate:"omitempty,dive"` // trust ladder
	// MFAMethods tunes MFA method driver instances. Registered drivers not listed here are
	// available under their driver name with no configuration.
	MFAMethods []MFAMethodConfig `mapstructure:"mfa_methods" validate:"omitempty,dive"`
	Throttle   ThrottleConfig    `mapstructure:"throttle"` // brute-force / lockout tuning
	Password   PasswordConfig    `mapstructure:"password"` // default password policy tuning
	// PasswordResetMethods tunes password-reset method driver instances. Registered drivers
	// not listed here are available under their driver name with no configuration.
	PasswordResetMethods []ResetMethodConfig `mapstructure:"password_reset_methods" validate:"omitempty,dive"`
}

// ResetMethodConfig configures one password-reset method driver instance.
type ResetMethodConfig struct {
	Name   string            `mapstructure:"name"` // method name used in requests; defaults to Driver
	Driver string            `mapstructure:"driver" validate:"required"`
	Config map[string]string `mapstructure:"config"` // driver-specific options
}

// PasswordConfig tunes the default password policy.
type PasswordConfig struct {
	MinLength int `mapstructure:"min_length" validate:"omitempty,min=1"`              // default: 8
	MaxLength int `mapstructure:"max_length" validate:"omitempty,gtefield=MinLength"` // default: 128
}

// AuthenticatorConfig configures one passwordless primary-auth driver instance (passkey,
// magic-link, …). Resolved dynamically per request against the live slice, like Providers.
type AuthenticatorConfig struct {
	Name        string            `mapstructure:"name"`   // method name used in URLs: /authn/{name}/* and in AMR
	Driver      string            `mapstructure:"driver"` // registered authenticator driver, e.g. "passkey"
	Config      map[string]string `mapstructure:"config"` // driver-specific options
	ClaimMapper ClaimMapper       `mapstructure:"-"`      // optional per-method override; set in code
}

// MFAMethodConfig configures one MFA method driver instance.
type MFAMethodConfig struct {
	Name   string            `mapstructure:"name"` // method name used in URLs and Session.MFAMethod; defaults to Driver
	Driver string            `mapstructure:"driver" validate:"required"`
	Config map[string]string `mapstructure:"config"` // driver-specific options
}

// ThrottleConfig tunes the default cache-backed lockout guard applied to credential
// endpoints.
type ThrottleConfig struct {
	Enabled bool `mapstructure:"enabled"` // default: true
	// MaxAttempts/Window/LockoutTTL are required (non-zero) only when Enabled is set.
	MaxAttempts int           `mapstructure:"max_attempts" validate:"required_with=Enabled"` // default: 5
	Window      time.Duration `mapstructure:"window"       validate:"required_with=Enabled"` // default: 15m
	// LockoutTTL blocks a for this long block lasts only for whatever remains of Window. Default 15m.
	LockoutTTL time.Duration `mapstructure:"lockout_ttl" validate:"required_with=Enabled"`
	// MFAResendCooldown and MFAMaxResends bound how often one MFA method's challenge may be
	// re-opened within a pending login.
	MFAResendCooldown time.Duration `mapstructure:"mfa_resend_cooldown"` // default: 60s
	MFAMaxResends     int           `mapstructure:"mfa_max_resends"`     // default: 3
	// ExternalStartMax caps how many external IdP round-trips one caller may start per Window.
	// Default 300; a negative value disables the cap.
	ExternalStartMax int `mapstructure:"external_start_max"`
	// RegistrationMax caps how many accounts one caller may register per Window. Default 20;
	// a negative value disables the cap.
	RegistrationMax int `mapstructure:"registration_max"`
	// AuthenticatorSendMax caps the sign-in messages, such as magic links, sent to one address
	// per Window. Default 5; a negative value disables the cap.
	AuthenticatorSendMax int `mapstructure:"authenticator_send_max"`
	// ContactDeliveryMax caps the verification messages one account has sent to a contact
	// address per Window. Default 5; a negative value disables the cap.
	ContactDeliveryMax int `mapstructure:"contact_delivery_max"`
	// ContactSendMax caps the verification messages one user may have sent on a channel per
	// ContactVerificationTTL, whichever addresses they go to. Default 10; a negative value
	// disables the cap.
	ContactSendMax int `mapstructure:"contact_send_max"`
}

// ACRLevelConfig defines one authentication context class (Level of Assurance). Levels form
// an ordered ladder via Level: satisfying a higher level also satisfies every lower one.
type ACRLevelConfig struct {
	Value       string   `mapstructure:"value"        validate:"required"` // acr string, e.g. "loa1"
	Level       int      `mapstructure:"level"        validate:"required"` // ordinal rank; higher = stronger
	AuthMethods []string `mapstructure:"auth_methods"`                     // permitted primary methods (empty = any)
	RequireMFA  bool     `mapstructure:"require_mfa"`                      // session must have passed MFA
	MFAMethods  []string `mapstructure:"mfa_methods"`                      // permitted MFA methods (empty = any enrolled)
	// MFASatisfiedByAMR lists amr values that, if already present from the PRIMARY method,
	// satisfy RequireMFA without prompting a separate factor.
	MFASatisfiedByAMR []string `mapstructure:"mfa_satisfied_by_amr"`
	AMR               []string `mapstructure:"amr"` // amr values recorded when satisfied (optional)
}

// KeySetConfig holds the signing key set for JWT/JWKS operations. Primary is the default
// signing key; Signing keys offer alternative algorithms (one key per algorithm) for clients
// that register a different id_token_signed_response_alg; Secondary keys verify only (in
// order).
type KeySetConfig struct {
	Primary   KeyConfig   `mapstructure:"primary"   validate:"required"`
	Signing   []KeyConfig `mapstructure:"signing"   validate:"omitempty,dive"`
	Secondary []KeyConfig `mapstructure:"secondary" validate:"omitempty,dive"`
}

// KeyConfig describes one asymmetric key pair or certificate.
type KeyConfig struct {
	// ID is the key ID (kid) included in issued JWTs and the JWKS document; unique per set.
	// Defaults to the RFC 7638 JWK Thumbprint of the public key when unset.
	ID string `mapstructure:"id"`
	// Algorithm is RS256, RS384, RS512, ES256, ES384 or ES512.
	Algorithm string `mapstructure:"algorithm" validate:"omitempty,oneof=RS256 RS384 RS512 ES256 ES384 ES512"`
	// PrivateKey is a PEM-encoded private key.
	PrivateKey string `mapstructure:"private_key"`
	// PublicKey is a PEM-encoded public key or certificate.
	PublicKey string `mapstructure:"public_key"`
}

// ExternalProviderConfig configures one external IdP driver instance.
type ExternalProviderConfig struct {
	Name         string `mapstructure:"name"`   // identifier used in URLs: /external/{name}/*
	Driver       string `mapstructure:"driver"` // registered driver name, e.g. "azure"
	ClientID     string `mapstructure:"client_id"      validate:"required"`
	ClientSecret string `mapstructure:"client_secret"` // loaded via LoadRemoteSecret
	RedirectURL  string `mapstructure:"redirect_url"   validate:"required,url"`
	Scopes       []string
	// LogoutAfterAuth is the "no-SSO" mode: RP-initiate logout at the IdP immediately after a
	// successful login and finalize the local session only on the logout callback.
	LogoutAfterAuth bool `mapstructure:"logout_after_auth"`
	// TrustVerifiedContacts keeps the contacts the IdP marks verified as verified; otherwise every
	// contact from it arrives unverified.
	TrustVerifiedContacts bool `mapstructure:"trust_verified_contacts"`
	// ClockSkew pins the leeway allowed on this provider's id_token time claims, nil inherits
	// Configuration.ClockSkew and zero validates strictly. The registry resolves it before
	// opening a driver, so drivers see it set.
	ClockSkew   *time.Duration    `mapstructure:"clock_skew"`
	Config      map[string]string `mapstructure:"config"` // driver-specific extra options
	ClaimMapper ClaimMapper       `mapstructure:"-"`
}

// EffectiveClockSkew returns the resolved id_token leeway, treating an unresolved nil as
// strict.
func (e *ExternalProviderConfig) EffectiveClockSkew() time.Duration {
	if e.ClockSkew == nil {
		return 0
	}

	return *e.ClockSkew
}

// Bind registers defaults and environment variable bindings for the auth configuration
// section under the given prefix.
func (c *Configuration) Bind(prefix string, v *viper.Viper) {
	secret, _ := config.LoadRemoteSecret("AUTH_SECRET")

	v.SetDefault(prefix+".secret", secret)
	v.SetDefault(prefix+".cookie_name", "session")
	v.SetDefault(prefix+".access_token_ttl", 20*time.Minute)
	v.SetDefault(prefix+".pending_ttl", 30*time.Minute)
	v.SetDefault(prefix+".session_ttl", 8*time.Hour)
	v.SetDefault(prefix+".code_ttl", 60*time.Second)
	v.SetDefault(prefix+".external_state_ttl", 15*time.Minute)
	v.SetDefault(prefix+".password_reset_ttl", time.Hour)
	v.SetDefault(prefix+".contact_verification_ttl", 24*time.Hour)
	v.SetDefault(prefix+".clock_skew", time.Minute)
	v.SetDefault(prefix+".dpop_proof_window", time.Minute)
	v.SetDefault(prefix+".dpop_nonce_window", time.Minute)
	v.SetDefault(prefix+".authenticator_state_ttl", 15*time.Minute)
	v.SetDefault(prefix+".authenticator_credential_max", 20)
	v.SetDefault(prefix+".delivery_shutdown_timeout", 10*time.Second)
	v.SetDefault(prefix+".throttle.enabled", true)
	v.SetDefault(prefix+".throttle.max_attempts", 5)
	v.SetDefault(prefix+".throttle.window", 15*time.Minute)
	v.SetDefault(prefix+".throttle.lockout_ttl", 15*time.Minute)
	v.SetDefault(prefix+".throttle.mfa_resend_cooldown", 60*time.Second)
	v.SetDefault(prefix+".throttle.mfa_max_resends", 3)
	v.SetDefault(prefix+".throttle.external_start_max", 300)
	v.SetDefault(prefix+".throttle.registration_max", 20)
	v.SetDefault(prefix+".throttle.contact_delivery_max", 5)
	v.SetDefault(prefix+".throttle.contact_send_max", 10)
	v.SetDefault(prefix+".throttle.authenticator_send_max", 5)
	v.SetDefault(prefix+".password.min_length", 8)
	v.SetDefault(prefix+".password.max_length", 128)

	_ = v.BindEnv(prefix+".secret", "AUTH_SECRET")
	_ = v.BindEnv(prefix+".same_site", "AUTH_SAME_SITE")
	_ = v.BindEnv(prefix+".cookie_name", "AUTH_COOKIE_NAME")
	_ = v.BindEnv(prefix+".cookie_path", "AUTH_COOKIE_PATH")
	_ = v.BindEnv(prefix+".logout_keeps_cookie", "AUTH_LOGOUT_KEEPS_COOKIE")
	_ = v.BindEnv(prefix+".logout_policy", "AUTH_LOGOUT_POLICY")
	_ = v.BindEnv(prefix+".access_token_ttl", "AUTH_ACCESS_TOKEN_TTL")
	_ = v.BindEnv(prefix+".pending_ttl", "AUTH_PENDING_TTL")
	_ = v.BindEnv(prefix+".session_ttl", "AUTH_SESSION_TTL")
	_ = v.BindEnv(prefix+".session_idle_ttl", "AUTH_SESSION_IDLE_TTL")
	_ = v.BindEnv(prefix+".code_ttl", "AUTH_CODE_TTL")
	_ = v.BindEnv(prefix+".consent_uri", "AUTH_CONSENT_URI")
	_ = v.BindEnv(prefix+".external_state_ttl", "AUTH_EXTERNAL_STATE_TTL")
	_ = v.BindEnv(prefix+".password_reset_ttl", "AUTH_PASSWORD_RESET_TTL")
	_ = v.BindEnv(prefix+".contact_verification_ttl", "AUTH_CONTACT_VERIFICATION_TTL")
	_ = v.BindEnv(prefix+".clock_skew", "AUTH_CLOCK_SKEW")
	_ = v.BindEnv(prefix+".dpop_proof_window", "AUTH_DPOP_PROOF_WINDOW")
	_ = v.BindEnv(prefix+".dpop_nonce_window", "AUTH_DPOP_NONCE_WINDOW")
	_ = v.BindEnv(prefix+".dpop_resource_nonce", "AUTH_DPOP_RESOURCE_NONCE")
	_ = v.BindEnv(prefix+".authenticator_state_ttl", "AUTH_AUTHENTICATOR_STATE_TTL")
	_ = v.BindEnv(prefix+".authenticator_credential_max", "AUTH_AUTHENTICATOR_CREDENTIAL_MAX")
	_ = v.BindEnv(prefix+".delivery_shutdown_timeout", "AUTH_DELIVERY_SHUTDOWN_TIMEOUT")
	_ = v.BindEnv(prefix+".base_url", "AUTH_BASE_URL")
	_ = v.BindEnv(prefix+".issuer", "AUTH_ISSUER")
	_ = v.BindEnv(prefix+".throttle.enabled", "AUTH_THROTTLE_ENABLED")
	_ = v.BindEnv(prefix+".throttle.max_attempts", "AUTH_THROTTLE_MAX_ATTEMPTS")
	_ = v.BindEnv(prefix+".throttle.window", "AUTH_THROTTLE_WINDOW")
	_ = v.BindEnv(prefix+".throttle.lockout_ttl", "AUTH_THROTTLE_LOCKOUT_TTL")
	_ = v.BindEnv(prefix+".throttle.mfa_resend_cooldown", "AUTH_THROTTLE_MFA_RESEND_COOLDOWN")
	_ = v.BindEnv(prefix+".throttle.mfa_max_resends", "AUTH_THROTTLE_MFA_MAX_RESENDS")
	_ = v.BindEnv(prefix+".throttle.external_start_max", "AUTH_THROTTLE_EXTERNAL_START_MAX")
	_ = v.BindEnv(prefix+".throttle.registration_max", "AUTH_THROTTLE_REGISTRATION_MAX")
	_ = v.BindEnv(prefix+".throttle.contact_delivery_max", "AUTH_THROTTLE_CONTACT_DELIVERY_MAX")
	_ = v.BindEnv(prefix+".throttle.contact_send_max", "AUTH_THROTTLE_CONTACT_SEND_MAX")
	_ = v.BindEnv(prefix+".throttle.authenticator_send_max", "AUTH_THROTTLE_AUTHENTICATOR_SEND_MAX")
	_ = v.BindEnv(prefix+".password.min_length", "AUTH_PASSWORD_MIN_LENGTH")
	_ = v.BindEnv(prefix+".password.max_length", "AUTH_PASSWORD_MAX_LENGTH")

	// Load primary key from remote secret
	if primaryKey, _ := config.LoadRemoteSecret("AUTH_KEYS_PRIMARY"); primaryKey != "" {
		v.SetDefault(prefix+".keys.primary.private_key", primaryKey)
	}

	// Load additional signing key(s) from remote secret.
	signingKeys := os.Getenv("AUTH_KEYS_SIGNING")
	if signingKeys == "" {
		signingKeys, _ = config.LoadRemoteSecret("AUTH_KEYS_SIGNING")
	}

	if signingKeys != "" {
		if entries := parsePEMKeys(signingKeys, "private_key"); len(entries) > 0 {
			v.SetDefault(prefix+".keys.signing", entries)
		}
	}

	// Load secondary key(s) from remote secret.
	secondaryKeys := os.Getenv("AUTH_KEYS_SECONDARY")
	if secondaryKeys == "" {
		secondaryKeys, _ = config.LoadRemoteSecret("AUTH_KEYS_SECONDARY")
	}

	if secondaryKeys != "" {
		if entries := parsePEMKeys(secondaryKeys, "public_key"); len(entries) > 0 {
			v.SetDefault(prefix+".keys.secondary", entries)
		}
	}

	_ = v.BindEnv(prefix+".keys.primary.private_key", "AUTH_KEYS_PRIMARY")
	_ = v.BindEnv(prefix+".keys.primary.algorithm", "AUTH_KEYS_PRIMARY_ALGORITHM")
}

// parsePEMKeys splits a blob of concatenated PEM blocks into one KeyConfig entry per block,
// assigning each block to the given field.
func parsePEMKeys(blob, field string) []map[string]string {
	var entries []map[string]string

	rest := []byte(blob)

	for {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		entries = append(entries, map[string]string{field: string(pem.EncodeToMemory(block))})
	}

	return entries
}

// Validate validates the authentication configuration section.
func (c *Configuration) Validate(valid *validation.Validate) error {
	return valid.Struct(c)
}
