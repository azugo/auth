// Package auth is the transport-free coordinator for the azugo authentication library.
package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"azugo.io/auth/apikey"
	"azugo.io/auth/authn"
	"azugo.io/auth/client"
	"azugo.io/auth/code"
	"azugo.io/auth/consent"
	"azugo.io/auth/contact"
	"azugo.io/auth/contract"
	"azugo.io/auth/dpop"
	"azugo.io/auth/event"
	"azugo.io/auth/jti"
	"azugo.io/auth/mfa"
	"azugo.io/auth/provider"
	"azugo.io/auth/reset"
	"azugo.io/auth/session"
	"azugo.io/auth/throttle"
	"azugo.io/auth/token"

	"azugo.io/azugo"
	"azugo.io/core"
	"azugo.io/core/cache"
	"azugo.io/core/validation"
	"go.uber.org/zap"
)

type (
	// UserInfo is the user record returned by a UserProvider.
	UserInfo = contract.UserInfo
	// AuthorizationDetail is one RFC 9396 authorization detail.
	AuthorizationDetail = contract.AuthorizationDetail
	// Contact is one of a user's addresses on a channel.
	Contact = contract.Contact
	// ContactManager is an optional UserProvider extension for managing an account's contacts.
	ContactManager = contract.ContactManager
	// UserProvider loads user data.
	UserProvider = contract.UserProvider
	// PasswordAuthenticator is an optional UserProvider extension for local passwords.
	PasswordAuthenticator = contract.PasswordAuthenticator
	// ExternalUserProvider resolves identities for external IdP logins and passwordless authenticators.
	ExternalUserProvider = contract.ExternalUserProvider
	// Registerer is an optional UserProvider extension for registering new accounts.
	Registerer = contract.Registerer
	// PasswordChanger is an optional UserProvider extension for changing a password.
	PasswordChanger = contract.PasswordChanger
	// PasswordHolder is an optional UserProvider extension reporting whether an account has a password.
	PasswordHolder = contract.PasswordHolder
	// PasswordResetter is an optional UserProvider extension for resetting a forgotten password.
	PasswordResetter = contract.PasswordResetter
	// ContactVerifier is an optional UserProvider extension for verifying contact addresses.
	ContactVerifier = contract.ContactVerifier
	// ProfileManager is an optional UserProvider extension for user profile data.
	ProfileManager = contract.ProfileManager
	// ContactTakenError is returned by a Registerer for a taken contact address.
	ContactTakenError = contract.ContactTakenError
	// RegistrationRequest carries the data for a new user registration.
	RegistrationRequest = contract.RegistrationRequest
	// PasswordConfig tunes the default password policy.
	PasswordConfig = contract.PasswordConfig
	// ClaimMapper maps a UserInfo into token / id_token claims.
	ClaimMapper = contract.ClaimMapper
	// ClaimMapperFunc adapts a plain function to the ClaimMapper interface.
	ClaimMapperFunc = contract.ClaimMapperFunc
)

// TxRunner allows to run the multi-write handler sequences so they can be made
// atomic.
type TxRunner interface {
	RunInTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// TransactorFunc adapts a plain function to the TxRunner interface.
type TransactorFunc func(ctx context.Context, fn func(ctx context.Context) error) error

// RunInTx implements TxRunner.
func (f TransactorFunc) RunInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return f(ctx, fn)
}

// Auth is the transport-free authentication service.
type Auth struct {
	app      *core.App
	config   *Configuration
	users    UserProvider
	sessions session.Store
	clients  client.Registry
	jti      jti.Store
	keys     token.KeyProvider // nil = introspect-only mode, no JWKS/id_token
	codec    *token.Codec      // seals/opens PASETO tokens; per-instance key cache
	codes    code.Store
	// denied deny-lists revoked JWT access-token JTIs (RFC 7009).
	denied jti.DenyList
	// assertions deny-lists already-seen client_assertion JTIs (replay defence).
	assertions jti.DenyList
	// proofs deny-lists already-seen DPoP proof JTIs (replay defence).
	proofs jti.DenyList
	// nonces issues and checks the DPoP server nonces, keyed by a derivation of the secret.
	nonces   dpop.Nonces
	throttle throttle.Throttle
	// extstart bounds how often one caller may start an external IdP or passwordless sign-in
	extstart throttle.Throttle
	// registrations bounds how many accounts one caller may register
	registrations throttle.Throttle
	events        event.Sink // nil = no audit events

	providers      provider.Registry
	providerClaims ClaimMapper               // app-wide external claim mapper (nil = driver default)
	identities     provider.IdentityStore    // nil = app-managed linking via ExternalUserProvider only
	relink         provider.RelinkAuthorizer // nil = refuse moves
	// State of external IdP redirects
	extstate cache.Instance[externalState]
	// Cache of the IdP id_token per session for federated-logout id_token_hint
	fedIDTokens cache.Instance[string]

	apiKeys apikey.Store // nil = API keys disabled

	consents consent.Store // nil = third-party clients refused
	// consentRequests holds the authorization requests waiting for the user's consent
	consentRequests cache.Instance[consentState]

	authenticators authn.Registry
	authnStore     authn.Store // nil = no enrolled passwordless credentials
	// authnenrolls holds the credential enrollments in progress, keyed by their state
	authnenrolls cache.Instance[authnEnrollment]
	// authnstate holds the passwordless sign-ins in progress, keyed by flow ID
	authnstate cache.Instance[authnState]
	// authnsends bounds the sign-in messages sent to one address
	authnsends throttle.Throttle
	background *deliveryTask

	mfaStore   mfa.Store // nil = MFA disabled
	mfaMethods mfa.Registry
	// pending holds the step state of pending sessions, keyed by session ID
	pending cache.Instance[pendingState]
	// activity marks, per instance, sessions whose JWT activity was recorded within a step
	activity cache.Instance[bool]
	// enrollments holds in-progress MFA enrollment state, keyed by user ID and method
	enrollments cache.Instance[mfaEnrollment]
	// challenges counts issued MFA and reset challenges per pending flow and method
	challenges cache.Counter
	// resets holds the reset requests in progress; nil unless users is a PasswordResetter
	resets reset.Store
	// resetMethods resolves the ways a user may prove ownership for a reset
	resetMethods reset.Registry
	// passwords accepts or rejects every new password before it reaches users
	passwords contract.PasswordPolicy
	// steps are the login steps evaluated after the built-in ones
	steps []LoginStep
	// contacts are the contact verification steps
	contacts []*contactStep
	// verifications holds the open contact verification requests
	verifications contact.Store
	// deliveries bounds the verification messages one account has sent to a contact address
	deliveries throttle.Throttle
	// sends bounds the verification messages one user has sent on a channel
	sends throttle.Throttle
	// addresses canonicalizes contact addresses
	addresses AddressNormalizer
	// stepUp decides the authentication sensitive actions need
	stepUp StepUpPolicy
	// reauths holds the re-authentications in progress, keyed by session ID
	reauths cache.Instance[reauthState]

	// Cookie provides session cookie attribute helpers.
	Cookie CookieCtx
	// Issuer provides OIDC issuer resolution helpers.
	Issuer IssuerCtx
	// Transaction provides multi-write transaction helpers.
	Transaction TransactionCtx
}

// Option configures an Auth instance at construction.
type Option func(*Auth)

// JTIStore replaces the default cache-backed CacheStore with a custom jti.Store.
func JTIStore(store jti.Store) Option {
	return func(a *Auth) { a.jti = store }
}

// KeyProvider replaces the default ConfigKeyProvider with a custom.
func KeyProvider(p token.KeyProvider) Option {
	return func(a *Auth) { a.keys = p }
}

// CodeStore replaces the default cache-backed authorization-code store with a custom.
func CodeStore(store code.Store) Option {
	return func(a *Auth) { a.codes = store }
}

// Throttle replaces the default ThrottleConfig-driven brute-force guard with a custom.
func Throttle(t throttle.Throttle) Option {
	return func(a *Auth) { a.throttle = t }
}

// Events replaces the default audit event sink. The default writes each event as a
// structured log record via the request logger.
func Events(sink event.Sink) Option {
	return func(a *Auth) { a.events = sink }
}

// Transactor to allow to run multi-write handler sequences so they can be made atomic.
func Transactor(t TxRunner) Option {
	return func(a *Auth) { a.Transaction.tx = t }
}

// ProviderRegistry replaces the default Configuration.Providers-backed external provider
// registry with a custom.
func ProviderRegistry(r provider.Registry) Option {
	return func(a *Auth) { a.providers = r }
}

// ClaimMapping registers a single app-wide claim mapper consulted for every external provider
// that has no per-provider override.
func ClaimMapping(m ClaimMapper) Option {
	return func(a *Auth) { a.providerClaims = m }
}

// IdentityStore enables library-owned account linking of external identities.
func IdentityStore(s provider.IdentityStore) Option {
	return func(a *Auth) { a.identities = s }
}

// RelinkPolicy permits moving an already-linked external identity to another user under the
// authorizer's rules. Without it, conflicts are refused.
func RelinkPolicy(p provider.RelinkAuthorizer) Option {
	return func(a *Auth) { a.relink = p }
}

// AuthenticatorRegistry adds a registry consulted before the one over
// Configuration.Authenticators, which stays available for the names r does not know.
func AuthenticatorRegistry(r authn.Registry) Option {
	return func(a *Auth) { a.authenticators = r }
}

// AuthenticatorStore enables passwordless credentials enrolled beforehand, such as passkeys.
// Without it no credential endpoint is mounted and drivers open without a store.
func AuthenticatorStore(s authn.Store) Option {
	return func(a *Auth) { a.authnStore = s }
}

// MFAStore enables MFA. Without it no MFA endpoint is mounted, a client whose MFAPolicy is
// required refuses every login and optional is inert.
func MFAStore(s mfa.Store) Option {
	return func(a *Auth) { a.mfaStore = s }
}

// APIKeyStore enables API keys. Without it no /apikeys endpoint is mounted and API key tokens
// are refused.
func APIKeyStore(s apikey.Store) Option {
	return func(a *Auth) { a.apiKeys = s }
}

// ConsentStore enables third-party clients. Without it New refuses a registry that lists one.
func ConsentStore(s consent.Store) Option {
	return func(a *Auth) { a.consents = s }
}

// MFARegistry replaces the default Configuration.MFAMethods-backed method registry with a
// custom.
func MFARegistry(r mfa.Registry) Option {
	return func(a *Auth) { a.mfaMethods = r }
}

// PasswordResetStore replaces the default cache-backed store of reset requests with a custom.
func PasswordResetStore(s reset.Store) Option {
	return func(a *Auth) { a.resets = s }
}

// PasswordResetRegistry replaces the default Configuration.PasswordResetMethods-backed method
// registry with a custom, e.g. reset.Methods for methods built in code.
func PasswordResetRegistry(r reset.Registry) Option {
	return func(a *Auth) { a.resetMethods = r }
}

// ContactVerificationStore replaces the default cache-backed store of contact verification
// requests with a custom.
func ContactVerificationStore(s contact.Store) Option {
	return func(a *Auth) { a.verifications = s }
}

// PasswordPolicy replaces the default Configuration.Password-driven policy with a custom.
func PasswordPolicy(p contract.PasswordPolicy) Option {
	return func(a *Auth) { a.passwords = p }
}

// CookieScopeToBasePath makes the default session cookie Path resolve to the app's base path.
func CookieScopeToBasePath() Option {
	return func(a *Auth) {
		a.Cookie.scopeToBasePath = true
	}
}

// New creates an Auth instance.
func New(app *core.App, config *Configuration, users UserProvider, sessions session.Store, clients client.Registry, opts ...Option) (*Auth, error) {
	if app == nil {
		return nil, errors.New("app is required")
	}

	if config == nil {
		return nil, errors.New("configuration is required")
	}

	if users == nil {
		return nil, errors.New("user provider is required")
	}

	if sessions == nil {
		return nil, errors.New("session store is required")
	}

	if clients == nil {
		return nil, errors.New("client registry is required")
	}

	// Changing, resetting or registering a password needs passwords to sign in with.
	if _, ok := users.(PasswordAuthenticator); !ok {
		switch users.(type) {
		case PasswordChanger, PasswordResetter, Registerer:
			return nil, errors.New("password change, reset and registration require a user provider implementing PasswordAuthenticator")
		}
	}

	// Set defaults if not set
	setDefaults(config)

	if err := config.Validate(validation.New()); err != nil {
		return nil, fmt.Errorf(" invalid configuration: %w", err)
	}

	a := &Auth{
		app:      app,
		config:   config,
		users:    users,
		sessions: sessions,
		clients:  clients,
		codec:    token.NewCodec(config),
	}

	a.Cookie.config = config
	a.Cookie.app = app
	a.Issuer.config = config

	for _, opt := range opts {
		opt(a)
	}

	if a.addresses == nil {
		a.addresses = DefaultAddressNormalizer
	}

	if a.jti == nil {
		store, err := jti.NewCacheStore(app.Cache())
		if err != nil {
			return nil, fmt.Errorf("failed to create JTI store: %w", err)
		}

		a.jti = store
	}

	if a.keys == nil && config.Keys != nil {
		keys, err := token.NewConfigKeyProvider(config.Keys)
		if err != nil {
			return nil, fmt.Errorf("failed to create key provider: %w", err)
		}

		a.keys = keys
	}

	if l, ok := clients.(client.Lister); ok {
		registered, _, err := l.ListClients(context.Background(), nil)
		if err != nil {
			// The registry may not be reachable yet; GET /authorize checks each client again.
			a.Log(a.app.BackgroundContext()).Warn("failed to check the registered clients", zap.Error(err))
		}

		for _, cl := range registered {
			if err := a.checkThirdParty(cl); err != nil {
				return nil, err
			}
		}
	}

	if a.consents != nil {
		requests, err := cache.Create[consentState](app.Cache(), "auth:consent", cache.SensitiveKeys())
		if err != nil {
			return nil, fmt.Errorf("failed to create consent request store: %w", err)
		}

		a.consentRequests = requests
	}

	if a.codes == nil {
		store, err := code.NewCacheStore(app.Cache(), config.AccessTokenTTL)
		if err != nil {
			return nil, fmt.Errorf("failed to create authorization code store: %w", err)
		}

		a.codes = store
	}

	denied, err := jti.NewCacheDenyList(app.Cache(), "auth:jwt:denied")
	if err != nil {
		return nil, fmt.Errorf("failed to create JWT deny-list: %w", err)
	}

	a.denied = denied

	assertions, err := jti.NewCacheDenyList(app.Cache(), "auth:assertion:seen")
	if err != nil {
		return nil, fmt.Errorf("failed to create assertion replay list: %w", err)
	}

	a.assertions = assertions

	proofs, err := jti.NewCacheDenyList(app.Cache(), "auth:dpop:seen")
	if err != nil {
		return nil, fmt.Errorf("failed to create DPoP proof replay list: %w", err)
	}

	a.proofs = proofs

	nonceKey := sha256.Sum256([]byte("dpop-nonce:" + config.Secret))
	a.nonces = dpop.Nonces{Key: nonceKey[:], Window: config.DPoPNonceWindow}

	if a.throttle == nil {
		t, err := throttle.New(app.Cache(), &config.Throttle)
		if err != nil {
			return nil, fmt.Errorf("failed to create throttle: %w", err)
		}

		a.throttle = t
	}

	extstart, err := throttle.NewLimit(app.Cache(), "auth:extstart", config.Throttle.ExternalStartMax, config.Throttle.Window)
	if err != nil {
		return nil, fmt.Errorf("failed to create external start throttle: %w", err)
	}

	a.extstart = extstart

	registrations, err := throttle.NewLimit(app.Cache(), "auth:register", config.Throttle.RegistrationMax, config.Throttle.Window)
	if err != nil {
		return nil, fmt.Errorf("failed to create registration throttle: %w", err)
	}

	a.registrations = registrations

	if a.events == nil {
		a.events = &logEventSink{auth: a}
	}

	if a.passwords == nil {
		a.passwords = NewPasswordPolicy(&config.Password)
	}

	if a.providers == nil {
		a.providers = provider.NewConfigRegistry(config)
	}

	if _, ok := users.(ExternalUserProvider); !ok && a.identities == nil && len(config.Providers) > 0 {
		return nil, errors.New("external providers require a user provider implementing ExternalUserProvider or an identity store")
	}

	// Best-effort check for provider misconfiguration surfaces early
	if p, ok := a.providers.(provider.Prewarmer); ok {
		if err := p.Prewarm(context.Background()); err != nil {
			a.Log(a.app.BackgroundContext()).Warn("failed to pre-warm external providers", zap.Error(err))
		}
	}

	extstate, err := cache.Create[externalState](app.Cache(), "auth:extstate", cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create external state store: %w", err)
	}

	a.extstate = extstate

	fedIDTokens, err := cache.Create[string](app.Cache(), "auth:fedidt", cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create federated id_token store: %w", err)
	}

	a.fedIDTokens = fedIDTokens

	configured := authn.NewConfigRegistry(config, a.authnStore)

	if a.authenticators == nil {
		a.authenticators = configured
	} else {
		a.authenticators = authn.Registries(a.authenticators, configured)
	}

	// An authenticator without enrolled credentials proves claims that only an ExternalUserProvider can resolve.
	if _, ok := users.(ExternalUserProvider); !ok {
		names, err := a.authenticators.Names(context.Background())
		if err != nil {
			return nil, fmt.Errorf("failed to list passwordless authenticators: %w", err)
		}

		for _, name := range names {
			// One that fails to open is of an unknown kind, so it is held to the rule too.
			authenticator, _, _ := a.authenticators.Get(context.Background(), name)
			if _, ok := authenticator.(authn.Enroller); !ok {
				return nil, fmt.Errorf("passwordless authenticator %q requires a user provider implementing ExternalUserProvider", name)
			}
		}
	}

	if a.authnStore != nil {
		authnenrolls, err := cache.Create[authnEnrollment](app.Cache(), "auth:authn:enroll", cache.SensitiveKeys())
		if err != nil {
			return nil, fmt.Errorf("failed to create credential enrollment store: %w", err)
		}

		a.authnenrolls = authnenrolls
	}

	// Best-effort check for authenticator misconfiguration surfaces early
	if p, ok := a.authenticators.(authn.Prewarmer); ok {
		if err := p.Prewarm(context.Background()); err != nil {
			a.Log(a.app.BackgroundContext()).Warn("failed to pre-warm passwordless authenticators", zap.Error(err))
		}
	}

	authnstate, err := cache.Create[authnState](app.Cache(), "auth:authnstate", cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create authenticator state store: %w", err)
	}

	a.authnstate = authnstate

	authnsends, err := throttle.NewLimit(app.Cache(), "auth:authnsend", config.Throttle.AuthenticatorSendMax, config.Throttle.Window)
	if err != nil {
		return nil, fmt.Errorf("failed to create authenticator send throttle: %w", err)
	}

	a.authnsends = authnsends

	a.background = newDeliveryTask(config.DeliveryShutdownTimeout)
	if err := app.AddTask(a.background); err != nil {
		return nil, fmt.Errorf("failed to start delivery task: %w", err)
	}

	pending, err := cache.Create[pendingState](app.Cache(), "auth:pending", cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create pending step store: %w", err)
	}

	a.pending = pending

	activity, err := cache.Create[bool](app.Cache(), "auth:activity", cache.MemoryCache, cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create session activity cache: %w", err)
	}

	a.activity = activity

	if _, ok := users.(PasswordResetter); ok {
		if a.resets == nil {
			resets, err := reset.NewCacheStore(app.Cache())
			if err != nil {
				return nil, fmt.Errorf("failed to create password reset store: %w", err)
			}

			a.resets = resets
		}

		if a.resetMethods == nil {
			a.resetMethods = reset.NewConfigRegistry(config)
		}

		names, err := a.resetMethods.Names(context.Background())
		if err != nil {
			return nil, fmt.Errorf("failed to list password reset methods: %w", err)
		}

		if len(names) == 0 {
			return nil, errors.New("a PasswordResetter user provider requires at least one password reset method")
		}
	}

	if a.mfaStore != nil {
		if a.mfaMethods == nil {
			a.mfaMethods = mfa.NewConfigRegistry(config, a.mfaStore)

			// The registry leaves out an entry that fails to open, which would drop its users' factor.
			for _, m := range config.MFAMethods {
				if _, err := a.mfaMethods.Get(context.Background(), cmp.Or(m.Name, m.Driver)); err != nil {
					return nil, fmt.Errorf("failed to open MFA method: %w", err)
				}
			}
		}

		names, err := a.mfaMethods.Names(context.Background())
		if err != nil {
			return nil, fmt.Errorf("failed to list MFA methods: %w", err)
		}

		if slices.Contains(names, reauthPassword) {
			return nil, fmt.Errorf("mfa method name %q is reserved for password re-authentication", reauthPassword)
		}

		enrollments, err := cache.Create[mfaEnrollment](app.Cache(), "auth:mfa:enroll")
		if err != nil {
			return nil, fmt.Errorf("failed to create MFA enrollment store: %w", err)
		}

		a.enrollments = enrollments
	}

	if len(a.contacts) > 0 {
		if _, ok := users.(ContactVerifier); !ok {
			return nil, errors.New("contact verification requires a user provider implementing ContactVerifier")
		}

		deliveries, err := throttle.NewLimit(app.Cache(), "auth:contactdelivery", config.Throttle.ContactDeliveryMax, config.Throttle.Window)
		if err != nil {
			return nil, fmt.Errorf("failed to create contact delivery throttle: %w", err)
		}

		a.deliveries = deliveries

		sends, err := throttle.NewLimit(app.Cache(), "auth:contactsend", config.Throttle.ContactSendMax, config.ContactVerificationTTL)
		if err != nil {
			return nil, fmt.Errorf("failed to create contact send throttle: %w", err)
		}

		a.sends = sends

		if a.verifications == nil {
			verifications, err := contact.NewCacheStore(app.Cache())
			if err != nil {
				return nil, fmt.Errorf("failed to create contact verification store: %w", err)
			}

			a.verifications = verifications
		}
	}

	if a.StepUpEnabled() {
		reauths, err := cache.Create[reauthState](app.Cache(), "auth:reauth", cache.SensitiveKeys())
		if err != nil {
			return nil, fmt.Errorf("failed to create re-authentication store: %w", err)
		}

		a.reauths = reauths
	}

	steps := a.LoginSteps()
	seen := make(map[string]struct{}, len(steps))

	for _, step := range steps {
		name := step.Name()
		if name == "" {
			return nil, errors.New("login step name is required")
		}

		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("duplicate login step %q", name)
		}

		seen[name] = struct{}{}
	}

	challenges, err := cache.CreateCounter(app.Cache(), "auth:challenge", cache.SensitiveKeys())
	if err != nil {
		return nil, fmt.Errorf("failed to create challenge counter: %w", err)
	}

	a.challenges = challenges

	return a, nil
}

// checkThirdParty reports what a third-party client lacks to be served.
func (a *Auth) checkThirdParty(cl *client.Client) error {
	switch {
	// Only the code flow involves a user.
	case !cl.ThirdParty() || !cl.GrantTypeAllowed(client.GrantTypeAuthorizationCode):
		return nil
	case a.consents == nil:
		return fmt.Errorf("client %q of trust level %q requires a consent store", cl.ID, cl.TrustLevel)
	case a.config.ConsentURI == "":
		return fmt.Errorf("client %q of trust level %q requires a consent page", cl.ID, cl.TrustLevel)
	case cl.AccessTokenType != client.AccessTokenTypeJWT:
		return fmt.Errorf("client %q of trust level %q requires JWT access tokens", cl.ID, cl.TrustLevel)
	case a.keys == nil:
		return fmt.Errorf("client %q of trust level %q requires a key provider", cl.ID, cl.TrustLevel)
	default:
		return nil
	}
}

// Users returns the configured user provider.
func (a *Auth) Users() UserProvider {
	return a.users
}

// Sessions returns the configured session store.
func (a *Auth) Sessions() session.Store {
	return a.sessions
}

// Clients returns the configured client registry.
func (a *Auth) Clients() client.Registry {
	return a.clients
}

// JTI returns the configured JTI allowlist store.
func (a *Auth) JTI() jti.Store {
	return a.jti
}

// Keys returns the configured key provider, or nil in introspect-only mode.
func (a *Auth) Keys() token.KeyProvider {
	return a.keys
}

// Codes returns the configured authorization-code store.
func (a *Auth) Codes() code.Store {
	return a.codes
}

// Providers returns the configured external provider registry.
func (a *Auth) Providers() provider.Registry {
	return a.providers
}

// Identities returns the configured external identity link store, or nil when account linking
// is app-managed.
func (a *Auth) Identities() provider.IdentityStore {
	return a.identities
}

// Authn returns the configured passwordless credential store, or nil when none is configured.
func (a *Auth) Authn() authn.Store {
	return a.authnStore
}

// MFA returns the configured MFA enrollment store, or nil when MFA is disabled.
func (a *Auth) MFA() mfa.Store {
	return a.mfaStore
}

// APIKeys returns the configured API key store, or nil when API keys are disabled.
func (a *Auth) APIKeys() apikey.Store {
	return a.apiKeys
}

// Consent returns the configured consent store, or nil when third-party clients are not enabled.
func (a *Auth) Consent() consent.Store {
	return a.consents
}

// PasswordResets returns the configured store of reset requests, or nil when the user provider
// is not a PasswordResetter.
func (a *Auth) PasswordResets() reset.Store {
	return a.resets
}

// PasswordResetMethods returns the configured reset method registry, or nil when the user
// provider is not a PasswordResetter.
func (a *Auth) PasswordResetMethods() reset.Registry {
	return a.resetMethods
}

// ContactVerifications returns the configured store of contact verification requests.
func (a *Auth) ContactVerifications() contact.Store {
	if len(a.contacts) == 0 {
		return nil
	}

	return a.verifications
}

// PasswordPolicy returns the configured password policy.
func (a *Auth) PasswordPolicy() contract.PasswordPolicy {
	return a.passwords
}

// MFAMethods returns the configured MFA method registry, or nil when MFA is disabled.
func (a *Auth) MFAMethods() mfa.Registry {
	return a.mfaMethods
}

// Events returns the configured audit event sink.
func (a *Auth) Events() event.Sink {
	return a.events
}

// Emit stamps e with the current time and, when ctx carries a request, fills its unset IP,
// request ID, user agent and trace context, then sends it to the audit event sink. Events that
// record a stored change go through RunAudited instead.
func (a *Auth) Emit(ctx context.Context, e event.Event) {
	if a.events == nil {
		return
	}

	a.stamp(ctx, &e)
	a.events.Emit(ctx, e)
}

// auditScopeKey carries the pending events of the enclosing RunAudited unit.
type auditScopeKey struct{}

// auditScope collects the events of a RunAudited unit for a sink without EmitTx.
type auditScope struct {
	events []event.Event
}

// RunAudited runs fn as one unit of work and emits the events it returns with it: to an
// event.TxSink inside the transaction before commit, failing the unit on its error, otherwise
// to the sink once the outermost RunAudited unit commits.
func (a *Auth) RunAudited(ctx context.Context, fn func(ctx context.Context) ([]event.Event, error)) error {
	txSink, _ := a.events.(event.TxSink)
	outer, nested := ctx.Value(auditScopeKey{}).(*auditScope)
	scope := &auditScope{}

	if err := a.Transaction.Run(ctx, func(ctx context.Context) error {
		// A retried unit starts over.
		scope.events = nil

		events, err := fn(context.WithValue(ctx, auditScopeKey{}, scope))
		if err != nil {
			return err
		}

		for i := range events {
			a.stamp(ctx, &events[i])
		}

		if txSink != nil {
			if len(events) == 0 {
				return nil
			}

			return txSink.EmitTx(ctx, events)
		}

		scope.events = append(scope.events, events...)

		return nil
	}); err != nil {
		return err
	}

	switch {
	case txSink != nil || a.events == nil:
	case nested:
		outer.events = append(outer.events, scope.events...)
	default:
		for _, e := range scope.events {
			a.events.Emit(ctx, e)
		}
	}

	return nil
}

// stamp sets e's time and fills its unset request fields from the request in ctx.
func (a *Auth) stamp(ctx context.Context, e *event.Event) {
	// Request strings view the reused request buffer, which a buffering sink would outlive.
	*e = e.Clone()
	e.At = time.Now()

	if actx := azugo.RequestContext(ctx); actx != nil {
		if ip := actx.IP(); e.IP == "" && ip != nil {
			e.IP = ip.String()
		}

		e.RequestID = cmp.Or(e.RequestID, actx.ID())
		e.UserAgent = cmp.Or(e.UserAgent, strings.Clone(actx.UserAgent()))
		e.TraceID = cmp.Or(e.TraceID, actx.TraceID())
		e.SpanID = cmp.Or(e.SpanID, actx.SpanID())
	}
}

// Config returns the auth Configuration.
func (a *Auth) Config() *Configuration {
	return a.config
}

// Log returns the "auth" logger, request-scoped when ctx carries a request.
func (a *Auth) Log(ctx context.Context) *zap.Logger {
	log := a.app.Log()
	if actx := azugo.RequestContext(ctx); actx != nil {
		log = actx.Log()
	}

	return log.Named("auth")
}

func setDefaults(cfg *Configuration) {
	if cfg.CookieName == "" {
		cfg.CookieName = "session"
	}

	if cfg.AccessTokenTTL == 0 {
		cfg.AccessTokenTTL = 20 * time.Minute
	}

	if cfg.PendingTTL == 0 {
		cfg.PendingTTL = 30 * time.Minute
	}

	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = 8 * time.Hour
	}

	if cfg.DPoPProofWindow <= 0 {
		cfg.DPoPProofWindow = time.Minute
	}

	if cfg.DPoPNonceWindow <= 0 {
		cfg.DPoPNonceWindow = time.Minute
	}

	if cfg.CodeTTL == 0 {
		cfg.CodeTTL = 60 * time.Second
	}

	if cfg.ExternalStateTTL == 0 {
		cfg.ExternalStateTTL = 15 * time.Minute
	}

	if cfg.DeliveryShutdownTimeout == 0 {
		cfg.DeliveryShutdownTimeout = 10 * time.Second
	}

	if cfg.AuthenticatorStateTTL == 0 {
		cfg.AuthenticatorStateTTL = 15 * time.Minute
	}

	if cfg.AuthenticatorCredentialMax == 0 {
		cfg.AuthenticatorCredentialMax = 20
	}

	if cfg.PasswordResetTTL == 0 {
		cfg.PasswordResetTTL = time.Hour
	}

	if cfg.ContactVerificationTTL == 0 {
		cfg.ContactVerificationTTL = 24 * time.Hour
	}

	if cfg.Password.MinLength == 0 {
		cfg.Password.MinLength = 8
	}

	if cfg.Password.MaxLength == 0 {
		cfg.Password.MaxLength = 128
	}

	if cfg.Throttle.MaxAttempts == 0 {
		cfg.Throttle.MaxAttempts = 5
	}

	if cfg.Throttle.Window == 0 {
		cfg.Throttle.Window = 15 * time.Minute
	}

	if cfg.Throttle.LockoutTTL == 0 {
		cfg.Throttle.LockoutTTL = 15 * time.Minute
	}

	if cfg.Throttle.MFAResendCooldown == 0 {
		cfg.Throttle.MFAResendCooldown = 60 * time.Second
	}

	if cfg.Throttle.MFAMaxResends == 0 {
		cfg.Throttle.MFAMaxResends = 3
	}

	if cfg.Throttle.ExternalStartMax == 0 {
		cfg.Throttle.ExternalStartMax = 300
	}

	if cfg.Throttle.RegistrationMax == 0 {
		cfg.Throttle.RegistrationMax = 20
	}

	if cfg.Throttle.AuthenticatorSendMax == 0 {
		cfg.Throttle.AuthenticatorSendMax = 5
	}

	if cfg.Throttle.ContactDeliveryMax == 0 {
		cfg.Throttle.ContactDeliveryMax = 5
	}

	if cfg.Throttle.ContactSendMax == 0 {
		cfg.Throttle.ContactSendMax = 10
	}
}
