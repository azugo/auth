# Azugo Auth

[![status-badge](https://ci.azugo.io/api/badges/azugo/auth/status.svg)](https://ci.azugo.io/azugo/auth)

> [!WARNING]
> This library is currently **EXPERIMENTAL** and breaking changes are expected!

Azugo framework authentication toolkit - OAuth 2.0 / OpenID Connect building blocks with PASETO
v4.local tokens.

## Features

* PASETO v4.local access tokens, session cookies and API keys with zero-downtime secret rotation,
  self-service for users or issued by the system for an object such as deployment 12345 with the
  actions allowed on it (`IssueSubjectAPIKey`; the handler then sees a `ctx.User()` with no ID
  and the RFC 9396 `authorization_details` read by `auth.AuthorizationDetails`, which
  `middleware.RequireAction` and, for a type with a single implicit action, `middleware.RequireSubject`
  check against a route parameter).
* Pluggable user provider, session store, client registry and JTI allowlist.
* Cache-backed session and JTI stores out of the box.
* Self-service account management: registration per client policy, forced and self-service
  password change, a password policy, and password reset over pluggable methods (mailed link,
  texted code, out-of-band approval, or your own), each offered only when the account can use it.
  `GET /session` answers `status` (and `step`) for a pending session too, e.g.
  `pending_password_change`, so a reloaded SPA can resume the flow; check `status`, as a 200 no
  longer means signed in. `a.PendingSession(ctx, tok)` is the same lookup for your own endpoint; it
  grants no access, so accept a non-active session only to report its state or finish its step.
* Login steps: application gates (`auth.LoginSteps(...)`) that hold a session at `pending_step`
  until resolved through `POST /steps/{name}` - tenant/role selection, first-party consent, a
  versioned usage agreement - with `POST /session/switch` to change the selection later; a switch
  that requires a step again takes effect only once the step is resolved, and the session stays
  on its previous selection meanwhile. The selection lives in `Session.Context` and reaches the
  `id_token` and `/userinfo` of the session's own client; another client receives only the keys
  its registration lists in `ContextClaims`.
* User contacts are per channel and may be several per channel (`UserInfo.Contacts`: address,
  verified and primary flags for `email`, `phone` or any channel of your own); only verified
  addresses are used for communication. `/userinfo` releases the preferred `email` /
  `phone_number` (verified primary first) with their `_verified` flags under the `email` /
  `phone` scopes.
* Passwordless sign-in (`authn` package): an authenticator proves the user's identity without a
  password or an IdP redirect. `POST /authn/{method}/begin` (`client_id`, `hint`, `return_to`,
  `acr_values`) answers `{"state", "interaction", "data"}` and binds the sign-in to the browser
  with a cookie; `POST /authn/{method}/finish` (`state`, `response`) or, for a link method,
  `GET /authn/{method}/finish?state=...&token=...` completes it in that same browser only and
  starts the session through the normal login path (MFA, ACR, login steps, response mode). The
  GET link is a browser navigation, so it always answers with the session cookie and a redirect
  to `return_to` (or the step page), never tokens, whatever the client's response mode; a
  JSON-mode SPA picks the session up from the cookie. A confidential JSON-mode client never gets
  tokens from a passwordless or external sign-in, only the session cookie, and refreshing that
  cookie into tokens (`POST /authorize`) needs its client credentials. Each flow is single use. The method name goes in `Client.AllowedAuthMethods` and
  `ACRLevelConfig.AuthMethods` like a provider name, and its amr is recorded on the session.
  The email magic link is built in code with your mailer:
  `auth.AuthenticatorRegistry(authn.Authenticators(map[string]authn.Authenticator{"email": maglink.New(mailer)}))`.
  Authenticators from the `authenticators` configuration stay available next to it; a name the
  code registry knows wins.
  It sends a link to the address given, whether or not an account has it, so the response
  reveals nothing; your `maglink.Mailer` may skip addresses it does not serve. The verified
  address reaches `auth.ExternalUserProvider.FindExternalUser` as a verified email contact; an
  unknown one is created through `CreateExternalUser` only when the client's
  `RegistrationPolicy` is `require_login` or `sign_in` (either signs the new account in),
  charged to the registration cap. `CreateExternalUser` returns `auth.ErrUserAlreadyExists`
  when a concurrent sign-in created the account first; the library then finds it instead.
  Configured drivers (`authenticators` entries) resolve per request like external providers;
  `auth.New` opens them once to log a misconfiguration at startup, and refuses to start when
  an authenticator that proves claims, configured or registered in code, has no
  `ExternalUserProvider`. One that signs in with enrolled credentials (`authn.Enroller`, e.g.
  a passkey) needs none.
  Begin and finish refuse POSTs from pages of another origin; an SPA on another origin (such
  as a sibling subdomain) is allowed with `routes.TrustedOrigins{"https://app.example.com"}`,
  which also admits it to the session-cookie routes (MFA, steps). For a cross-site origin set
  `AUTH_SAME_SITE=none`, which the binding cookie then keeps.
* Contacts from an external IdP reach `auth.ExternalUserProvider.FindExternalUser` (and
  `CreateExternalUser` when no account exists) unverified. Like passwordless sign-in, an external
  login creates an account only when the client's `RegistrationPolicy` is `require_login` or
  `sign_in`, charged to the registration cap; otherwise an unknown identity gets 403;
  the IdP's `email_verified` / `phone_number_verified` stay in `UserInfo.Claims` for the app to
  decide on, or set `trust_verified_contacts` on a provider to keep its flags.
* Opt-in contact verification per channel (`auth.ContactVerification(auth.ChannelEmail, method)`,
  likewise `auth.ChannelPhone` or your own, with an `auth.ContactVerifier` user provider): a
  channel with addresses but none verified holds the login at the built-in `verify_<channel>`
  step ahead of MFA (one verified address is enough), a delivered link can be confirmed at
  `POST /account/contact/verify`, and a registration giving an address on a verified channel
  answers `202` uniformly so only the address owner learns whether the account already existed.
  The `202` carries `{"request", "interaction"}`: a delivered code is presented with that
  `request` at `POST /account/contact/verify` without logging in (a repeated registration gets a
  decoy that answers alike).
  Registration carries `contacts` per channel. On such a channel only a verified address is
  taken: several accounts may hold it unverified, and the first to prove it keeps it
  (`ContactVerifier.VerifyContact` drops it from the others).
  Every address the library receives is canonicalized before it reaches the user provider or
  any throttle key: trimmed, emails lowercased, phone numbers stripped of spaces and separators
  (`auth.DefaultAddressNormalizer`). Replace it with `auth.AddressNormalization(...)`, e.g. to
  add a country code, and use `a.NormalizeAddress(channel, address)` for your own lookups.
* Contact management for a signed-in user: `GET /account/contacts`, `POST /account/contacts`
  (a new address joins the account only after its proof), and with an `auth.ContactManager` user
  provider `POST /account/contacts/primary` and `POST /account/contacts/remove`.
* Passkeys and other enrolled credentials: `auth.AuthenticatorStore(store)` (an `authn.Store`)
  lets a signed-in user enroll credentials and sign in with them. Import
  `azugo.io/auth/authn/passkey` and add an `authenticators` entry with driver `passkey` and the
  config keys `rp_id` (your domain), `origins` (comma-separated page origins), optional
  `rp_name` and `user_verification` (`required` by default). `POST /authn/{method}/enroll`
  answers `{"state", "data"}` with the WebAuthn creation options in `data.publicKey`;
  `POST /authn/{method}/enroll/finish` (`state`, `label`, `response`) stores the credential.
  Sign-in is the usual begin and finish with no `hint`: the passkey names its own account, so
  nothing reveals whether an account exists. `GET /authn/credentials` (`?method=`) lists the
  caller's credentials, `PATCH /authn/{method}/credentials/{id}` (`label`) renames one and
  `DELETE` removes it together with the other sessions it started; it needs a session store
  that can list (`session.Lister`) and is not mounted without one. A user may hold up to
  `AUTH_AUTHENTICATOR_CREDENTIAL_MAX` credentials, and a credential ID belongs to one account.
  Enrolling asks for step-up as `authn.enroll` (by default like enrolling MFA), removing as
  `authn.revoke`. A password change or reset leaves enrolled credentials in place; send
  `revoke_credentials` with it (`RevokeCredentials` on the request) to remove them all, e.g.
  when the account may have been taken over; on a session store that cannot list, the
  credentials go but their sessions stay. A passkey sign-in records the method name as its amr; with
  `user_verification` `required` the device checked a PIN or biometric, so the name can be
  listed in `ACRLevelConfig.MFASatisfiedByAMR`. These routes are the `routes.AuthnGroup`.
* `GET /methods?client_id=...`: the sign-in methods the client permits right now, for a login
  page that renders its own buttons: `{"password": true, "providers": [...],
  "authenticators": [...]}`, each entry with `name`, `type`, `display.label` / `display.icon`
  (the `label` and `icon` config keys of the entry, the name by default), the absolute
  `start_url` or `begin_url` and, for an authenticator, its `interaction` (`link`, `challenge`
  or `webauthn`). `a.LoginMethods(ctx, clientID)` is the same in code.
* Client trust: `Client.TrustLevel` is first-party by default, `trusted` for a server-side client
  you operate, `third_party` for one you do not control. A third-party client cannot sign users in
  itself or register them (no password, passwordless or external sign-in, no `/methods`), and
  sessions it had before being marked so stop refreshing and its users' API keys stop working. Such a
  session cannot read or change the account through this library or be used at `GET /authorize`, only
  sign out and revoke sessions and API keys. It gets users only through `GET /authorize`, with their consent.
  Third-party clients need `auth.ConsentStore(store)` (a `consent.Store`; `consent.NewMemoryStore()`
  for development), `AUTH_CONSENT_URI`, `AccessTokenType` `jwt` and signing keys. `auth.New` refuses to start otherwise
  when the client registry implements `client.Lister`; `GET /authorize` answers `server_error` for
  such a client in any case. None of this is asked of a client without the `authorization_code` grant.
* Consent page: when no remembered consent covers a third-party client's request, `GET /authorize`
  redirects the signed-in browser to `AUTH_CONSENT_URI` with `?consent=<handle>`.
  `GET /authorize/consent?consent=<handle>` answers what the client asks for: `client_id`,
  `client_name`, `redirect_uri`, `scopes` (each with the `claims` it releases) and
  `context_claims` (every session context value the client may receive, set or not; a longer
  `Client.ContextClaims` asks again). `POST /authorize/consent` takes `consent`, `approve`, `scopes` (all or some of
  them) and `remember`, and answers `{"redirect_to"}`, back to the client with a code or
  `access_denied`; a plain HTML form (`scope` fields, `approve=true`, `remember=true`) is
  redirected. Without `remember` the approval counts once. A handle works once, only for the
  session it was issued to and for `AUTH_PENDING_TTL`; `openid` is always part of an approval.
  Your page should refuse to be framed. A client on another site needs `AUTH_SAME_SITE=lax`, or
  the browser arrives without its session cookie. The client's JWT access token names
  the consent (`consent_id`), so `GET /userinfo`, `POST /introspect` and `middleware.Auth` refuse it
  once the consent is revoked or narrowed; an approval without `remember` cannot be revoked and ends
  with the token. A custom `consent.Store` and `code.Store` must keep every field, and
  `consent.Store.Grant` must refuse a stale `Version` with `consent.ErrConflict`. Its `sub` is still the user ID, the same for every client.
* `prompt` at `GET /authorize`: `none` answers `login_required` to the client instead of a login
  page and needs `Client.AllowNoPrompt`; `login` and `select_account` need a login completed, or a
  re-authentication made, within the last minute, so returning to the same URL after the login succeeds;
  `consent` asks a third-party client's user again and changes nothing for a client that needs no
  consent; `none` answers `consent_required` when consent is missing. `request` and `request_uri` are
  refused as unsupported.
* WebAuthn as a second factor: import `azugo.io/auth/mfa/webauthn` and add an `mfa_methods` entry
  with driver `webauthn` and the config keys `rp_id`, `origins`, optional `rp_name` and
  `user_verification` (`discouraged` by default). Enrollment answers creation options and a pending
  login request options in `data.publicKey`; the browser's answer is the `response`. Its
  interaction hint is `webauthn`, and its amr values are the method name and `mfa`.
  `auth.New` refuses to start when an `mfa_methods` entry does not open, and a login fails rather
  than skip an enrolled factor whose entry broke later. A factor whose entry was removed no longer
  counts, so its users can enroll another; a custom driver that needs an entry returns `mfa.ErrNotConfigured` without one.
* `GET /account/security`: the signed-in user's credentials in one call - whether a password is
  set (`auth.PasswordHolder` user provider), MFA enrollments, linked identities and passwordless
  credentials, each section present only when configured. Until the session has passed MFA, enrollments show only their
  method (`a.OwnAccountSecurity(ctx, tok)` is the same in code).
* Step-up for sensitive actions, decided by the app (`auth.StepUp(policy)`): per action a maximum
  login age, minimum ACR and/or required methods (e.g. only a second factor, only the password,
  or nothing). The library asks about each of its own sensitive actions (contacts, password
  change, MFA enroll/revoke, identity unlink, session revoke/switch, profile update); the app
  guards its own with `a.RequireStepUp(ctx, token, "account.delete")` or
  `middleware.RequireStepUp(a, "account.delete")`. By default, adding or revoking a factor and
  adding, removing or making primary a contact need a second factor within 5 minutes on an
  account that had a factor before the session, and any authentication within 5 minutes
  otherwise (revoking a factor enrolled through the session needs nothing); return
  `auth.NoStepUp` from the policy to relax any of them. A session that falls short gets `401 insufficient_user_authentication`
  (RFC 9470) and re-authenticates in place at `POST /session/reauth` + `/session/reauth/verify`
  with the password (`auth.PasswordAuthenticator`), or an MFA factor or passkey enrolled before the
  session was created - no new login, other tokens keep working. An authenticator completed by a link is never offered. Only methods that can reach
  the required level are offered; a factor that reaches it only with the password answers
  `"password": true` and takes both in one `/session/reauth/verify`. A passkey counts as a second
  factor only when an ACR level lists its name in `MFASatisfiedByAMR`, and one failed attempt
  spends its challenge. Removing a passkey or an MFA factor also ends the other sessions it
  re-authenticated, so a custom session store must keep `Session.ReauthCredentials` and
  `Session.ReauthEnrollmentIDs`. Its `Update` must refuse a revoked session with `session.ErrNotFound`.

## Usage

```go
	a, err := auth.New(app, cfg, users, sessions, clients)
	if err != nil {
		panic(err)
	}
```

Where `app` is a `*core.App`, `cfg` is an `*auth.Configuration`, `users` implements `auth.UserProvider` (just `GetUser`; add `auth.PasswordAuthenticator` for local passwords - without it there is no password login, change, reset or registration), `sessions` a `session.Store` and
`clients` a `client.Registry`. A `private_key_jwt` client must address its assertion to the
issuer identifier (`aud`).

`auth.Auth` is a transport-free service that takes a request struct and return a result
+ directive struct, with no HTTP dependency. Two optional layers sit on top:

* `azugo.io/auth/routes` - azugo HTTP adapters. `routes.Bind(router, prefix, a)` mounts every group `a`'s
  configuration supports; pass one or more `routes.Group` values (or `routes.OIDC()`) to restrict it.
  For a `Handler` built with `routes.New(a, ...)` and mounted manually at custom paths, pass
  `routes.MountPrefix` and/or `routes.TokenEndpoint`/`UserinfoEndpoint`/`JWKSEndpoint` so the
  discovery document still reports correct URLs.
* `azugo.io/auth/middleware` - `middleware.Auth(a, ...)` resolves `ctx.User()` from the
  `Authorization` header (and, with `middleware.Cookie()`, the session cookie) and answers a
  credential failing its DPoP binding with the RFC 9449 `WWW-Authenticate: DPoP` challenge. It
  treats a user's token held by a third-party client as anonymous, unless
  `middleware.Audience(...)` names the client or `middleware.ThirdPartyClients()` allows them all,
  and answers a server error when the client registry fails;
  such routes must check the token's scope, and the admin API never accepts one.
  `middleware.Introspection` cannot tell these clients apart, so name the accepted ones there;
  `middleware.DPoP(a)` does just the latter for handlers that read the token themselves through
  `a.ReadSessionToken(ctx)`, which extracts the credential without checking its binding
  (`routes.Bind` mounts it; a `Handler` mounted manually needs it in front; an app that also
  mounts `middleware.Auth` with `Use` calls `routes.Bind` first, since `Use` wraps only the routes
  registered after it and two verifiers would see the single-use proof twice); a resource
  server serving specific clients should pass `middleware.Audience(...)` so tokens issued to
  other clients are not accepted (`middleware.IntrospectionAudience(...)` for
  `middleware.Introspection(a, ...)`, which checks DPoP proofs;
  `middleware.RequireAuth(...)` halts the chain for an anonymous request, optionally redirecting
  (`middleware.RedirectTo`, `middleware.ReturnTo`) instead of returning a JSON 401.
* Audit events (`auth.Events(sink)`, default: a structured log record) carry `RequestID`,
  `UserAgent`, `TraceID` and `SpanID` when emitted during a request; the trace context needs the
  `azugo.io/opentelemetry` middleware. `a.Emit(ctx, e)` sends your own events the same way.
  Change events are recorded with their change: a sink that also implements `event.TxSink` gets
  them inside the `Transactor` transaction (e.g. to write an outbox), and `a.RunAudited(ctx, fn)`
  does the same for your own changes; wrap your own transaction that calls auth services in it so
  a plain sink only gets their events once it commits. `event.NewBuffered(batchSink)` adds batching and retry for
  sink outages.
* `azugo.io/auth/admin` - optional operator surface for other users' accounts, sessions, MFA
  enrollments, passwordless credentials (`GET` / `DELETE /users/{id}/authn`,
  `DELETE /users/{id}/authn/{method}/{credentialID}`, actions `authn.list` and `authn.revoke`;
  a removed credential takes the sessions it started with it), linked identities, API keys and
  (read-only) clients. `admin.New(a)` builds it;
  `adm.As(admin.Actor{ID, IP})` returns an `Operator` whose changes emit audit events with
  `Detail["actor"]`, and whose failed changes emit `admin.failure` (`action`, `error`); pass
  `admin.AuditReads()` to `admin.New` to also emit `admin.read` for every read of another user's
  data. `admin.Bind(router, "/api/admin", adm, admin.Scope("admin"))` (exactly the bare `admin`
  scope; `admin:read` does not pass) mounts the
  HTTP endpoints behind `middleware.Auth`, `middleware.RequireAuth` and, per endpoint,
  `admin.Authorize(a, authz, action)` with its `admin.Action` (403 and an `admin.denied` event when
  the `admin.Authorizer` refuses; also usable in front of your own admin routes);
  `admin.Scopes{admin.ActionListUsers: "admin:read", admin.ActionDisableUser: "admin", ...}`
  requires a scope per action and denies the ones it does not list; an
  endpoint is mounted only when its store or `UserDirectory` / `UserStateDirectory` /
  `UserLocker` / `PasswordResetForcer` / `PasswordResetter` / `client.Lister` capability is present.
  `POST /users/{id}/password-reset` sends the user a reset link (`a.DeliverPasswordReset`; link
  methods only, the reset is never shown to the admin) and `GET /users/{id}/security` answers
  `a.AccountSecurity(ctx, userID)`: password state (with an `auth.PasswordHolder` user provider),
  MFA enrollments and linked identities. With an `auth.StepUp` policy, `admin.Authorize` also asks
  it about `"admin." + action` (e.g. `admin.users.disable`) and answers 401
  `insufficient_user_authentication` until the session meets the requirement; the client steps
  up through `POST /session/reauth` with that action. A client_credentials token has no sign-in
  to step up, so only the `Authorizer` decides for it. There is no default requirement for admin
  actions.

### Admin UI in a single-page app

* **Served from the auth server's origin** (recommended): bind with the session cookie,
  `admin.Bind(r, prefix, adm, authz, admin.SessionCookie())`. The SPA holds no token; the
  `HttpOnly` cookie from the normal login is the credential, and a change sent with it by a page of
  another origin, or one whose origin the browser does not prove, is refused
  (`middleware.CrossOriginCookie`, the same check the auth routes use). The cookie's path must cover the admin prefix: mount the admin API under
  the auth prefix (e.g. `/auth/admin`) or set `CookiePath`.
* **On another origin**: register the SPA as a public client (authorization code + PKCE, ideally
  DPoP-bound tokens) allowed the admin scope, and call the admin API with its access token; no
  `SessionCookie()`. Keep the client on opaque access tokens (the default) if it has to step up:
  `POST /session/reauth` takes the session cookie or an opaque token, so a JWT client meets an
  admin step-up requirement only with a fresh login.
* A step-up policy for the dangerous actions fits either, e.g. a fresh second factor for
  `admin.users.disable`, `admin.mfa.revoke` and `admin.users.password_reset`.

A handler of your own that calls the services verifies the DPoP binding once per request the same
way: `middleware.Auth` or `middleware.DPoP` in front and `a.ReadSessionToken(ctx)` inside, or no
middleware and a single `a.ReadAccessToken(ctx)` inside, answering its error with `ctx.Error`. The
token-consuming services (`IntrospectToken`, `UserInfoClaims`, `RequireStepUp`, ...) take the
token as given, so one read straight from the `Authorization` header skips the check; the issuing
ones (`Login`, `Refresh`, the grants, `Register`, `ResetPassword`) verify the proof passed as
`DPoP`, read with `a.ReadDPoPProof(ctx)`.

See `_examples/portal` for a complete server-side-rendered app wiring all of the above together.

## Environment variables

* `AUTH_SECRET` - PASETO local secret used to seal tokens (min. 32 bytes).
* `AUTH_SAME_SITE` - Session cookie `SameSite` policy: `strict`, `lax` or `none`. Default `strict`.
* `AUTH_COOKIE_NAME` - Session cookie name. Default `session`.
* `AUTH_COOKIE_PATH` - Session cookie path. Default: the auth mount prefix.
* `AUTH_LOGOUT_KEEPS_COOKIE` - Make logout clear the browser cookie only, leaving the session valid
  for a cookie shared across apps. Default `false`: logout revokes the session server-side.
* `AUTH_LOGOUT_POLICY` - What `GET /logout` must carry before it ends a session (OpenID Connect
  RP-Initiated Logout). Set one whenever `AUTH_SAME_SITE` is relaxed from `strict`, since a `lax`
  cookie rides a cross-site navigation and a bare link would otherwise log the user out.
  * unset - the session cookie alone is enough. Default.
  * `confirm` - an `id_token_hint` this server issued for the session, or the user confirming by
    posting back from a page of this origin (checked via the browser's `Sec-Fetch-Site` or
    `Origin` header, so a cross-site form cannot confirm even with `none`). Supply the
    confirmation page with `routes.LogoutConfirmation(handler)`.
  * `id_token_hint` - the hint is required and there is no confirmation path, so a relying party
    must identify the session it is ending.
* `AUTH_ACCESS_TOKEN_TTL` - Access token lifetime. Default `20m`.
* `AUTH_PENDING_TTL` - How long a login, or a session switch, may wait on its steps (MFA,
  contact verification, app steps), and the lifetime of its step token; also how long an
  authorization request waits for the user's consent. Default `30m`.
* `AUTH_SESSION_TTL` - Session lifetime. Default `8h`.
* `AUTH_SESSION_IDLE_TTL` - Ends an active session after this long without activity; must
  exceed `AUTH_ACCESS_TOKEN_TTL`. Default unset (no idle limit). Activity is a login, refresh,
  session switch or re-authentication, every request `middleware.Auth` accepts (opaque or JWT
  access token, session cookie), every `/introspect` of a session token, and
  `POST /session/activity`, which an SPA calls on user input that needs no backend call
  (throttled to about once a minute). The idle deadline is written at most once per tenth of
  the TTL, so a session may end up to that much early. A client that refreshes or polls on a
  timer keeps its session alive.
* `AUTH_CONSENT_URI` - Your page that asks the user to approve a third-party client, a local path
  (without the app's base path, which is added) or an absolute URL. Required with third-party clients.
* `AUTH_CODE_TTL` - Authorization-code lifetime. Default `60s`.
* `AUTH_EXTERNAL_STATE_TTL` - Time a user has to complete an external IdP round-trip, from redirect
  to callback. Default `15m`.
* `AUTH_AUTHENTICATOR_STATE_TTL` - Time a user has to complete a passwordless sign-in, e.g. to
  follow a mailed link. Default `15m`.
* `AUTH_AUTHENTICATOR_CREDENTIAL_MAX` - Passwordless credentials, such as passkeys, one user may
  enroll. Default `20`.
* `AUTH_DELIVERY_SHUTDOWN_TIMEOUT` - How long app shutdown waits for sign-in links, reset and
  verification messages still being sent before cancelling them. Default `10s`.
* `AUTH_PASSWORD_RESET_TTL` - Lifetime of a password-reset token. Default `1h`.
* `AUTH_CONTACT_VERIFICATION_TTL` - Lifetime of a contact verification request. Default `24h`.
* `AUTH_PASSWORD_MIN_LENGTH` / `AUTH_PASSWORD_MAX_LENGTH` - Length bounds of the default password
  policy, which also refuses a password containing the account's username, email or name.
  Defaults `8` / `128`. Replace the policy with the `auth.PasswordPolicy(...)` option.
* `AUTH_CLOCK_SKEW` - Leeway allowed on external `id_token` time claims, inherited by every
  provider that does not set `clock_skew` itself, and on the `max_age` of an authorization
  request. Default `1m`; keep it under `2m`, and use `0` to validate strictly.
* `AUTH_DPOP_PROOF_WINDOW` - How far a DPoP proof's `iat` may lie from the current time, past or
  future. Default `1m`; keep it under `2m`. A client with the nonce DPoP policy is bounded by
  `AUTH_DPOP_NONCE_WINDOW` (default `1m`) instead.
* `AUTH_DPOP_RESOURCE_NONCE` - Require a current server nonce in the proof presenting a DPoP-bound
  access token (RFC 9449 section 9): a proof without one gets `401 use_dpop_nonce`, and every
  response to a bound token carries the `DPoP-Nonce` to use next. Default `false`.
* `AUTH_BASE_URL` - Public base URL used to resolve the issuer and default cookie path. Optional;
  derived from the request otherwise (needed behind a proxy or on a split origin).
* `AUTH_ISSUER` - OIDC issuer identifier. Optional; derived from the request base URL when unset.
* `AUTH_THROTTLE_ENABLED` - Enable the brute-force lockout guard. Default `true`.
* `AUTH_THROTTLE_MAX_ATTEMPTS` - Attempts before lockout. Default `5`.
* `AUTH_THROTTLE_WINDOW` - Attempt-counting window. Default `15m`.
* `AUTH_THROTTLE_LOCKOUT_TTL` - How long a key stays blocked once it hits the limit. Default `15m`.
* `AUTH_THROTTLE_MFA_RESEND_COOLDOWN` - MFA code resend cooldown. Default `60s`.
* `AUTH_THROTTLE_MFA_MAX_RESENDS` - Maximum MFA code resends. Default `3`.
* `AUTH_THROTTLE_EXTERNAL_START_MAX` - External IdP round-trips and passwordless sign-ins one caller may start per
  `AUTH_THROTTLE_WINDOW`, bounding unauthenticated growth of the round-trip state cache. Default `300`; a negative value disables the cap.
* `AUTH_THROTTLE_AUTHENTICATOR_SEND_MAX` - Sign-in messages, such as magic links, sent to one
  address per `AUTH_THROTTLE_WINDOW`. Default `5`; a negative value disables the cap.
* `AUTH_THROTTLE_REGISTRATION_MAX` - Accounts one caller may register per `AUTH_THROTTLE_WINDOW`,
  created or rejected alike. Default `20`; a negative value disables the cap.
* `AUTH_THROTTLE_CONTACT_DELIVERY_MAX` - Verification messages one account has sent to a contact
  address per `AUTH_THROTTLE_WINDOW`. Default `5`; a negative value disables the cap.
* `AUTH_THROTTLE_CONTACT_SEND_MAX` - Verification messages one user may have sent on a channel
  per `AUTH_CONTACT_VERIFICATION_TTL`, whichever addresses they go to. Default `10`; a negative
  value disables the cap.
* `AUTH_KEYS_PRIMARY` (or `AUTH_KEYS_PRIMARY_FILE`) - PEM-encoded primary signing key (RSA or
  ECDSA private key). Enables JWT/JWKS signing; unset means introspect-only mode.
* `AUTH_KEYS_PRIMARY_ALGORITHM` - Primary key algorithm: `RS256`, `RS384`, `RS512`, `ES256`,
  `ES384` or `ES512`. Optional; defaults to the curve-mandated algorithm for an EC key, or
  `RS256` for RSA.
* `AUTH_KEYS_SECONDARY` (or `AUTH_KEYS_SECONDARY_FILE`) - One or more concatenated PEM-encoded
  public keys accepted for verification alongside the primary key (e.g. during key rotation).
