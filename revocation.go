package auth

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"time"

	"azugo.io/auth/client"
	"azugo.io/auth/event"
	"azugo.io/auth/session"
	"azugo.io/auth/token"

	"azugo.io/core/http"
	"go.uber.org/zap"
)

// pasetoPrefix identifies the opaque PASETO tokens this library issues; anything else
// presented at /revoke or /introspect is treated as a JWT.
const pasetoPrefix = "v4.local."

// RevokeTokenRequest carries an RFC 7009 revocation request. The token_type_hint parameter
// is ignored.
type RevokeTokenRequest struct {
	Credentials ClientCredentials
	Token       string
	BaseURL     string
	MountPath   string
	IP          string
}

// RevokeToken implements RFC 7009: a valid token belonging to the calling client is revoked.
func (a *Auth) RevokeToken(ctx context.Context, in RevokeTokenRequest) error {
	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return err
	}

	if in.Token == "" {
		return nil
	}

	if strings.HasPrefix(in.Token, pasetoPrefix) {
		claims, err := a.codec.DecodeAccess(in.Token)
		if err != nil {
			// invalid token does not produce error
			return nil //nolint:nilerr
		}

		live, err := a.live(ctx, claims)
		if err != nil {
			return NewOAuthErrorFrom(err)
		}

		if !live {
			return nil
		}

		sess, err := a.sessions.Get(ctx, claims.SessionID)

		switch {
		case errors.Is(err, session.ErrNotFound), err == nil && cmp.Or(claims.ClientID, sess.ClientID) != cl.ID:
			// unknown or foreign token does not produce error
			return nil
		case err != nil:
			return NewOAuthErrorFrom(err)
		}

		// An access token revokes only itself
		if claims.Type != token.TypeSessionCookie {
			if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
				if err := a.jti.Revoke(ctx, claims.TokenID); err != nil {
					return nil, err
				}

				return []event.Event{{Type: event.TypeTokenRevoked, UserID: sess.UserID, ClientID: cl.ID, IP: in.IP}}, nil
			}); err != nil {
				return NewOAuthErrorFrom(err)
			}

			return nil
		}

		if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
			if err := a.sessions.Revoke(ctx, sess.ID); err != nil && !errors.Is(err, session.ErrNotFound) {
				return nil, err
			}

			if err := a.jti.Revoke(ctx, claims.TokenID); err != nil {
				return nil, err
			}

			return []event.Event{{Type: event.TypeSessionRevoked, UserID: sess.UserID, ClientID: cl.ID, IP: in.IP}}, nil
		}); err != nil {
			return NewOAuthErrorFrom(err)
		}

		return nil
	}

	if a.keys == nil {
		return nil
	}

	set, err := a.keys.KeySet(ctx)
	if err != nil {
		return NewOAuthErrorFrom(err)
	}

	claims, err := token.VerifyAccessToken(set, in.Token)
	if err != nil || claims.ClientID != cl.ID {
		// invalid or foreign token does not produce error
		return nil //nolint:nilerr
	}

	if err := a.RunAudited(ctx, func(ctx context.Context) ([]event.Event, error) {
		if err := a.denied.Deny(ctx, claims.TokenID, time.Until(time.Unix(claims.ExpiresAt, 0))); err != nil {
			return nil, err
		}

		return []event.Event{{Type: event.TypeTokenRevoked, UserID: claims.Subject, ClientID: cl.ID, IP: in.IP}}, nil
	}); err != nil {
		return NewOAuthErrorFrom(err)
	}

	return nil
}

// IntrospectRequest carries an RFC 7662 introspection request. The token_type_hint parameter
// is ignored.
type IntrospectRequest struct {
	Credentials ClientCredentials
	Token       string
	BaseURL     string
	MountPath   string
}

// IntrospectionResponse is the RFC 7662 introspection response.
type IntrospectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Username  string `json:"username,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Subject   string `json:"sub,omitempty"`
	Audience  string `json:"aud,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	SessionID string `json:"sid,omitempty"`
	// Confirmation is the DPoP key binding of the token (RFC 9449 §6.2).
	Confirmation *token.Confirmation `json:"cnf,omitempty"`
}

// Introspect implements RFC 7662 for confidential clients: opaque PASETO tokens are validated
// through the in-process issuer path, JWT access tokens by signature + deny-list.
func (a *Auth) Introspect(ctx context.Context, in IntrospectRequest) (IntrospectionResponse, error) {
	cl, err := a.AuthenticateClient(ctx, in.Credentials, in.BaseURL, in.MountPath)
	if err != nil {
		return IntrospectionResponse{}, err
	}

	if !cl.Confidential() {
		return IntrospectionResponse{}, NewOAuthError(http.StatusUnauthorized, ErrCodeInvalidClient, "introspection requires a confidential client")
	}

	if strings.HasPrefix(in.Token, pasetoPrefix) {
		claims, err := a.codec.DecodeAccess(in.Token)
		if err != nil {
			// invalid token does not produce error
			return IntrospectionResponse{}, nil //nolint:nilerr
		}

		info, sess, err := a.IntrospectToken(ctx, in.Token)
		if err != nil {
			if oe, ok := errors.AsType[*OAuthError](err); ok && oe.Code == ErrCodeServerError {
				return IntrospectionResponse{}, err
			}

			return IntrospectionResponse{}, nil
		}

		// A resource server introspects on behalf of a request, so it is session activity.
		a.RecordActivity(ctx, sess)

		var jkt string
		if claims.Confirmation != nil {
			jkt = claims.Confirmation.JKT
		}

		return IntrospectionResponse{
			Active:       true,
			Scope:        cmp.Or(claims.Scope, sess.Scope),
			ClientID:     cmp.Or(claims.ClientID, sess.ClientID),
			Username:     info.Name,
			TokenType:    tokenType(jkt),
			Confirmation: confirmation(jkt),
			Subject:      sess.UserID,
			Audience:     cmp.Or(claims.ClientID, sess.ClientID),
			Issuer:       a.Issuer.URL(in.BaseURL, in.MountPath),
			ExpiresAt:    claims.ExpiresAt,
			IssuedAt:     claims.IssuedAt,
			SessionID:    sess.ID,
		}, nil
	}

	if a.keys == nil {
		return IntrospectionResponse{}, nil
	}

	set, err := a.keys.KeySet(ctx)
	if err != nil {
		return IntrospectionResponse{}, NewOAuthErrorFrom(err)
	}

	claims, err := token.VerifyAccessToken(set, in.Token)
	if err != nil {
		// invalid token does not produce error
		return IntrospectionResponse{}, nil //nolint:nilerr
	}

	denied, err := a.denied.Denied(ctx, claims.TokenID)
	if err != nil {
		return IntrospectionResponse{}, NewOAuthErrorFrom(err)
	}

	if denied {
		return IntrospectionResponse{}, nil
	}

	if claims.ConsentID != "" {
		ok, err := a.consentStands(ctx, claims.ClientID, claims.Subject, claims.Scope, claims.ConsentID)
		if err != nil {
			return IntrospectionResponse{}, NewOAuthErrorFrom(err)
		}

		if !ok {
			return IntrospectionResponse{}, nil
		}
	}

	return IntrospectionResponse{
		Active:       true,
		Scope:        claims.Scope,
		ClientID:     claims.ClientID,
		TokenType:    tokenType(claims.JKT),
		Subject:      claims.Subject,
		Audience:     claims.ClientID,
		Issuer:       claims.Issuer,
		ExpiresAt:    claims.ExpiresAt,
		IssuedAt:     claims.IssuedAt,
		Confirmation: confirmation(claims.JKT),
	}, nil
}

// ValidateJWTAccessToken verifies a signed JWT bearer token (signature, expiry, deny-list)
// and resolves its subject through the UserProvider, returning the user and the token's claims.
// A client_credentials token, whose subject is the client itself (RFC 9068 section 2.2), is not
// resolved to a user.
func (a *Auth) ValidateJWTAccessToken(ctx context.Context, tok string) (UserInfo, token.AccessTokenClaims, error) {
	claims, err := a.verifyJWTAccessToken(ctx, tok)
	if err != nil {
		return UserInfo{}, token.AccessTokenClaims{}, err
	}

	info := UserInfo{ID: claims.Subject}

	if claims.GrantType != client.GrantTypeClientCredentials {
		if info, err = a.users.GetUser(ctx, claims.Subject); err != nil {
			return UserInfo{}, token.AccessTokenClaims{}, NewOAuthErrorFrom(err)
		}
	}

	info.Scope = claims.Scope
	info.ACR = claims.ACR
	info.AMR = claims.AMR
	info.ClientID = claims.ClientID

	return info, claims, nil
}

// verifyJWTAccessToken checks a JWT access token's signature, expiry and deny-list entry.
func (a *Auth) verifyJWTAccessToken(ctx context.Context, tok string) (token.AccessTokenClaims, error) {
	if a.keys == nil {
		return token.AccessTokenClaims{}, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	set, err := a.keys.KeySet(ctx)
	if err != nil {
		return token.AccessTokenClaims{}, NewOAuthErrorFrom(err)
	}

	claims, err := token.VerifyAccessToken(set, tok)
	if err != nil {
		return token.AccessTokenClaims{}, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	if denied, err := a.denied.Denied(ctx, claims.TokenID); err != nil || denied {
		return token.AccessTokenClaims{}, NewOAuthErrorFrom(token.ErrInvalidToken)
	}

	if claims.ConsentID != "" {
		ok, err := a.consentStands(ctx, claims.ClientID, claims.Subject, claims.Scope, claims.ConsentID)
		if err != nil {
			a.Log(ctx).Error("failed to check the consent of a token", zap.Error(err))

			return token.AccessTokenClaims{}, NewOAuthErrorFrom(err)
		}

		if !ok {
			return token.AccessTokenClaims{}, NewOAuthErrorFrom(token.ErrInvalidToken)
		}
	}

	return claims, nil
}
