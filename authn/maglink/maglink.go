// Package maglink is the email magic-link authenticator: a single-use link mailed to the address
// the user gives signs them in when followed.
package maglink

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/mail"
	"net/url"

	"azugo.io/auth/authn"
	"azugo.io/auth/contract"
)

// AMR is the amr value a magic-link sign-in records.
const AMR = "magic_link"

// Message is one sign-in link to deliver.
type Message struct {
	// Address is the email address the user gave.
	Address string
	// URL is the library endpoint that completes the sign-in in the browser that asked for it.
	URL string
	// State and Token are the URL's parameters, for an application page that completes the
	// sign-in itself through POST /authn/{method}/finish.
	State string
	Token string
	// Origin is the request that asked for the link.
	Origin contract.DeliveryOrigin
}

// Mailer sends sign-in links.
type Mailer interface {
	// Send mails msg; it may skip an address it does not serve, e.g. one without an account.
	Send(ctx context.Context, msg Message) error
}

// Authenticator signs users in with a link mailed to their address.
type Authenticator struct {
	mailer Mailer
}

// New returns a magic-link Authenticator delivering through mailer.
func New(mailer Mailer) *Authenticator {
	if mailer == nil {
		panic("maglink: mailer is required")
	}

	return &Authenticator{mailer: mailer}
}

// Begin opens a link for the address in flow.Hint; the caller learns nothing about the address.
func (a *Authenticator) Begin(_ context.Context, flow *authn.Flow) (authn.Challenge, error) {
	addr, err := mail.ParseAddress(flow.Hint)
	if err != nil || addr.Name != "" || addr.Address != flow.Hint {
		return authn.Challenge{}, authn.ErrInvalidHint
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return authn.Challenge{}, err
	}

	token := base64.RawURLEncoding.EncodeToString(b)
	address := addr.Address

	q := url.Values{"state": {flow.ID}, "token": {token}}

	return authn.Challenge{
		State: map[string]any{"address": address, "hash": hashToken(flow.ID, token)},
		Delivery: &delivery{mailer: a.mailer, msg: Message{
			Address: address,
			URL:     flow.FinishURL + "?" + q.Encode(),
			State:   flow.ID,
			Token:   token,
		}},
	}, nil
}

// Finish checks the token against the link Begin opened.
func (a *Authenticator) Finish(_ context.Context, flow *authn.Flow, state, response map[string]any) (authn.Identity, error) {
	token, _ := response["token"].(string)
	hash, _ := state["hash"].(string)
	address, _ := state["address"].(string)

	if token == "" || hash == "" || address == "" || subtle.ConstantTimeCompare([]byte(hashToken(flow.ID, token)), []byte(hash)) != 1 {
		return authn.Identity{}, authn.ErrVerificationFailed
	}

	return authn.Identity{Claims: map[string]any{"sub": address, "email": address, "email_verified": true}}, nil
}

// Interaction implements authn.Interactor.
func (a *Authenticator) Interaction() string {
	return authn.InteractionLink
}

// HintChannel implements authn.Addresser.
func (a *Authenticator) HintChannel() string {
	return contract.ChannelEmail
}

// AMR implements authn.Referencer.
func (a *Authenticator) AMR() []string {
	return []string{AMR}
}

// delivery mails a link.
type delivery struct {
	mailer Mailer
	msg    Message
}

func (d *delivery) Send(ctx context.Context, origin contract.DeliveryOrigin) error {
	msg := d.msg
	msg.Origin = origin

	return d.mailer.Send(ctx, msg)
}

func hashToken(flowID, token string) string {
	sum := sha256.Sum256([]byte(flowID + "\x00" + token))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}
