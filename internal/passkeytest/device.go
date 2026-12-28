// Package passkeytest is a software passkey for tests.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-quicktest/qt"
	"github.com/goccy/go-json"
)

// idLen is the length of a device's credential ID.
const idLen = 16

// RPID and Origin are the relying party the device answers for.
const (
	RPID   = "example.com"
	Origin = "https://example.com"
)

// Device is a software passkey holding one discoverable credential.
type Device struct {
	key *ecdsa.PrivateKey
	// ID is the credential ID.
	ID []byte
	// UserID is the user handle stored at creation.
	UserID []byte
	// Count is the signature counter of the last assertion.
	Count uint32
}

// NewDevice generates a passkey with a P-256 key.
func NewDevice(t *testing.T) *Device {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))

	id := make([]byte, idLen)
	_, err = rand.Read(id)
	qt.Assert(t, qt.IsNil(err))

	return &Device{key: key, ID: id}
}

// B64 encodes b the way WebAuthn JSON does.
func B64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// authData builds the authenticator data, with the attested credential when attest is set.
func (d *Device) authData(t *testing.T, attest bool) []byte {
	t.Helper()

	hash := sha256.Sum256([]byte(RPID))
	out := append([]byte{}, hash[:]...)

	// User present and verified.
	flags := byte(0x01 | 0x04)
	if attest {
		flags |= 0x40
	}

	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, d.Count)

	if !attest {
		return out
	}

	x := d.key.X.FillBytes(make([]byte, 32))
	y := d.key.Y.FillBytes(make([]byte, 32))

	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	qt.Assert(t, qt.IsNil(err))

	out = append(out, make([]byte, 16)...)
	out = binary.BigEndian.AppendUint16(out, idLen)
	out = append(out, d.ID...)

	return append(out, cose...)
}

func clientData(t *testing.T, typ string, options map[string]any, origin string) []byte {
	t.Helper()

	publicKey, _ := options["publicKey"].(map[string]any)
	challenge, _ := publicKey["challenge"].(string)
	qt.Assert(t, qt.Not(qt.Equals(challenge, "")))

	raw, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	qt.Assert(t, qt.IsNil(err))

	return raw
}

// Create answers creation options as navigator.credentials.create would on a page of origin.
func (d *Device) Create(t *testing.T, options map[string]any, origin string) map[string]any {
	t.Helper()

	publicKey, _ := options["publicKey"].(map[string]any)
	account, _ := publicKey["user"].(map[string]any)
	handle, _ := account["id"].(string)

	userID, err := base64.RawURLEncoding.DecodeString(handle)
	qt.Assert(t, qt.IsNil(err))

	d.UserID = userID

	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": d.authData(t, true)})
	qt.Assert(t, qt.IsNil(err))

	return map[string]any{
		"id":    B64(d.ID),
		"rawId": B64(d.ID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    B64(clientData(t, "webauthn.create", options, origin)),
			"attestationObject": B64(attestation),
		},
	}
}

// Get answers request options as navigator.credentials.get would on a page of origin.
func (d *Device) Get(t *testing.T, options map[string]any, origin string) map[string]any {
	t.Helper()

	d.Count++

	client := clientData(t, "webauthn.get", options, origin)
	data := d.authData(t, false)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), clientHash[:]...))

	sig, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	qt.Assert(t, qt.IsNil(err))

	return map[string]any{
		"id":    B64(d.ID),
		"rawId": B64(d.ID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    B64(client),
			"authenticatorData": B64(data),
			"signature":         B64(sig),
			"userHandle":        B64(d.UserID),
		},
	}
}
