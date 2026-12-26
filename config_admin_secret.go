//go:build !ios_extension

// A secret that a Team command needs and nobody is shown (DESIGN §7.8, owner decision 1451): an IdP's client secret with
// `ur admin idp add`. A command's body rides in the authorization URL and shows on the consent page, so it carries only a
// commitment to the secret:
//
//	commitment  HMAC-SHA-256 of the secret under a salt of 32 random bytes, in lowercase hex. The salt stays with ur until
//	            the person agreed, so the commitment tells nothing of the secret, not even a guess of it
//	sent        after the consent, in the request's AdminCommandSecretHeader, which nothing logs: the salt, then the
//	            secret, in unpadded base64url. The body stays the one that the person agreed to, whose digest the token names
//	taken       only where the commitment is the consented body's, in constant time
//
// This package logs neither, and an error names neither.

package sidecar

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

const (
	// The header an agreed command's secret goes in.
	AdminCommandSecretHeader = "X-UR-Command-Secret"
	// The salt's random bytes.
	AdminCommandSecretSaltByteCount = 32
	// The longest secret, whose header stays within a proxy's bound for one.
	AdminCommandSecretMaxByteCount = 2 * 1024
)

// A secret that is empty, too long or does not parse. It never holds what it refuses.
var ErrAdminCommandSecretInvalid = errors.New("the command's secret is empty, too long or malformed")

// A command's secret and the salt of its commitment. It prints as nothing of either.
type AdminCommandSecret struct {
	salt   []byte
	secret []byte
}

// The secret under a new salt. It keeps its own copy.
func NewAdminCommandSecret(random io.Reader, secret []byte) (*AdminCommandSecret, error) {
	if len(secret) == 0 || AdminCommandSecretMaxByteCount < len(secret) {
		return nil, ErrAdminCommandSecretInvalid
	}
	salt := make([]byte, AdminCommandSecretSaltByteCount)
	if _, err := io.ReadFull(random, salt); err != nil {
		return nil, err
	}
	return &AdminCommandSecret{salt: salt, secret: append([]byte{}, secret...)}, nil
}

// The secret of a request's header.
func ParseAdminCommandSecret(header string) (*AdminCommandSecret, error) {
	if base64.RawURLEncoding.EncodedLen(AdminCommandSecretSaltByteCount+AdminCommandSecretMaxByteCount) < len(header) {
		return nil, ErrAdminCommandSecretInvalid
	}
	sent, err := base64.RawURLEncoding.Strict().DecodeString(header)
	if err != nil || len(sent) <= AdminCommandSecretSaltByteCount {
		clear(sent)
		return nil, ErrAdminCommandSecretInvalid
	}
	return &AdminCommandSecret{salt: sent[:AdminCommandSecretSaltByteCount], secret: sent[AdminCommandSecretSaltByteCount:]}, nil
}

// What the command's body carries in the secret's place.
func (self *AdminCommandSecret) Commitment() string {
	mac := hmac.New(sha256.New, self.salt)
	mac.Write(self.secret)
	return hex.EncodeToString(mac.Sum(nil))
}

// Whether commitment is this secret's.
func (self *AdminCommandSecret) Matches(commitment string) bool {
	return subtle.ConstantTimeCompare([]byte(self.Commitment()), []byte(commitment)) == 1
}

// The header's value, which goes to api alone, once the person agreed.
func (self *AdminCommandSecret) Header() string {
	return base64.RawURLEncoding.EncodeToString(append(append([]byte{}, self.salt...), self.secret...))
}

// The secret.
func (self *AdminCommandSecret) Secret() []byte {
	return self.secret
}

// Zeroes both.
func (self *AdminCommandSecret) Erase() {
	clear(self.salt)
	clear(self.secret)
}

// Never the secret nor its salt.
func (self *AdminCommandSecret) String() string {
	return "AdminCommandSecret{}"
}

// As String, for %#v.
func (self *AdminCommandSecret) GoString() string {
	return self.String()
}

// Whether text has a commitment's form.
func IsAdminCommandSecretCommitment(text string) bool {
	if len(text) != hex.EncodedLen(sha256.Size) {
		return false
	}
	for _, c := range []byte(text) {
		if (c < '0' || '9' < c) && (c < 'a' || 'f' < c) {
			return false
		}
	}
	return true
}
