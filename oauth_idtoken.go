//go:build !ios_extension && !sidecar_http

// The ID token a sign-in's exchange returns (DESIGN-COMPUTE §25.5's ID token row; OIDC Core 1.0 section 3.1.3.7;
// R-CONN-2; CONN-M13-05). It is taken from the token endpoint over TLS, which stands in for its signature (step 6),
// so its signature is not judged; every other check is:
//
//	iss    exactly the definition's issuer or one of the spellings it lists (Google's bare host), or the template
//	       filled with the token's tid where the issuer names a tenant (Microsoft's), tid a tenant's id and nothing
//	       a path could carry
//	aud    the client id, and no other audience (step 3)
//	azp    the client id, where present (steps 4 and 5)
//	exp    ahead of the device's clock
//	iat    within IdTokenIssuedSkew of the device's clock, either way
//	nonce  the flow's, compared in constant time (step 11); none at all for a device-code sign-in (RFC 8628), which
//	       sends no authorization request to carry one (a plan's, plan_signin_grok.go)
//	sub    present, plain text within the settings' string bound: with iss, the connection's identity (OIDC Core
//	       section 5.7), which adding a feature, Use on this device and connecting again hold the new sign-in to
//
// The claims are read from the payload's JSON, strictly enough for these checks: one object, aud a string or a list
// of strings, exp and iat numbers. A token that does not read is refused, naming what failed and never a value.
// Safe for concurrent use: a parsed token is read, never changed.

package sidecar

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What every ID token refusal wraps.
var ErrConnectIdToken = errors.New("connect: the ID token does not hold to the sign-in")

// A tenant id a template takes: letters, digits and hyphens, as Entra's GUIDs are, so a filled template names no
// other path.
var connectTenantIdPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z-]*$`)

// An ID token's claims, as read.
type ConnectIdToken struct {
	Iss   string
	Sub   string
	Aud   []string
	Azp   string
	Nonce string
	// Microsoft's tenant, empty for none.
	Tid string
	// Unix seconds.
	Exp int64
	Iat int64
	// Every claim as written, for the account's claim.
	claims map[string]json.RawMessage
}

// A refusal naming the check that failed.
func connectIdTokenRefusal(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConnectIdToken, fmt.Sprintf(format, args...))
}

// The claims raw carries, a compact JWS of three base64url parts, at most maxByteCount long: its payload read, its
// signature not (see the file header).
func ParseConnectIdToken(raw string, maxByteCount int) (*ConnectIdToken, error) {
	if raw == "" || maxByteCount < len(raw) {
		return nil, connectIdTokenRefusal("no ID token, or one past %d bytes", maxByteCount)
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, connectIdTokenRefusal("not a compact JWS of three parts")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, connectIdTokenRefusal("a payload that is not base64url")
	}
	claims := map[string]json.RawMessage{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, connectIdTokenRefusal("a payload that is not one JSON object")
	}
	token := &ConnectIdToken{claims: claims}
	text := func(name string, into *string) error {
		value, ok := claims[name]
		if !ok {
			return nil
		}
		if err := json.Unmarshal(value, into); err != nil {
			return connectIdTokenRefusal("%s that is not a string", name)
		}
		return nil
	}
	number := func(name string, into *int64) error {
		value, ok := claims[name]
		if !ok {
			return nil
		}
		var read float64
		if err := json.Unmarshal(value, &read); err != nil || math.IsNaN(read) || math.IsInf(read, 0) ||
			read < 0 || math.MaxInt64 < read {
			return connectIdTokenRefusal("%s that is not a time", name)
		}
		*into = int64(read)
		return nil
	}
	for _, field := range []struct {
		name string
		into *string
	}{
		{name: "iss", into: &token.Iss},
		{name: "sub", into: &token.Sub},
		{name: "azp", into: &token.Azp},
		{name: "nonce", into: &token.Nonce},
		{name: "tid", into: &token.Tid},
	} {
		if err := text(field.name, field.into); err != nil {
			return nil, err
		}
	}
	if err := number("exp", &token.Exp); err != nil {
		return nil, err
	}
	if err := number("iat", &token.Iat); err != nil {
		return nil, err
	}
	if audience, ok := claims["aud"]; ok {
		one := ""
		if json.Unmarshal(audience, &one) == nil {
			token.Aud = []string{one}
		} else if err := json.Unmarshal(audience, &token.Aud); err != nil {
			return nil, connectIdTokenRefusal("aud that is neither a string nor a list of strings")
		}
	}
	return token, nil
}

// The string claim name, empty where the token holds none or one that is not a string: the account's claim the
// definition names (email, preferred_username, sub).
func (self *ConnectIdToken) Claim(name string) string {
	value, ok := self.claims[name]
	if !ok {
		return ""
	}
	text := ""
	if err := json.Unmarshal(value, &text); err != nil {
		return ""
	}
	return text
}

// What a sign-in expects of its ID token.
type ConnectIdTokenExpect struct {
	// The definition's issuer, and the other spellings it lists (iss_also).
	Issuer  string
	IssAlso []string
	// The definition's iss_template, where the issuer names a tenant; empty otherwise.
	IssTemplate string
	ClientId    string
	// The flow's nonce.
	Nonce string
	// A device-code sign-in (RFC 8628) sends no authorization request to carry a nonce, its tokens coming to the device
	// straight from the token endpoint over TLS: no nonce is expected, and a token that carries one is refused.
	NonceAbsent bool
	// The device's clock now.
	Now time.Time
	// IdTokenIssuedSkew.
	IssuedSkew time.Duration
	// The settings' string bound, for sub and tid.
	StringMaxByteCount int
}

// Holds the token to expect (see the file header); the refusal names the check, never a value.
func (self *ConnectIdToken) Check(expect *ConnectIdTokenExpect) error {
	if expect == nil || expect.ClientId == "" || (expect.Nonce == "") != expect.NonceAbsent {
		return connectIdTokenRefusal("nothing to check it against")
	}
	issuerMatches := self.Iss != "" && (self.Iss == expect.Issuer || slices.Contains(expect.IssAlso, self.Iss))
	if !issuerMatches && expect.IssTemplate != "" {
		if self.Tid == "" || expect.StringMaxByteCount < len(self.Tid) || !connectTenantIdPattern.MatchString(self.Tid) {
			return connectIdTokenRefusal("a tenant's issuer without a tenant id the template takes")
		}
		issuerMatches = self.Iss == strings.Replace(expect.IssTemplate, serviceTenantPlaceholder, self.Tid, 1)
	}
	if !issuerMatches {
		return connectIdTokenRefusal("iss is not the issuer")
	}
	if len(self.Aud) != 1 || self.Aud[0] != expect.ClientId {
		return connectIdTokenRefusal("aud is not the client alone")
	}
	if _, present := self.claims["azp"]; present && self.Azp != expect.ClientId {
		return connectIdTokenRefusal("azp is not the client")
	}
	now := expect.Now.Unix()
	if self.Exp == 0 || self.Exp <= now {
		return connectIdTokenRefusal("exp is not ahead")
	}
	skew := int64(expect.IssuedSkew / time.Second)
	if self.Iat == 0 || self.Iat < now-skew || now+skew < self.Iat {
		return connectIdTokenRefusal("iat is not within %s of now", expect.IssuedSkew)
	}
	if expect.NonceAbsent {
		if _, present := self.claims["nonce"]; present {
			return connectIdTokenRefusal("a nonce where the sign-in sent none")
		}
	} else if subtle.ConstantTimeCompare([]byte(self.Nonce), []byte(expect.Nonce)) != 1 {
		return connectIdTokenRefusal("nonce is not the flow's")
	}
	if self.Sub == "" || !connectionTextValid(self.Sub, expect.StringMaxByteCount) {
		return connectIdTokenRefusal("no sub, or one that is not plain text within %d bytes", expect.StringMaxByteCount)
	}
	return nil
}
