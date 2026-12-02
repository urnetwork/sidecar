//go:build !ios_extension

// The TlsChargeGrant (§7.8, §13.7; owner decisions 812 and 813): api's JWS under the chg- key set naming a visitor
// who consented to pay for their own bytes on one published endpoint. The front keeps it in the visitor's session and
// sends it in a TlsChargeBind; tlsedge verifies it before it moves a connection's spends to the visitor's network. api
// mints and tlsedge verifies this one format, which lives here so the two cannot drift:
//
//   - the claims (TlsChargeGrantClaims), section 3 of the tls-signin plan, with visitor_pays as
//     tls-signin-plan-visitor-pays-at-tlsedge answers it: the endpoint's mode, stamped by api at consent and renewal;
//   - the key set, oauth-jwks-chg.json as warpctl's oauth keygen and promote write it, {issuer, keys}, every key a
//     P-256 ES256 key whose kid is chg- and its RFC 7638 thumbprint, as server/oauth's verifiers hold their own sets
//     (tls-signin-plan-chg-keys-at-tlsedge);
//   - ES256 with the signature as r‖s (RFC 7518 §3.4), checked before a claim is read;
//   - the visitor's address prefix, an IPv4 /32 or an IPv6 /64, which binds the grant to the address it was given
//     at, so a site cannot bind connections it opened itself (§13.7);
//   - and the {tcr_<grant_id>} mark a revocation sets until the grant's expiry (§2.8 tls-5).
//
// A grant names a visitor and their address prefix, which reach api and tlsedge alone (tls-5). Nothing here logs a
// grant, a claim or an address, and an error says what failed, never a value (I-7, I-13).

package sidecar

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"time"
)

var (
	// A grant that is not one: a size, encoding, header, signature or claim the format refuses, or a key the set
	// does not hold.
	ErrTlsChargeGrantRefused = errors.New("not a charge grant this key set verifies")
	// A grant whose signature and claims verify, at a time past its exp or before its iat.
	ErrTlsChargeGrantExpired = errors.New("the charge grant is not live at this time")
	// A key set document a verifier must not hold: no issuer, no key, or a key that is not a chg- ES256 key named
	// by its own thumbprint.
	ErrTlsChargeGrantKeysRefused = errors.New("not a chg- key set")
)

// The visitor_pays a grant carries: the endpoint's mode at consent (§13.7). off never reaches a grant, since api
// asks for accept_charge only under ask and required.
const (
	// A visitor's lease that is refused or runs out, or a revoked grant, returns the connection to the listening
	// network's lease.
	TlsChargeVisitorPaysAsk = "ask"
	// The same resets the connection with RST_QUOTA.
	TlsChargeVisitorPaysRequired = "required"
)

// Identifiers of the format: the JWS algorithm, the key set's kid prefix and curve.
const (
	tlsChargeGrantAlg       = "ES256"
	tlsChargeGrantKidPrefix = "chg-"
	tlsChargeGrantKeyType   = "EC"
	tlsChargeGrantCurve     = "P-256"
	// a P-256 coordinate's bytes, and so each half of r‖s
	tlsChargeGrantCoordinateByteCount = 32
)

// The format's limits, which api's minting and tlsedge's checks both read, from one default (QD-702).
type TlsChargeGrantSettings struct {
	// The most bytes an encoded grant takes, checked before anything is decoded. Default 2 KiB, the plan's
	// TlsFrontSettings.ChargeGrantMaxByteCount, which a front keeps in a session cookie.
	MaxByteCount int
	// The longest a grant may run from iat to exp: §7.8's 30 days, renewed at each sign-in.
	MaxLifetime time.Duration
	// How far iat may stand ahead of the verifier's clock, for api's clock running ahead of tlsedge's: 1 min, as the
	// front allows an ID token (TlsFrontSettings.IdTokenClockSkew). exp has no slack: past it the visitor's consent has
	// lapsed.
	IssuedAtSkew time.Duration
	// The most bytes the endpoint's host may take, RFC 1035's 253.
	HostMaxByteCount int
}

// The only source of the format's defaults.
func DefaultTlsChargeGrantSettings() *TlsChargeGrantSettings {
	return &TlsChargeGrantSettings{
		MaxByteCount:     2 * 1024,
		MaxLifetime:      30 * 24 * time.Hour,
		IssuedAtSkew:     1 * time.Minute,
		HostMaxByteCount: 253,
	}
}

// Whether these settings can check a grant: every bound positive, the skew not negative.
func (self *TlsChargeGrantSettings) Validate() error {
	if self == nil || self.MaxByteCount <= 0 || self.MaxLifetime <= 0 || self.IssuedAtSkew < 0 || self.HostMaxByteCount <= 0 {
		return errors.New("charge grant settings need positive bounds")
	}
	return nil
}

// A TlsChargeGrant's claims (§7.8; the tls-signin plan's section 3). Ids travel as their dashed text, times as JWT
// NumericDates in whole seconds.
type TlsChargeGrantClaims struct {
	// api's oauth issuer, which the key set's document names beside its keys.
	Issuer string `json:"iss"`
	// The grant's id: network_tls_charge_grant's grant_id and the {tcr_} mark's.
	GrantId Id `json:"jti"`
	// The visitor's user.
	UserId Id `json:"sub"`
	// The visitor's network, whose balance pays for a bound connection.
	NetworkId Id `json:"network_id"`
	// The client the visitor signed in from, nil where the sign-in held none (tls-signin-plan-client-claim).
	ClientId *Id `json:"ur_client_id,omitempty"`
	// The endpoint: its network, its host as the SNI names it, lowercase with no final dot, and its port.
	EndpointNetworkId Id     `json:"endpoint_network_id"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	// The visitor's /32 or /64 at consent, as CIDR text with the host bits clear.
	Prefix string `json:"prefix"`
	// TlsChargeVisitorPaysAsk or TlsChargeVisitorPaysRequired.
	VisitorPays string `json:"visitor_pays"`
	IssuedAt    int64  `json:"iat"`
	ExpireAt    int64  `json:"exp"`
}

// When the grant stops: its exp.
func (self *TlsChargeGrantClaims) ExpireTime() time.Time {
	return time.Unix(self.ExpireAt, 0)
}

// Whether a lease the visitor's network cannot pay ends the connection, rather than returning it to the listening
// network's lease.
func (self *TlsChargeGrantClaims) Required() bool {
	return self.VisitorPays == TlsChargeVisitorPaysRequired
}

// Whether host is a lowercase LDH name of two labels or more, with no final dot, within maxByteCount.
func tlsChargeGrantHostValid(host string, maxByteCount int) bool {
	if host == "" || maxByteCount < len(host) {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !isDnsLowerLdhLabel(label) {
			return false
		}
	}
	return true
}

// The claims' form, apart from their time: every id given, the endpoint and the prefix well formed, the mode one of
// the two, and a life within MaxLifetime.
func (self *TlsChargeGrantClaims) validate(settings *TlsChargeGrantSettings) error {
	zero := Id{}
	switch {
	case self.Issuer == "":
		return fmt.Errorf("%w: no iss", ErrTlsChargeGrantRefused)
	case self.GrantId == zero || self.UserId == zero || self.NetworkId == zero || self.EndpointNetworkId == zero:
		return fmt.Errorf("%w: an id is missing", ErrTlsChargeGrantRefused)
	case self.ClientId != nil && *self.ClientId == zero:
		return fmt.Errorf("%w: ur_client_id is empty", ErrTlsChargeGrantRefused)
	case !tlsChargeGrantHostValid(self.Host, settings.HostMaxByteCount):
		return fmt.Errorf("%w: host is not a lowercase name", ErrTlsChargeGrantRefused)
	case self.Port < 1 || 65535 < self.Port:
		return fmt.Errorf("%w: port is out of range", ErrTlsChargeGrantRefused)
	case !tlsChargeGrantPrefixValid(self.Prefix):
		return fmt.Errorf("%w: prefix is not a /32 or /64", ErrTlsChargeGrantRefused)
	case self.VisitorPays != TlsChargeVisitorPaysAsk && self.VisitorPays != TlsChargeVisitorPaysRequired:
		return fmt.Errorf("%w: visitor_pays is neither ask nor required", ErrTlsChargeGrantRefused)
	case self.IssuedAt <= 0 || self.ExpireAt <= self.IssuedAt:
		return fmt.Errorf("%w: iat and exp", ErrTlsChargeGrantRefused)
	case settings.MaxLifetime < time.Duration(self.ExpireAt-self.IssuedAt)*time.Second:
		return fmt.Errorf("%w: a life past the format's", ErrTlsChargeGrantRefused)
	}
	return nil
}

// Whether the grant is live at now: its exp still ahead, and its iat not further ahead than IssuedAtSkew. A grant
// that is not answers ErrTlsChargeGrantExpired.
func (self *TlsChargeGrantClaims) CheckTime(now time.Time, settings *TlsChargeGrantSettings) error {
	if settings == nil {
		settings = DefaultTlsChargeGrantSettings()
	}
	if !now.Before(self.ExpireTime()) || now.Add(settings.IssuedAtSkew).Before(time.Unix(self.IssuedAt, 0)) {
		return ErrTlsChargeGrantExpired
	}
	return nil
}

// The kid of a chg- key: the prefix and the key's RFC 7638 thumbprint, as server/oauth's SignerKid names a key, the
// members in the order RFC 7638 §3.2 fixes.
func TlsChargeGrantKid(publicKey *ecdsa.PublicKey) (string, error) {
	x, y, err := tlsChargeGrantCoordinates(publicKey)
	if err != nil {
		return "", err
	}
	canonical := `{"crv":"` + tlsChargeGrantCurve + `","kty":"` + tlsChargeGrantKeyType + `","x":"` + x + `","y":"` + y + `"}`
	thumbprint := sha256.Sum256([]byte(canonical))
	return tlsChargeGrantKidPrefix + base64.RawURLEncoding.EncodeToString(thumbprint[:]), nil
}

// A P-256 key's coordinates, each base64url of its 32 bytes, leading zeros kept as RFC 7518 §6.2.1.2 asks.
func tlsChargeGrantCoordinates(publicKey *ecdsa.PublicKey) (string, string, error) {
	if publicKey == nil || publicKey.Curve != elliptic.P256() {
		return "", "", fmt.Errorf("%w: not a P-256 key", ErrTlsChargeGrantKeysRefused)
	}
	point, err := publicKey.Bytes()
	if err != nil || len(point) != 1+2*tlsChargeGrantCoordinateByteCount {
		return "", "", fmt.Errorf("%w: not a P-256 point", ErrTlsChargeGrantKeysRefused)
	}
	x := point[1 : 1+tlsChargeGrantCoordinateByteCount]
	y := point[1+tlsChargeGrantCoordinateByteCount:]
	return base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y), nil
}

// api's chg- public keys and the issuer that signs with them. Immutable once built, so safe for concurrent use.
type TlsChargeGrantKeys struct {
	issuer  string
	kidKeys map[string]*ecdsa.PublicKey
}

// A key set of issuer's kidKeys. Each kid must be chg- and its key's thumbprint; any other refuses the whole set, so a
// mistaken mount verifies nothing rather than another set's tokens, as server/oauth's verifiers refuse theirs.
func NewTlsChargeGrantKeys(issuer string, kidKeys map[string]*ecdsa.PublicKey) (*TlsChargeGrantKeys, error) {
	if issuer == "" || strings.HasSuffix(issuer, "/") {
		return nil, fmt.Errorf("%w: no issuer", ErrTlsChargeGrantKeysRefused)
	}
	if len(kidKeys) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrTlsChargeGrantKeysRefused)
	}
	keys := &TlsChargeGrantKeys{issuer: issuer, kidKeys: map[string]*ecdsa.PublicKey{}}
	for kid, publicKey := range kidKeys {
		thumbprintKid, err := TlsChargeGrantKid(publicKey)
		if err != nil {
			return nil, err
		}
		if kid != thumbprintKid {
			return nil, fmt.Errorf("%w: a kid is not its key's chg- thumbprint", ErrTlsChargeGrantKeysRefused)
		}
		keys.kidKeys[kid] = publicKey
	}
	return keys, nil
}

// One key of the document, as server/oauth's Jwk.
type tlsChargeGrantJwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// The key set in oauth-jwks-chg.json, as warpctl writes it: {"issuer", "keys": [...]}, server/oauth's
// PublicJwksDocument. A key that is not an ES256 signing key on P-256 refuses the whole document.
func ParseTlsChargeGrantKeys(document []byte) (*TlsChargeGrantKeys, error) {
	parsed := struct {
		Issuer string               `json:"issuer"`
		Keys   []*tlsChargeGrantJwk `json:"keys"`
	}{}
	if err := json.Unmarshal(document, &parsed); err != nil {
		return nil, fmt.Errorf("%w: the document is not a key set", ErrTlsChargeGrantKeysRefused)
	}
	kidKeys := map[string]*ecdsa.PublicKey{}
	for _, jwk := range parsed.Keys {
		if jwk == nil || jwk.Kty != tlsChargeGrantKeyType || jwk.Crv != tlsChargeGrantCurve || jwk.Alg != tlsChargeGrantAlg ||
			(jwk.Use != "" && jwk.Use != "sig") {
			return nil, fmt.Errorf("%w: a key is not an ES256 signing key", ErrTlsChargeGrantKeysRefused)
		}
		x, xErr := base64.RawURLEncoding.Strict().DecodeString(jwk.X)
		y, yErr := base64.RawURLEncoding.Strict().DecodeString(jwk.Y)
		if xErr != nil || yErr != nil || len(x) != tlsChargeGrantCoordinateByteCount || len(y) != tlsChargeGrantCoordinateByteCount {
			return nil, fmt.Errorf("%w: a key's coordinates", ErrTlsChargeGrantKeysRefused)
		}
		// the uncompressed point, which ParseUncompressedPublicKey checks is on the curve
		point := append(append([]byte{4}, x...), y...)
		publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, fmt.Errorf("%w: a key is not a point on P-256", ErrTlsChargeGrantKeysRefused)
		}
		if _, ok := kidKeys[jwk.Kid]; ok {
			return nil, fmt.Errorf("%w: a kid twice", ErrTlsChargeGrantKeysRefused)
		}
		kidKeys[jwk.Kid] = publicKey
	}
	return NewTlsChargeGrantKeys(parsed.Issuer, kidKeys)
}

// The issuer the set's grants must name.
func (self *TlsChargeGrantKeys) Issuer() string {
	return self.issuer
}

// How many keys the set holds.
func (self *TlsChargeGrantKeys) KeyCount() int {
	return len(self.kidKeys)
}

// A JWS header as a grant's carries it. crit is read only to refuse it: no extension is understood here (RFC 7515
// §4.1.11).
type tlsChargeGrantHeader struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ,omitempty"`
	Crit json.RawMessage `json:"crit,omitempty"`
}

// The claims of grant, once its size, its signature under keys and its claims' form check out. Its time is not read:
// VerifyTlsChargeGrant reads it too, and a caller that orders its checks reads it with CheckTime. Every refusal
// wraps ErrTlsChargeGrantRefused. A nil settings takes the defaults.
func ParseTlsChargeGrant(grant string, keys *TlsChargeGrantKeys, settings *TlsChargeGrantSettings) (*TlsChargeGrantClaims, error) {
	if settings == nil {
		settings = DefaultTlsChargeGrantSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTlsChargeGrantRefused, err)
	}
	if keys == nil {
		return nil, fmt.Errorf("%w: no key set", ErrTlsChargeGrantRefused)
	}
	if settings.MaxByteCount < len(grant) {
		return nil, fmt.Errorf("%w: past the format's size", ErrTlsChargeGrantRefused)
	}
	encodedHeader, rest, found := strings.Cut(grant, ".")
	if !found {
		return nil, fmt.Errorf("%w: not a compact JWS", ErrTlsChargeGrantRefused)
	}
	encodedPayload, encodedSignature, found := strings.Cut(rest, ".")
	if !found || strings.Contains(encodedSignature, ".") {
		return nil, fmt.Errorf("%w: not a compact JWS", ErrTlsChargeGrantRefused)
	}
	encoding := base64.RawURLEncoding.Strict()
	headerBytes, err := encoding.DecodeString(encodedHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: the header's encoding", ErrTlsChargeGrantRefused)
	}
	header := &tlsChargeGrantHeader{}
	if err := json.Unmarshal(headerBytes, header); err != nil {
		return nil, fmt.Errorf("%w: the header", ErrTlsChargeGrantRefused)
	}
	if header.Alg != tlsChargeGrantAlg || header.Crit != nil || !strings.HasPrefix(header.Kid, tlsChargeGrantKidPrefix) {
		return nil, fmt.Errorf("%w: the header's alg, kid or crit", ErrTlsChargeGrantRefused)
	}
	publicKey := keys.kidKeys[header.Kid]
	if publicKey == nil {
		return nil, fmt.Errorf("%w: a kid the set does not hold", ErrTlsChargeGrantRefused)
	}
	signature, err := encoding.DecodeString(encodedSignature)
	if err != nil || len(signature) != 2*tlsChargeGrantCoordinateByteCount {
		return nil, fmt.Errorf("%w: the signature's form", ErrTlsChargeGrantRefused)
	}
	digest := sha256.Sum256([]byte(grant[:len(encodedHeader)+1+len(encodedPayload)]))
	r := new(big.Int).SetBytes(signature[:tlsChargeGrantCoordinateByteCount])
	s := new(big.Int).SetBytes(signature[tlsChargeGrantCoordinateByteCount:])
	if !ecdsa.Verify(publicKey, digest[:], r, s) {
		return nil, fmt.Errorf("%w: the signature", ErrTlsChargeGrantRefused)
	}
	payload, err := encoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, fmt.Errorf("%w: the payload's encoding", ErrTlsChargeGrantRefused)
	}
	claims := &TlsChargeGrantClaims{}
	if err := json.Unmarshal(payload, claims); err != nil {
		return nil, fmt.Errorf("%w: the claims", ErrTlsChargeGrantRefused)
	}
	if claims.Issuer != keys.issuer {
		return nil, fmt.Errorf("%w: another issuer's", ErrTlsChargeGrantRefused)
	}
	if err := claims.validate(settings); err != nil {
		return nil, err
	}
	return claims, nil
}

// The claims of grant, as ParseTlsChargeGrant checks them, and live at now (CheckTime): a grant past its exp answers
// ErrTlsChargeGrantExpired with no claims. What a caller with no order of its own to keep calls.
func VerifyTlsChargeGrant(grant string, keys *TlsChargeGrantKeys, now time.Time, settings *TlsChargeGrantSettings) (*TlsChargeGrantClaims, error) {
	claims, err := ParseTlsChargeGrant(grant, keys, settings)
	if err != nil {
		return nil, err
	}
	if err := claims.CheckTime(now, settings); err != nil {
		return nil, err
	}
	return claims, nil
}

// grant as api mints it: claims, checked as a verifier checks them, under privateKey's ES256 with kid, the
// signature r‖s. kid must be privateKey's own chg- kid. A nil settings takes the defaults.
func SignTlsChargeGrant(claims *TlsChargeGrantClaims, kid string, privateKey *ecdsa.PrivateKey, settings *TlsChargeGrantSettings) (string, error) {
	if settings == nil {
		settings = DefaultTlsChargeGrantSettings()
	}
	if err := settings.Validate(); err != nil {
		return "", err
	}
	if claims == nil || privateKey == nil {
		return "", fmt.Errorf("%w: no claims or key", ErrTlsChargeGrantRefused)
	}
	if err := claims.validate(settings); err != nil {
		return "", err
	}
	ownKid, err := TlsChargeGrantKid(&privateKey.PublicKey)
	if err != nil {
		return "", err
	}
	if kid != ownKid {
		return "", fmt.Errorf("%w: the kid is not the key's", ErrTlsChargeGrantRefused)
	}
	headerBytes, err := json.Marshal(&tlsChargeGrantHeader{Alg: tlsChargeGrantAlg, Kid: kid, Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(cryptorand.Reader, privateKey, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 2*tlsChargeGrantCoordinateByteCount)
	r.FillBytes(signature[:tlsChargeGrantCoordinateByteCount])
	s.FillBytes(signature[tlsChargeGrantCoordinateByteCount:])
	grant := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	if settings.MaxByteCount < len(grant) {
		return "", fmt.Errorf("%w: past the format's size", ErrTlsChargeGrantRefused)
	}
	return grant, nil
}

// The prefix a grant binds for a visitor at addr, as api writes it at consent: an IPv4 address's /32, an IPv6
// address's /64, as CIDR text with the host bits clear. A v4-mapped address is its IPv4 address. False for an address
// that is not valid.
func TlsChargeGrantPrefix(addr netip.Addr) (string, bool) {
	addr = addr.Unmap().WithZone("")
	switch {
	case addr.Is4():
		return netip.PrefixFrom(addr, 32).String(), true
	case addr.Is6():
		prefix, err := addr.Prefix(64)
		if err != nil {
			return "", false
		}
		return prefix.String(), true
	}
	return "", false
}

// The prefix of a grant, if its text is one: an IPv4 /32 or an IPv6 /64 that is not v4-mapped, its host bits
// clear.
func tlsChargeGrantParsePrefix(prefixText string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(prefixText)
	if err != nil || prefix != prefix.Masked() {
		return netip.Prefix{}, false
	}
	switch {
	case prefix.Addr().Is4() && prefix.Bits() == 32:
		return prefix, true
	case prefix.Addr().Is6() && !prefix.Addr().Is4In6() && prefix.Bits() == 64:
		return prefix, true
	}
	return netip.Prefix{}, false
}

// Whether prefixText is a prefix a grant may name (tlsChargeGrantParsePrefix).
func tlsChargeGrantPrefixValid(prefixText string) bool {
	_, ok := tlsChargeGrantParsePrefix(prefixText)
	return ok
}

// Whether a visitor at addr is inside a grant's prefix: the same family, and the /32's address or inside the /64. A
// v4-mapped address is its IPv4 address, and a zone is no part of an address here. A prefix of any other form holds
// no one (§13.7).
func TlsChargeGrantPrefixContains(prefixText string, addr netip.Addr) bool {
	prefix, ok := tlsChargeGrantParsePrefix(prefixText)
	if !ok {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if prefix.Addr().Is4() != addr.Is4() {
		return false
	}
	return prefix.Contains(addr)
}

// Every grant's {tcr_<grant_id>}, the family tlsedge watches on ServiceHost.Redis's shared subscriber (§13.7): api's
// SET of a revoked grant's mark raises a key event with no trigger key, since keyspace events are Kg$sx
// (server/redis.go).
const TlsChargeRevokedKeyPattern = "{tcr_*}"

// {tcr_<grant_id>}: a revoked grant's mark, value 1, which api sets with PX to the grant's expiry (§2.8 tls-5).
func TlsChargeRevokedKey(grantId Id) string {
	return "{tcr_" + grantId.String() + "}"
}

// The grant whose mark key is, false for any other key.
func ParseTlsChargeRevokedKey(key string) (Id, bool) {
	rest, found := strings.CutPrefix(key, "{tcr_")
	if !found {
		return Id{}, false
	}
	idText, found := strings.CutSuffix(rest, "}")
	if !found {
		return Id{}, false
	}
	// the dashed lowercase text TlsChargeRevokedKey writes, and no other spelling of the id
	grantId, err := ParseId(idText)
	if err != nil || grantId.String() != idText {
		return Id{}, false
	}
	return grantId, true
}
