//go:build !sidecar_http && !ios_extension

// The front's sealed cookies (§7.8, §13.7): __Host-ur-session, a signed-in visitor's session, and __Host-ur-pre, a
// pending edge login's state, nonce and PKCE verifier. Each is XChaCha20-Poly1305 under a key derived from one 32-byte
// root in this network's keychain.ur, tls namespace (§5.9), so a session survives a daemon restart, no server ever
// holds a key that opens one, and a cookie read on another origin, another network or as the other cookie fails to
// open: the additional data binds the cookie's name, the network and the origin, https://<sni> with its port where it
// is not 443, so a session counts on its own origin alone, though cookies do not tell ports apart.
//
//	cookie      base64url, no padding, of version || nonce (24 B) || ciphertext and tag
//	parts       a session's value in parts of tlsSessionCookiePartByteCount, the first as __Host-ur-session and each next
//	            as __Host-ur-session-<n>, n from 1, since one holding a pair-signed charge grant passes a browser's 4 KiB
//	            cookie (tlsSetSessionCookies); read back joined, a part after each full one (tlsSessionCookieValue)
//	session v1  session_id (16 B) || member_id (16 B) || issue ms (8 B) || expire ms (8 B), big endian, and on a
//	            members-device login the device's sidecar_id (16 B) after them: a members session, which the front
//	            still opens and no longer writes
//	session v2  kind (1 B: 1 members, 2 members-device, 3 account) || session_id (16 B) || member_id (16 B) ||
//	            user_id (16 B) || network_id (16 B, the visitor's) || issue ms (8 B) || expire ms (8 B) || client_id
//	            (16 B) || device sidecar_id (16 B) || audience (1 B) || invite digest (16 B) || network name length
//	            (1 B) || network name || charge grant length (2 B, big endian) || charge grant (owner decisions 811,
//	            812). An id of zeros is none. Under members kinds the member is the subject and the user the ID token's
//	            ur_user_id where it named one; under account the user is the subject, the member none, and the
//	            audience the one it signed in under, accounts or invited, an invited session holding the digest of
//	            the invite list it signed in against (tlsInviteListDigest). Its additional data also binds the
//	            version, so neither version opens as the other
//	pre         state (32 B) || nonce (32 B) || PKCE verifier (32 B) || expire ms (8 B) || return path, the rest; a
//	            login begun under accounts or invited binds that audience in the additional data too, and under invited
//	            the invite list's digest, so it completes under the audience and list it began under alone, and a
//	            members login's binds nothing more, as before (tlsEdgeLoginPreBinding)
//
// The front writes a session's bounded parts, its network name and charge grant, within its settings; only the front
// seals, so a cookie that opens holds what it wrote. The root reaches testHookSecret where it is made and each time it
// is read back, each derived key where it is derived. Nothing here logs, and no error repeats a value (I-7, I-13).
// Safe for concurrent use.

package sidecar

import (
	"crypto/cipher"
	"crypto/hkdf"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/urnetwork/sidecar/protocol"
)

// The record and the format's values.
const (
	tlsFrontSessionRootRecordName = "front-session-root"
	tlsFrontSessionRootByteCount  = 32
	// The version of every cookie but a session written since owner decision 811, and of v1 sessions.
	tlsFrontCookieVersion = 1
	// A v2 session's version (owner decision 811).
	tlsSessionCookieVersion2     = 2
	tlsSessionKeyInfo            = "urnetwork-sidecar-v1/tls-front-session"
	tlsPreLoginKeyInfo           = "urnetwork-sidecar-v1/tls-front-pre-login"
	tlsSessionIdByteCount        = 16
	tlsPreLoginRandomByteCount   = 32
	tlsSessionPlaintextByteCount = tlsSessionIdByteCount + len(Id{}) + 8 + 8
	tlsPreLoginFixedByteCount    = 3*tlsPreLoginRandomByteCount + 8
	// An invite list's digest: SHA-256's first 16 bytes (tlsInviteListDigest), the format's, not a bound.
	tlsInviteDigestByteCount = 16
	// A v2 session's fixed part, before its network name: kind, session_id, member, user, network, two times, client,
	// device, audience, invite digest and the name's length.
	tlsSessionV2FixedByteCount = 1 + tlsSessionIdByteCount + 4*len(Id{}) + 8 + 8 + len(Id{}) + 1 + tlsInviteDigestByteCount + 1
	// What a v2 session's additional data binds beside its cookie's, network and origin.
	tlsSessionV2Binding = "session-v2"
)

// The front's cookies, which the local service never sees (tls_http.go strips every __Host-ur- cookie).
const (
	tlsFrontCookiePrefix  = "__Host-ur-"
	tlsSessionCookieName  = "__Host-ur-session"
	tlsPreLoginCookieName = "__Host-ur-pre"
	tlsLinkCookieName     = "__Host-ur-link"
	tlsNoticeCookieName   = "__Host-ur-notice"
)

// A session's value as a browser keeps it (owner decision 821). A browser keeps a cookie whose name and value come to
// 4 KiB at most (RFC 6265 §6.1), and a session holding a charge grant, whose pair's signature alone is 4,924 bytes of
// base64url (token_pair.go), seals to about 8 KB, so the front sets the value in parts. Every part but the last is full,
// so the first shorter one ends the value and a stale part after it is never read; the seal covers the joined value,
// so a part missing, stale or in another's place opens nothing.
const (
	// The most of a session's value one cookie carries: with its name and attributes, within a browser's 4 KiB.
	tlsSessionCookiePartByteCount = 3840
	// The most parts a value takes: the largest v2 session sealSession writes, sealed, in base64url.
	tlsSessionCookiePartMaxCount = ((1+chacha20poly1305.NonceSizeX+tlsSessionV2FixedByteCount+math.MaxUint8+2+math.MaxUint16+
		chacha20poly1305.Overhead)*4/3 + tlsSessionCookiePartByteCount - 1) / tlsSessionCookiePartByteCount
)

// The cookie of a session value's part: __Host-ur-session for the first, __Host-ur-session-<part> for each next.
func tlsSessionCookiePartName(part int) string {
	if part == 0 {
		return tlsSessionCookieName
	}
	return tlsSessionCookieName + "-" + strconv.Itoa(part)
}

// A part's cookie, as every part of a session is set: __Host-, HttpOnly and SameSite=Lax, for maxAge seconds, a
// negative maxAge ending it.
func tlsSessionCookiePart(part int, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     tlsSessionCookiePartName(part),
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// Sets value, a sealed session, in its parts for maxAge seconds, and ends each later part r carries, which a longer
// session left.
func tlsSetSessionCookies(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	partCount := 0
	for start := 0; start < len(value); start += tlsSessionCookiePartByteCount {
		http.SetCookie(w, tlsSessionCookiePart(partCount, value[start:min(start+tlsSessionCookiePartByteCount, len(value))], maxAge))
		partCount += 1
	}
	for part := max(partCount, 1); part < tlsSessionCookiePartMaxCount; part += 1 {
		if _, err := r.Cookie(tlsSessionCookiePartName(part)); err == nil {
			http.SetCookie(w, tlsSessionCookiePart(part, "", -1))
		}
	}
}

// The session value r's cookies carry: the first part and each next while the one before it is full, joined; "" with
// no first part.
func tlsSessionCookieValue(r *http.Request) string {
	first, err := r.Cookie(tlsSessionCookieName)
	if err != nil {
		return ""
	}
	value := first.Value
	last := first.Value
	for part := 1; part < tlsSessionCookiePartMaxCount && len(last) == tlsSessionCookiePartByteCount; part += 1 {
		next, err := r.Cookie(tlsSessionCookiePartName(part))
		if err != nil || next.Value == "" {
			break
		}
		value += next.Value
		last = next.Value
	}
	return value
}

// A cookie that does not open here: malformed, sealed for another name, network or origin, or expired.
var errTlsCookie = errors.New("tls front cookie refused")

// Serializes making the root, so two fronts of one network starting at once never each write their own.
var tlsFrontSessionRootLock sync.Mutex

// Whom a session names (owner decision 811): a member of this network, one by a consented device, or a URnetwork
// account of any network.
type tlsSessionKind byte

const (
	// A member of this network, by edge login: what a v1 cookie without a device holds.
	tlsSessionKindMembers tlsSessionKind = 1
	// A member of this network by a consented device's statement (§13.7's members-device).
	tlsSessionKindMembersDevice tlsSessionKind = 2
	// An account of any network, under accounts or invited.
	tlsSessionKindAccount tlsSessionKind = 3
)

// One signed-in visitor's session (§7.8, §13.7): whom it names, until when, and what the issuer said of them.
type tlsSession struct {
	sessionId [tlsSessionIdByteCount]byte
	// members, members-device or account; zero reads as members, or members-device with a device, as a v1 cookie
	kind tlsSessionKind
	// members kinds: the member the ID token named; zero under account
	memberId Id
	// the visitor's user: account's subject; under members kinds the ID token's ur_user_id, zero where it named none,
	// as a v1 cookie holds none
	userId Id
	// the visitor's network: this network under members kinds, the visitor's own under account; zero reads as this
	// network, as a v1 cookie holds none
	networkId  Id
	issueTime  time.Time
	expireTime time.Time
	// the client that signed in, zero for none (tls-signin-plan-client-claim)
	clientId Id
	// members-device: the consented device whose statement completed the login (§13.7); zero for any other kind
	deviceSidecarId Id
	// account: the audience it signed in under, accounts or invited; unspecified under members kinds
	audience protocol.AclAudience
	// account under invited: the digest of the invite list it signed in against (tlsInviteListDigest)
	inviteDigest [tlsInviteDigestByteCount]byte
	// the visitor's network's name as the ID token named it, "" where it named none
	networkName string
	// api's TlsChargeGrant from the token response, "" for none: what tls-signin-front-charge binds
	chargeGrant string
}

// The kind, with a v1 cookie's unspecified read as members, or members-device where it names a device.
func (self *tlsSession) effectiveKind() tlsSessionKind {
	if self.kind != 0 {
		return self.kind
	}
	if self.deviceSidecarId != (Id{}) {
		return tlsSessionKindMembersDevice
	}
	return tlsSessionKindMembers
}

// One pending edge login: what the callback checks and where it returns.
type tlsPreLogin struct {
	state      [tlsPreLoginRandomByteCount]byte
	nonce      [tlsPreLoginRandomByteCount]byte
	verifier   [tlsPreLoginRandomByteCount]byte
	expireTime time.Time
	returnPath string
}

// The sealer of one network's front cookies.
type tlsSessionSealer struct {
	networkId Id
	session   cipher.AEAD
	preLogin  cipher.AEAD
}

// The sealer under the root secrets holds, making the root on first use. A locked or failed keychain answers its
// error, and nothing is written over what may be there (D-CORE-15).
func newTlsSessionSealer(secrets SidecarSecrets, networkId Id) (*tlsSessionSealer, error) {
	root, err := loadOrCreateTlsFrontSessionRoot(secrets)
	if err != nil {
		return nil, err
	}
	defer clear(root)
	sessionKey, err := hkdf.Key(sha256.New, root, networkId.Bytes(), tlsSessionKeyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(sessionKey)
	testHookSecret("tls_front_session_key", sessionKey)
	preLoginKey, err := hkdf.Key(sha256.New, root, networkId.Bytes(), tlsPreLoginKeyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(preLoginKey)
	testHookSecret("tls_front_pre_login_key", preLoginKey)
	session, err := chacha20poly1305.NewX(sessionKey)
	if err != nil {
		return nil, err
	}
	preLogin, err := chacha20poly1305.NewX(preLoginKey)
	if err != nil {
		return nil, err
	}
	return &tlsSessionSealer{networkId: networkId, session: session, preLogin: preLogin}, nil
}

// The root the keychain holds, made and sealed there when it holds none.
func loadOrCreateTlsFrontSessionRoot(secrets SidecarSecrets) ([]byte, error) {
	tlsFrontSessionRootLock.Lock()
	defer tlsFrontSessionRootLock.Unlock()
	root, err := secrets.Get(tlsFrontSessionRootRecordName)
	if err == nil {
		if len(root) != tlsFrontSessionRootByteCount {
			clear(root)
			return nil, fmt.Errorf("%w: the front's session root does not decode", ErrSidecarStoreFailed)
		}
		testHookSecret("tls_front_session_root", root)
		return root, nil
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, err
	}
	root = make([]byte, tlsFrontSessionRootByteCount)
	if _, err := cryptorand.Read(root); err != nil {
		return nil, err
	}
	testHookSecret("tls_front_session_root", root)
	if err := secrets.Put(tlsFrontSessionRootRecordName, root); err != nil {
		clear(root)
		return nil, err
	}
	return root, nil
}

// What the additional data binds: the cookie's name, the network and the origin, and binding after them where it is
// not "", which a v1 cookie's never is.
func (self *tlsSessionSealer) additionalData(cookieName string, origin string, binding string) []byte {
	data := make([]byte, 0, len(cookieName)+1+len(Id{})+len(origin)+1+len(binding))
	data = append(data, cookieName...)
	data = append(data, 0)
	data = append(data, self.networkId.Bytes()...)
	data = append(data, origin...)
	if binding != "" {
		data = append(data, 0)
		data = append(data, binding...)
	}
	return data
}

// plaintext sealed under aead as cookieName's value for origin, at version, binding as additionalData takes it.
func (self *tlsSessionSealer) seal(aead cipher.AEAD, version byte, cookieName string, origin string, binding string, plaintext []byte) (string, error) {
	sealed := make([]byte, 1+aead.NonceSize(), 1+aead.NonceSize()+len(plaintext)+aead.Overhead())
	sealed[0] = version
	if _, err := cryptorand.Read(sealed[1:]); err != nil {
		return "", err
	}
	sealed = aead.Seal(sealed, sealed[1:1+aead.NonceSize()], plaintext, self.additionalData(cookieName, origin, binding))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// The version and the plaintext of cookieName's value for origin, whose version binding names the binding of, "" for
// none and nil for a version it does not open; or errTlsCookie.
func (self *tlsSessionSealer) open(aead cipher.AEAD, cookieName string, origin string, value string, binding func(version byte) (string, bool)) (byte, []byte, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) < 1+aead.NonceSize()+aead.Overhead() {
		return 0, nil, errTlsCookie
	}
	versionBinding, ok := binding(sealed[0])
	if !ok {
		return 0, nil, errTlsCookie
	}
	plaintext, err := aead.Open(nil, sealed[1:1+aead.NonceSize()], sealed[1+aead.NonceSize():], self.additionalData(cookieName, origin, versionBinding))
	if err != nil {
		return 0, nil, errTlsCookie
	}
	return sealed[0], plaintext, nil
}

// The one binding a cookie of a single version takes.
func tlsCookieBindingOf(version byte, binding string) func(byte) (string, bool) {
	return func(sealedVersion byte) (string, bool) {
		return binding, sealedVersion == version
	}
}

// session as origin's __Host-ur-session value, at v2. Its network name and charge grant are the caller's to bound;
// past what v2's lengths hold it is refused.
func (self *tlsSessionSealer) sealSession(origin string, session *tlsSession) (string, error) {
	if math.MaxUint8 < len(session.networkName) || math.MaxUint16 < len(session.chargeGrant) {
		return "", errTlsCookie
	}
	plaintext := make([]byte, 0, tlsSessionV2FixedByteCount+len(session.networkName)+2+len(session.chargeGrant))
	plaintext = append(plaintext, byte(session.effectiveKind()))
	plaintext = append(plaintext, session.sessionId[:]...)
	plaintext = append(plaintext, session.memberId.Bytes()...)
	plaintext = append(plaintext, session.userId.Bytes()...)
	networkId := session.networkId
	if networkId == (Id{}) {
		networkId = self.networkId
	}
	plaintext = append(plaintext, networkId.Bytes()...)
	plaintext = binary.BigEndian.AppendUint64(plaintext, uint64(session.issueTime.UnixMilli()))
	plaintext = binary.BigEndian.AppendUint64(plaintext, uint64(session.expireTime.UnixMilli()))
	plaintext = append(plaintext, session.clientId.Bytes()...)
	plaintext = append(plaintext, session.deviceSidecarId.Bytes()...)
	plaintext = append(plaintext, byte(session.audience))
	plaintext = append(plaintext, session.inviteDigest[:]...)
	plaintext = append(plaintext, byte(len(session.networkName)))
	plaintext = append(plaintext, session.networkName...)
	plaintext = binary.BigEndian.AppendUint16(plaintext, uint16(len(session.chargeGrant)))
	plaintext = append(plaintext, session.chargeGrant...)
	value, err := self.seal(self.session, tlsSessionCookieVersion2, tlsSessionCookieName, origin, tlsSessionV2Binding, plaintext)
	clear(plaintext)
	return value, err
}

// The session origin's __Host-ur-session value holds while it is live at now, v1 or v2, nil for any other value.
func (self *tlsSessionSealer) openSession(value string, origin string, now time.Time) *tlsSession {
	if value == "" {
		return nil
	}
	version, plaintext, err := self.open(self.session, tlsSessionCookieName, origin, value, func(version byte) (string, bool) {
		switch version {
		case tlsFrontCookieVersion:
			return "", true
		case tlsSessionCookieVersion2:
			return tlsSessionV2Binding, true
		}
		return "", false
	})
	if err != nil {
		return nil
	}
	defer clear(plaintext)
	var session *tlsSession
	if version == tlsFrontCookieVersion {
		session = self.parseSessionV1(plaintext)
	} else {
		session = self.parseSessionV2(plaintext)
	}
	if session == nil || !now.Before(session.expireTime) {
		return nil
	}
	return session
}

// A v1 session's plaintext: a members or members-device session of this network, nil where it does not parse.
func (self *tlsSessionSealer) parseSessionV1(plaintext []byte) *tlsSession {
	if len(plaintext) != tlsSessionPlaintextByteCount && len(plaintext) != tlsSessionPlaintextByteCount+len(Id{}) {
		return nil
	}
	session := &tlsSession{kind: tlsSessionKindMembers, networkId: self.networkId}
	cursor := plaintext
	copy(session.sessionId[:], cursor[:tlsSessionIdByteCount])
	cursor = cursor[tlsSessionIdByteCount:]
	copy(session.memberId[:], cursor[:len(Id{})])
	cursor = cursor[len(Id{}):]
	session.issueTime = time.UnixMilli(int64(binary.BigEndian.Uint64(cursor[:8])))
	session.expireTime = time.UnixMilli(int64(binary.BigEndian.Uint64(cursor[8:16])))
	cursor = cursor[16:]
	if 0 < len(cursor) {
		copy(session.deviceSidecarId[:], cursor)
		// only a device's id is ever written there
		if session.deviceSidecarId == (Id{}) {
			return nil
		}
		session.kind = tlsSessionKindMembersDevice
	}
	return session
}

// A v2 session's plaintext (the file header), nil where it does not parse or its parts do not fit its kind: a members
// kind names a member of this network and no audience, members-device a device too and members no device, and an
// account a user and its audience, accounts or invited, and no member or device.
func (self *tlsSessionSealer) parseSessionV2(plaintext []byte) *tlsSession {
	if len(plaintext) < tlsSessionV2FixedByteCount {
		return nil
	}
	session := &tlsSession{}
	cursor := plaintext
	readId := func() Id {
		var id Id
		copy(id[:], cursor[:len(Id{})])
		cursor = cursor[len(Id{}):]
		return id
	}
	session.kind = tlsSessionKind(cursor[0])
	cursor = cursor[1:]
	copy(session.sessionId[:], cursor[:tlsSessionIdByteCount])
	cursor = cursor[tlsSessionIdByteCount:]
	session.memberId = readId()
	session.userId = readId()
	session.networkId = readId()
	session.issueTime = time.UnixMilli(int64(binary.BigEndian.Uint64(cursor[:8])))
	session.expireTime = time.UnixMilli(int64(binary.BigEndian.Uint64(cursor[8:16])))
	cursor = cursor[16:]
	session.clientId = readId()
	session.deviceSidecarId = readId()
	session.audience = protocol.AclAudience(cursor[0])
	cursor = cursor[1:]
	copy(session.inviteDigest[:], cursor[:tlsInviteDigestByteCount])
	cursor = cursor[tlsInviteDigestByteCount:]
	nameByteCount := int(cursor[0])
	cursor = cursor[1:]
	if len(cursor) < nameByteCount+2 {
		return nil
	}
	session.networkName = string(cursor[:nameByteCount])
	cursor = cursor[nameByteCount:]
	grantByteCount := int(binary.BigEndian.Uint16(cursor[:2]))
	cursor = cursor[2:]
	if len(cursor) != grantByteCount {
		return nil
	}
	session.chargeGrant = string(cursor)
	if session.networkId == (Id{}) {
		return nil
	}
	switch session.kind {
	case tlsSessionKindMembers, tlsSessionKindMembersDevice:
		if session.memberId == (Id{}) || session.networkId != self.networkId || session.audience != 0 ||
			(session.kind == tlsSessionKindMembers) != (session.deviceSidecarId == (Id{})) {
			return nil
		}
	case tlsSessionKindAccount:
		if session.userId == (Id{}) || session.memberId != (Id{}) || session.deviceSidecarId != (Id{}) ||
			(session.audience != protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS && session.audience != protocol.AclAudience_ACL_AUDIENCE_INVITED) {
			return nil
		}
	default:
		return nil
	}
	return session
}

// preLogin as origin's __Host-ur-pre value, its additional data binding binding too where it is not "" (the file
// header; tlsEdgeLoginPreBinding).
func (self *tlsSessionSealer) sealPreLogin(origin string, binding string, preLogin *tlsPreLogin) (string, error) {
	plaintext := make([]byte, 0, tlsPreLoginFixedByteCount+len(preLogin.returnPath))
	plaintext = append(plaintext, preLogin.state[:]...)
	plaintext = append(plaintext, preLogin.nonce[:]...)
	plaintext = append(plaintext, preLogin.verifier[:]...)
	plaintext = binary.BigEndian.AppendUint64(plaintext, uint64(preLogin.expireTime.UnixMilli()))
	plaintext = append(plaintext, preLogin.returnPath...)
	value, err := self.seal(self.preLogin, tlsFrontCookieVersion, tlsPreLoginCookieName, origin, binding, plaintext)
	clear(plaintext)
	return value, err
}

// The pending login origin's __Host-ur-pre value holds, sealed with binding, while it is live at now, nil for any
// other value.
func (self *tlsSessionSealer) openPreLogin(value string, origin string, binding string, now time.Time) *tlsPreLogin {
	if value == "" {
		return nil
	}
	_, plaintext, err := self.open(self.preLogin, tlsPreLoginCookieName, origin, value, tlsCookieBindingOf(tlsFrontCookieVersion, binding))
	if err != nil || len(plaintext) < tlsPreLoginFixedByteCount {
		return nil
	}
	defer clear(plaintext)
	preLogin := &tlsPreLogin{}
	copy(preLogin.state[:], plaintext[0:tlsPreLoginRandomByteCount])
	copy(preLogin.nonce[:], plaintext[tlsPreLoginRandomByteCount:2*tlsPreLoginRandomByteCount])
	copy(preLogin.verifier[:], plaintext[2*tlsPreLoginRandomByteCount:3*tlsPreLoginRandomByteCount])
	preLogin.expireTime = time.UnixMilli(int64(binary.BigEndian.Uint64(plaintext[3*tlsPreLoginRandomByteCount : tlsPreLoginFixedByteCount])))
	preLogin.returnPath = string(plaintext[tlsPreLoginFixedByteCount:])
	if !now.Before(preLogin.expireTime) {
		return nil
	}
	return preLogin
}

// The digest an invited session binds (owner decision 811; tls-signin-plan-invite-identity): SHA-256's first 16 bytes
// over a label and the endpoint's invite hashes for origin (TlsInviteHash), sorted, so the list's order in the document
// does not matter and any invite added or removed gives another. A session that signed in against one list counts on
// no other, the closed reading of §13.7's invited, since the front, which holds no visitor's email, cannot tell whom
// a changed list still names; the visitor signs in again, as consent is remembered.
func tlsInviteListDigest(origin string, invites []string) [tlsInviteDigestByteCount]byte {
	hashes := make([]string, 0, len(invites))
	for _, invite := range invites {
		hashes = append(hashes, TlsInviteHash(origin, invite))
	}
	slices.Sort(hashes)
	hash := sha256.New()
	hash.Write([]byte(tlsInviteListDigestLabel))
	for _, inviteHash := range hashes {
		hash.Write([]byte{0})
		hash.Write([]byte(inviteHash))
	}
	var digest [tlsInviteDigestByteCount]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

// The label an invite list's digest opens with: its domain, apart from every other hash.
const tlsInviteListDigestLabel = "urnetwork-sidecar-v1/tls-invite-list"
