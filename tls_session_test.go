//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The fixture endpoint's origin, which its sessions are sealed to.
const tlsFrontTestOrigin = "https://" + tlsFrontTestServerName

// A members session for memberId on the fixture's front, as its callback would set it, live for SessionLifetime.
func (self *tlsFrontFixture) sealSession(t *testing.T, memberId Id) string {
	t.Helper()
	now := self.clock.Now()
	return self.sealSessionOf(t, &tlsSession{
		kind:       tlsSessionKindMembers,
		memberId:   memberId,
		userId:     NewId(),
		networkId:  self.networkId,
		issueTime:  now,
		expireTime: now.Add(self.settings.SessionLifetime),
	})
}

// session sealed on the fixture's front for its origin, a fresh session id given where it has none.
func (self *tlsFrontFixture) sealSessionOf(t *testing.T, session *tlsSession) string {
	t.Helper()
	if session.sessionId == ([tlsSessionIdByteCount]byte{}) {
		copy(session.sessionId[:], NewId().Bytes())
	}
	value, err := self.front.sessions.sealSession(tlsFrontTestOrigin, session)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// An account session on the fixture's front for userId of another network, signed in under audience; under invited
// against the endpoint's invite list as the front holds it now.
func (self *tlsFrontFixture) sealAccountSession(t *testing.T, userId Id, audience protocol.AclAudience) string {
	t.Helper()
	now := self.clock.Now()
	session := &tlsSession{
		kind:        tlsSessionKindAccount,
		userId:      userId,
		networkId:   NewId(),
		networkName: "visitor-network",
		audience:    audience,
		issueTime:   now,
		expireTime:  now.Add(self.settings.SessionLifetime),
	}
	if audience == protocol.AclAudience_ACL_AUDIENCE_INVITED {
		session.inviteDigest = tlsInviteListDigest(tlsFrontTestOrigin, self.front.endpointRules().Invites)
	}
	return self.sealSessionOf(t, session)
}

// A v1 session's cookie, as a front before owner decision 811 sealed it: session_id, member_id, the two times and, for
// members-device, the device.
func tlsSessionTestSealV1(t *testing.T, sealer *tlsSessionSealer, origin string, memberId Id, issueTime time.Time, expireTime time.Time, deviceSidecarId Id) string {
	t.Helper()
	plaintext := make([]byte, tlsSessionIdByteCount)
	plaintext[0] = 9
	plaintext = append(plaintext, memberId.Bytes()...)
	plaintext = binary.BigEndian.AppendUint64(plaintext, uint64(issueTime.UnixMilli()))
	plaintext = binary.BigEndian.AppendUint64(plaintext, uint64(expireTime.UnixMilli()))
	if deviceSidecarId != (Id{}) {
		plaintext = append(plaintext, deviceSidecarId.Bytes()...)
	}
	value, err := sealer.seal(sealer.session, tlsFrontCookieVersion, tlsSessionCookieName, origin, "", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// Sessions survive a restart: a sealer made again from the same keychain opens what the first sealed, and the root is
// made once and kept.
func TestTlsSessionSurvivesRestart(t *testing.T) {
	secrets := newTlsFrontTestSecrets()
	networkId := NewId()
	first, err := newTlsSessionSealer(secrets, networkId)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	session := &tlsSession{kind: tlsSessionKindMembers, memberId: NewId(), issueTime: now, expireTime: now.Add(12 * time.Hour)}
	session.sessionId[0] = 7
	value, err := first.sealSession(tlsFrontTestServerName, session)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := secrets.Get(tlsFrontSessionRootRecordName)
	restarted, err := newTlsSessionSealer(secrets, networkId)
	if err != nil {
		t.Fatal(err)
	}
	opened := restarted.openSession(value, tlsFrontTestServerName, now.Add(time.Hour))
	if opened == nil || opened.memberId != session.memberId || opened.sessionId != session.sessionId ||
		!opened.expireTime.Equal(session.expireTime) || !opened.issueTime.Equal(session.issueTime) || opened.networkId != networkId {
		t.Fatalf("after a restart: %+v", opened)
	}
	if again, _ := secrets.Get(tlsFrontSessionRootRecordName); string(again) != string(root) {
		t.Error("the root was made again")
	}
}

// A session opens on its own host, network and cookie name alone, and not past its expiry or once changed.
func TestTlsSessionRefusesAnotherHostNetworkOrCookie(t *testing.T) {
	secrets := newTlsFrontTestSecrets()
	sealer, err := newTlsSessionSealer(secrets, NewId())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	value, err := sealer.sealSession(tlsFrontTestServerName, &tlsSession{kind: tlsSessionKindMembers, memberId: NewId(), issueTime: now, expireTime: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if sealer.openSession(value, tlsFrontTestServerName, now) == nil {
		t.Fatal("its own host refused")
	}
	if sealer.openSession(value, tlsFrontTestOtherName, now) != nil {
		t.Error("another host opened it")
	}
	if sealer.openSession(value, tlsFrontTestServerName, now.Add(time.Hour)) != nil {
		t.Error("opened at its expiry")
	}
	otherNetwork, err := newTlsSessionSealer(secrets, NewId())
	if err != nil {
		t.Fatal(err)
	}
	if otherNetwork.openSession(value, tlsFrontTestServerName, now) != nil {
		t.Error("another network opened it")
	}
	if sealer.openPreLogin(value, tlsFrontTestServerName, "", now) != nil {
		t.Error("it opened as a pending login")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	sealed[len(sealed)-1] ^= 1
	if sealer.openSession(base64.RawURLEncoding.EncodeToString(sealed), tlsFrontTestServerName, now) != nil {
		t.Error("a changed cookie opened")
	}
	for _, malformed := range []string{"", "!", strings.Repeat("A", 10)} {
		if sealer.openSession(malformed, tlsFrontTestServerName, now) != nil {
			t.Errorf("%q opened", malformed)
		}
	}
}

// A v1 cookie, written before owner decision 811, still opens: as a members session of this network, or with a device
// as a members-device one, naming no user, client, name or grant.
func TestTlsSessionV1CookieStillOpens(t *testing.T) {
	networkId := NewId()
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	memberId, deviceId := NewId(), NewId()
	members := sealer.openSession(tlsSessionTestSealV1(t, sealer, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), Id{}), tlsFrontTestOrigin, now)
	if members == nil || members.effectiveKind() != tlsSessionKindMembers || members.memberId != memberId || members.networkId != networkId ||
		members.userId != (Id{}) || members.networkName != "" || members.chargeGrant != "" || members.sessionId[0] != 9 {
		t.Fatalf("a v1 members cookie: %+v", members)
	}
	device := sealer.openSession(tlsSessionTestSealV1(t, sealer, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), deviceId), tlsFrontTestOrigin, now)
	if device == nil || device.effectiveKind() != tlsSessionKindMembersDevice || device.deviceSidecarId != deviceId {
		t.Fatalf("a v1 members-device cookie: %+v", device)
	}
	if sealer.openSession(tlsSessionTestSealV1(t, sealer, tlsFrontTestOrigin, memberId, now, now.Add(time.Hour), Id{}), tlsFrontTestOrigin, now.Add(time.Hour)) != nil {
		t.Error("a v1 cookie opened at its expiry")
	}
}

// Each v2 kind round-trips what it names: a members session its member, user, name and grant; a members-device one its
// device too; an account its user, network, client, audience, invite digest, name and grant.
func TestTlsSessionV2RoundTripsEachKind(t *testing.T) {
	networkId := NewId()
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	digest := tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com"})
	sessions := []*tlsSession{
		{kind: tlsSessionKindMembers, memberId: NewId(), userId: NewId(), networkId: networkId, networkName: "home-network",
			chargeGrant: "a.b.c"},
		{kind: tlsSessionKindMembersDevice, memberId: NewId(), networkId: networkId, deviceSidecarId: NewId()},
		{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), clientId: NewId(), networkName: "visitor-network",
			audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, inviteDigest: digest, chargeGrant: strings.Repeat("g", 2048)},
		{kind: tlsSessionKindAccount, userId: NewId(), networkId: NewId(), networkName: "other-network",
			audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS},
	}
	for index, session := range sessions {
		session.sessionId[0] = byte(index + 1)
		session.issueTime = time.UnixMilli(now.UnixMilli())
		session.expireTime = time.UnixMilli(now.Add(time.Hour).UnixMilli())
		value, err := sealer.sealSession(tlsFrontTestOrigin, session)
		if err != nil {
			t.Fatal(err)
		}
		opened := sealer.openSession(value, tlsFrontTestOrigin, now)
		if opened == nil {
			t.Errorf("%d: did not open", index)
			continue
		}
		if *opened != *session {
			t.Errorf("%d: opened %+v, sealed %+v", index, opened, session)
		}
	}
}

// A v2 plaintext whose parts do not fit its kind, or that does not parse, opens nothing, though it authenticates: an
// unknown kind, an account naming a member, a device or no audience, a members session of another network or with an
// audience, a members session naming a device and a members-device one naming none, a name or grant past the end, and
// bytes after the grant.
func TestTlsSessionV2RefusesWhatDoesNotFitItsKind(t *testing.T) {
	networkId := NewId()
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	plaintextOf := func(session *tlsSession) []byte {
		value, err := sealer.sealSession(tlsFrontTestOrigin, session)
		if err != nil {
			t.Fatal(err)
		}
		sealed, _ := base64.RawURLEncoding.DecodeString(value)
		plaintext, err := sealer.session.Open(nil, sealed[1:1+sealer.session.NonceSize()], sealed[1+sealer.session.NonceSize():],
			sealer.additionalData(tlsSessionCookieName, tlsFrontTestOrigin, tlsSessionV2Binding))
		if err != nil {
			t.Fatal(err)
		}
		return plaintext
	}
	reseal := func(plaintext []byte) string {
		value, err := sealer.seal(sealer.session, tlsSessionCookieVersion2, tlsSessionCookieName, tlsFrontTestOrigin, tlsSessionV2Binding, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	times := func(session *tlsSession) *tlsSession {
		session.issueTime = now
		session.expireTime = now.Add(time.Hour)
		return session
	}
	member, user := NewId(), NewId()
	accounts := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS
	cases := map[string][]byte{
		"an unknown kind": func() []byte {
			plaintext := plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member}))
			plaintext[0] = 4
			return plaintext
		}(),
		"an account naming a member": plaintextOf(times(&tlsSession{kind: tlsSessionKindAccount, userId: user, memberId: member,
			networkId: NewId(), audience: accounts})),
		"an account naming a device": plaintextOf(times(&tlsSession{kind: tlsSessionKindAccount, userId: user, deviceSidecarId: NewId(),
			networkId: NewId(), audience: accounts})),
		"an account naming no audience": plaintextOf(times(&tlsSession{kind: tlsSessionKindAccount, userId: user, networkId: NewId()})),
		"an account naming members": plaintextOf(times(&tlsSession{kind: tlsSessionKindAccount, userId: user, networkId: NewId(),
			audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS})),
		"an account naming no user":  plaintextOf(times(&tlsSession{kind: tlsSessionKindAccount, networkId: NewId(), audience: accounts})),
		"members of another network": plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member, networkId: NewId()})),
		"members with an audience":   plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member, audience: accounts})),
		"members naming a device": func() []byte {
			plaintext := plaintextOf(times(&tlsSession{kind: tlsSessionKindMembersDevice, memberId: member, deviceSidecarId: NewId()}))
			plaintext[0] = byte(tlsSessionKindMembers)
			return plaintext
		}(),
		"members-device naming none": func() []byte {
			plaintext := plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member}))
			plaintext[0] = byte(tlsSessionKindMembersDevice)
			return plaintext
		}(),
		"members naming no member": plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers})),
		"a name past the end": func() []byte {
			plaintext := plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member}))
			return plaintext[:tlsSessionV2FixedByteCount]
		}(),
		"a grant past the end": func() []byte {
			plaintext := plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member, chargeGrant: "a.b.c"}))
			return plaintext[:len(plaintext)-1]
		}(),
		"bytes after the grant": append(plaintextOf(times(&tlsSession{kind: tlsSessionKindMembers, memberId: member})), 0),
	}
	for name, plaintext := range cases {
		if opened := sealer.openSession(reseal(plaintext), tlsFrontTestOrigin, now); opened != nil {
			t.Errorf("%s opened %+v", name, opened)
		}
	}
}

// Neither version opens as the other: a v2 cookie's version byte set to 1, or a v1 cookie's set to 2, fails to open,
// since v2's additional data binds its version, and a version neither is opens nothing.
func TestTlsSessionVersionsDoNotCross(t *testing.T) {
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), NewId())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	v2, err := sealer.sealSession(tlsFrontTestOrigin, &tlsSession{kind: tlsSessionKindMembers, memberId: NewId(), issueTime: now, expireTime: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	v1 := tlsSessionTestSealV1(t, sealer, tlsFrontTestOrigin, NewId(), now, now.Add(time.Hour), Id{})
	for name, c := range map[string]struct {
		value   string
		version byte
	}{"v2 as v1": {value: v2, version: tlsFrontCookieVersion}, "v1 as v2": {value: v1, version: tlsSessionCookieVersion2}} {
		if sealer.openSession(c.value, tlsFrontTestOrigin, now) == nil {
			t.Fatalf("%s: the cookie did not open as itself", name)
		}
		sealed, _ := base64.RawURLEncoding.DecodeString(c.value)
		sealed[0] = c.version
		if opened := sealer.openSession(base64.RawURLEncoding.EncodeToString(sealed), tlsFrontTestOrigin, now); opened != nil {
			t.Errorf("%s opened %+v", name, opened)
		}
		sealed[0] = 3
		if opened := sealer.openSession(base64.RawURLEncoding.EncodeToString(sealed), tlsFrontTestOrigin, now); opened != nil {
			t.Errorf("%s at version 3 opened %+v", name, opened)
		}
	}
}

// A session's value is set in parts of CookiePartByteCount and read back joined in order alone: the parts
// open it in whatever order the Cookie header lists them; the first part alone, a part missing, two parts in each
// other's place, or no first part open nothing; a stale part after a short session's one is never read; and a session
// set where a longer one stood ends each later part the request carried, and no other cookie.
func TestTlsSessionPartsJoinInOrderAlone(t *testing.T) {
	cookieParts := DefaultTlsFrontSettings().sessionCookies()
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), NewId())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 8, 9, 0, 0, 0, time.UTC)
	long := &tlsSession{kind: tlsSessionKindMembers, memberId: NewId(), issueTime: now, expireTime: now.Add(time.Hour),
		chargeGrant: strings.Repeat("g", 2*cookieParts.partByteCount)}
	longValue, err := sealer.sealSession(tlsFrontTestOrigin, long)
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	cookieParts.set(recorder, httptest.NewRequest(http.MethodGet, "/", nil), longValue, 3600)
	parts := (&http.Response{Header: recorder.Header()}).Cookies()
	if len(parts) != 3 {
		t.Fatalf("%d parts", len(parts))
	}
	for index, part := range parts {
		if part.Name != cookieParts.partName(index) || cookieParts.partByteCount < len(part.Value) || part.MaxAge != 3600 {
			t.Errorf("part %d: %s of %d bytes", index, part.Name, len(part.Value))
		}
	}
	open := func(cookies ...*http.Cookie) *tlsSession {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, cookie := range cookies {
			request.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
		}
		return sealer.openSession(cookieParts.value(request), tlsFrontTestOrigin, now)
	}
	if session := open(parts[2], parts[0], parts[1]); session == nil || session.chargeGrant != long.chargeGrant {
		t.Fatal("the parts did not open the session whole")
	}
	for name, cookies := range map[string][]*http.Cookie{
		"the first part alone":   {parts[0]},
		"a part missing":         {parts[0], parts[2]},
		"two parts swapped":      {parts[0], {Name: parts[1].Name, Value: parts[2].Value}, {Name: parts[2].Name, Value: parts[1].Value}},
		"no first part":          {parts[1], parts[2]},
		"a part's value doubled": {parts[0], parts[1], {Name: parts[2].Name, Value: parts[1].Value}},
	} {
		if open(cookies...) != nil {
			t.Errorf("%s opened", name)
		}
	}
	shortValue, err := sealer.sealSession(tlsFrontTestOrigin, &tlsSession{kind: tlsSessionKindMembers, memberId: NewId(), issueTime: now,
		expireTime: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	short := &http.Cookie{Name: tlsSessionCookieName, Value: shortValue}
	if open(short, parts[1], parts[2]) == nil {
		t.Error("a short session did not open beside a longer one's stale parts")
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, part := range append(parts, &http.Cookie{Name: "theme", Value: "dark"}) {
		request.AddCookie(&http.Cookie{Name: part.Name, Value: part.Value})
	}
	recorder = httptest.NewRecorder()
	cookieParts.set(recorder, request, shortValue, 3600)
	set := map[string]*http.Cookie{}
	for _, cookie := range (&http.Response{Header: recorder.Header()}).Cookies() {
		set[cookie.Name] = cookie
	}
	if len(set) != 3 || set[tlsSessionCookieName] == nil || set[tlsSessionCookieName].Value != shortValue {
		t.Fatalf("the short session set %d cookies", len(set))
	}
	for _, part := range parts[1:] {
		if ended := set[part.Name]; ended == nil || ended.Value != "" || 0 <= ended.MaxAge || !ended.Secure || !ended.HttpOnly || ended.Path != "/" {
			t.Errorf("%s was not ended", part.Name)
		}
	}
}

// A pending login round-trips its state, nonce, verifier and return path, and ends at its expiry.
func TestTlsPreLoginRoundTrip(t *testing.T) {
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), NewId())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	preLogin := &tlsPreLogin{expireTime: now.Add(10 * time.Minute), returnPath: "/page?x=1"}
	preLogin.state[0], preLogin.nonce[1], preLogin.verifier[2] = 1, 2, 3
	value, err := sealer.sealPreLogin(tlsFrontTestServerName, "", preLogin)
	if err != nil {
		t.Fatal(err)
	}
	opened := sealer.openPreLogin(value, tlsFrontTestServerName, "", now)
	if opened == nil || opened.state != preLogin.state || opened.nonce != preLogin.nonce || opened.verifier != preLogin.verifier ||
		opened.returnPath != preLogin.returnPath {
		t.Fatalf("opened %+v", opened)
	}
	if sealer.openPreLogin(value, tlsFrontTestServerName, "", now.Add(10*time.Minute)) != nil {
		t.Error("opened at its expiry")
	}
	if sealer.openSession(value, tlsFrontTestServerName, now) != nil {
		t.Error("it opened as a session")
	}
}

// A pending login completes under the audience, and for invited the invite list, it began under alone: members' opens
// under neither accounts nor invited, accounts' under neither of the others, and invited's not against another list.
func TestTlsPreLoginBindsItsAudience(t *testing.T) {
	sealer, err := newTlsSessionSealer(newTlsFrontTestSecrets(), NewId())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.November, 11, 9, 0, 0, 0, time.UTC)
	preLogin := &tlsPreLogin{expireTime: now.Add(10 * time.Minute), returnPath: "/"}
	digest := tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com"})
	otherDigest := tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com", "bo@example.com"})
	bindings := map[string]string{
		"members":         tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, digest),
		"accounts":        tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, digest),
		"invited":         tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_INVITED, digest),
		"invited, edited": tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_INVITED, otherDigest),
	}
	if bindings["members"] != tlsEdgeLoginPreBinding(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, digest) {
		t.Error("members and members-device bind differently")
	}
	for sealedName, sealedBinding := range bindings {
		value, err := sealer.sealPreLogin(tlsFrontTestOrigin, sealedBinding, preLogin)
		if err != nil {
			t.Fatal(err)
		}
		for openedName, openedBinding := range bindings {
			if opened := sealer.openPreLogin(value, tlsFrontTestOrigin, openedBinding, now); (opened != nil) != (sealedName == openedName) {
				t.Errorf("sealed under %s, opened under %s: %t", sealedName, openedName, opened != nil)
			}
		}
	}
}

// An invite list's digest is its hashes' for the origin, in any order, and another for another list or origin.
func TestTlsInviteListDigest(t *testing.T) {
	digest := tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com", "bo@example.com"})
	if tlsInviteListDigest(tlsFrontTestOrigin, []string{"bo@example.com", "ana@example.com"}) != digest {
		t.Error("the order moved the digest")
	}
	for name, other := range map[string][tlsInviteDigestByteCount]byte{
		"one fewer":      tlsInviteListDigest(tlsFrontTestOrigin, []string{"ana@example.com"}),
		"another origin": tlsInviteListDigest(tlsFrontTestOrigin+":8443", []string{"ana@example.com", "bo@example.com"}),
		"none":           tlsInviteListDigest(tlsFrontTestOrigin, nil),
	} {
		if other == digest {
			t.Errorf("%s: the same digest", name)
		}
	}
}

// A locked or failed keychain refuses the sealer and writes nothing over what may be there (D-CORE-15).
func TestTlsSessionSealerNeedsTheKeychain(t *testing.T) {
	for _, getErr := range []error{ErrSidecarStoreLocked, ErrSidecarStoreFailed} {
		secrets := newTlsFrontTestSecrets()
		secrets.getErr = getErr
		if _, err := newTlsSessionSealer(secrets, NewId()); !errors.Is(err, getErr) {
			t.Errorf("%v: %v", getErr, err)
		}
		if len(secrets.values) != 0 {
			t.Errorf("%v: wrote %d records", getErr, len(secrets.values))
		}
	}
	secrets := newTlsFrontTestSecrets()
	secrets.values[tlsFrontSessionRootRecordName] = []byte("short")
	if _, err := newTlsSessionSealer(secrets, NewId()); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a root that does not decode: %v", err)
	}
}
