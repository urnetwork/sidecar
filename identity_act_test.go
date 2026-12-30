package sidecar

// CORE-M2-02: the act's order and rule. Presence comes from the log, never the caller; a failed check signs nothing;
// the check covers the act's exact bytes and each posted statement verifies alone; a kill after the check reposts the
// same bytes; MCP and hooks sign only own-resource filings.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authority as the act reads it: a pin, the presence rule and the live keys, the rest empty.
type testActAuthority struct {
	stateLock sync.Mutex
	pin       *bridge.AuthPin
	// the types the log covers for a signer with a live key
	covered  map[bridge.SignedType]bool
	liveKeys []*bridge.KeyRow
	sidecars map[Id]*AclSidecar
	consents map[[2]Id]bool
	// the members the log holds; none unless a test names them
	roles     map[Id]bridge.MemberRole
	callbacks *CallbackList[SidecarAuthorityEntryFunction]
}

// sidecarId's device is a browser by the log, which takes such a device's key and its signatures only from the key origin's
// own document.
func (self *testActAuthority) markBrowser(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sidecars[sidecarId].Row.Capabilities = configCapabilityBrowser
}

func newTestActAuthority() *testActAuthority {
	chain := sha256.Sum256([]byte("a pin"))
	return &testActAuthority{
		pin:       &bridge.AuthPin{Version: 40, Chain: chain[:]},
		covered:   map[bridge.SignedType]bool{},
		sidecars:  map[Id]*AclSidecar{},
		consents:  map[[2]Id]bool{},
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
}

func (self *testActAuthority) Pin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return proto.Clone(self.pin).(*bridge.AuthPin)
}

func (self *testActAuthority) Admission(sidecarId Id) *AclSidecar {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sidecars[sidecarId]
}

func (self *testActAuthority) MemberDevices(memberId Id) []*AclSidecar {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	devices := []*AclSidecar{}
	for _, admission := range self.sidecars {
		if len(admission.TagIds) == 0 && admission.MemberId == memberId {
			devices = append(devices, admission)
		}
	}
	return devices
}

func (self *testActAuthority) Consented(sidecarId Id, memberId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.consents[[2]Id{sidecarId, memberId}]
}

// The role the test gave the member.
func (self *testActAuthority) MemberRole(memberId Id) (bridge.MemberRole, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	role, known := self.roles[memberId]
	return role, known
}

func (self *testActAuthority) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	return nil
}

func (self *testActAuthority) PresenceRequired(statement *SidecarStatement) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.liveKeys) && self.covered[statement.Type]
}

func (self *testActAuthority) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*bridge.KeyRow{}, self.liveKeys...)
}

func (self *testActAuthority) Cascade(targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	return nil, nil
}

func (self *testActAuthority) ProposedSince(lostAt time.Time) (uint64, time.Time, bool) {
	return 0, time.Time{}, false
}

func (self *testActAuthority) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	callbackId := self.callbacks.Add(callback)
	return func() {
		self.callbacks.Remove(callbackId)
	}
}

// Applies an entry to every callback, in order.
func (self *testActAuthority) apply(entry *SidecarAuthorityEntry) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.pin = proto.Clone(entry.Pin).(*bridge.AuthPin)
	}()
	for _, callback := range self.callbacks.Get() {
		callback(entry)
	}
}

// POST /network/config/delta as a test scripts it: each post's body is kept, and the next answer is taken from
// answers, ok when it runs out. A request with no body, which it does not script (a GET of the storage limits, say),
// answers 404.
type testDeltaApi struct {
	stateLock sync.Mutex
	posts     [][]byte
	// "ok", "lost" (applied, the answer lost), "refused", "away" (the device that holds the store does not answer), or a
	// limit's key: past it
	answers []string
	n       uint64
}

func (self *testDeltaApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body == nil {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(bytes.NewReader(nil)), Header: http.Header{}, Request: request}, nil
	}
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	wire := &sidecarConfigDeltaWire{}
	if err := json.Unmarshal(body, wire); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.posts = append(self.posts, wire.Signed)
	answer := "ok"
	if 0 < len(self.answers) {
		answer = self.answers[0]
		self.answers = self.answers[1:]
	}
	self.n += 1
	n := self.n
	self.stateLock.Unlock()
	respond := func(status int, value any) *http.Response {
		encoded, _ := json.Marshal(value)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}
	}
	chain := sha256.Sum256([]byte{byte(n)})
	switch answer {
	case "lost":
		return nil, errors.New("the answer was lost")
	case "away":
		return nil, &EvsHolderOfflineError{HolderId: Id{7}, Holder: "desk", Err: errors.New("no listener")}
	case "refused":
		return respond(http.StatusForbidden, map[string]any{"error": "The statement fails at the tip.", "code": "config_refused"}), nil
	case AclTlsEndpointsLimitKey, "config_admissions":
		return respond(http.StatusPaymentRequired, &QuotaRefusal{LimitKey: answer, Limit: 1, Used: 1, Upgrade: true}), nil
	}
	return respond(http.StatusOK, &sidecarConfigPinReply{N: 100 + n, Chain: chain[:]}), nil
}

// Has the next posts answered so.
func (self *testDeltaApi) answersNext(answers ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answers = answers
}

// Every post so far.
func (self *testDeltaApi) postsSoFar() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([][]byte{}, self.posts...)
}

// A clock a test moves by hand. Its timers never fire: nothing these tests run waits on one.
type identityTestClock struct {
	stateLock sync.Mutex
	current   time.Time
}

func newIdentityTestClock() *identityTestClock {
	return &identityTestClock{current: time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)}
}

func (self *identityTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

func (self *identityTestClock) After(timeout time.Duration) <-chan time.Time {
	return make(chan time.Time)
}

func (self *identityTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return func() bool { return true }
}

func (self *identityTestClock) advance(timeout time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current = self.current.Add(timeout)
}

// A sidecar with an identity, an installed act authority, and a SidecarApi whose delta route the test scripts, on a
// clock the test moves.
func newActTestSidecar(t *testing.T) (*Sidecar, *testActAuthority, *testDeltaApi) {
	t.Helper()
	sidecar, _, _ := newIdentityTestSidecar(t)
	sidecar.clock = newIdentityTestClock()
	deltaApi := &testDeltaApi{}
	api, err := newSidecarApi(sidecar.settings, deltaApi, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-act-tests")
	sidecar.sidecarApi = api
	authority := newTestActAuthority()
	t.Cleanup(sidecar.InstallAuthority(authority))
	return sidecar, authority, deltaApi
}

func TestStatementDeadlineUsesTheSequencersClock(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	received := device.clock.Now()
	for _, skew := range []time.Duration{-8 * time.Minute, 8 * time.Minute} {
		apiTime := received.Add(skew)
		response := &http.Response{Header: http.Header{"Date": {apiTime.UTC().Format(http.TimeFormat)}}}
		device.sidecarApi.keepApiClock(response, received.Add(-4*time.Second), received)
		act, err := device.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
			SidecarId: act.identity.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		}); err != nil {
			t.Fatal(err)
		}
		want := apiTime.Add(7*24*time.Hour - device.settings.StatementClockMargin).UnixMilli()
		if got := act.statements[0].notAfterMs; got != want {
			t.Fatalf("device skew %s: signed expiry %d, want %d", skew, got, want)
		}
		recovery, err := device.recoveryStatementHeader(act.identity.NetworkId, act.at, rand.Reader)
		if err != nil || recovery.GetNotAfterMs() != want {
			t.Fatalf("device skew %s: recovery expiry %d, want %d: %v", skew, recovery.GetNotAfterMs(), want, err)
		}
	}
}

// Keeps the time a wait was set for, on the device's clock.
type statementClockTestWaits struct {
	Clock
	at time.Time
}

// Notes the time, and never fires.
func (self *statementClockTestWaits) AfterAt(at time.Time) <-chan time.Time {
	self.at = at
	return nil
}

// Notes the time, and never runs function.
func (self *statementClockTestWaits) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	self.at = at
	return func() bool { return true }
}

// A network's key client and its reader key's upkeep date what they sign by the sequencer's clock, so a
// key delivery of a device whose clock runs fast is not ahead of the recipient's, and wait on the device's own.
func TestStatementClockDatesKeyStatements(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	networkId := device.currentIdentity().NetworkId
	device.networkId = &networkId
	device.instance, _ = newIdentityTestSecrets(t, networkId)
	waits := &statementClockTestWaits{Clock: device.clock}
	device.clock = waits
	received := waits.Now()
	for _, skew := range []time.Duration{0, -10 * time.Minute, 10 * time.Minute} {
		if skew != 0 {
			response := &http.Response{Header: http.Header{"Date": {received.Add(skew).UTC().Format(http.TimeFormat)}}}
			device.sidecarApi.keepApiClock(response, received, received)
		}
		group, err := device.GkmGroupClientArgs(nil)
		if err != nil {
			t.Fatal(err)
		}
		upkeep, err := device.GkmUpkeepArgs(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, clockRead := range map[string]func() bool{"key client": group.clockRead, "upkeep": upkeep.clockRead} {
			if read := clockRead(); read != (skew != 0) {
				t.Errorf("sequencer %s ahead: the %s's clock is read %t, want it to follow api's first answer", skew, name, read)
			}
		}
		for name, clock := range map[string]Clock{"key client": group.Clock, "upkeep": upkeep.Clock} {
			if got := clock.Now(); !got.Equal(received.Add(skew)) {
				t.Errorf("sequencer %s ahead: the %s's clock reads %s, want %s", skew, name, got, received.Add(skew))
			}
			due := clock.Now().Add(time.Hour)
			ClockAfterAt(clock, due)
			if want := received.Add(time.Hour); !waits.at.Equal(want) {
				t.Errorf("sequencer %s ahead: the %s waits until %s on the device's clock, want %s", skew, name, waits.at, want)
			}
			waits.at = time.Time{}
			ClockAfterFuncAt(clock, due, func() {})
			if want := received.Add(time.Hour); !waits.at.Equal(want) {
				t.Errorf("sequencer %s ahead: the %s calls at %s on the device's clock, want %s", skew, name, waits.at, want)
			}
		}
	}
}

// A device whose clock is set forward after api's last answer still dates a statement inside the verifier's window, as
// far as §7.4 lets that clock be off, and one that asks for a shorter time keeps it whole.
func TestStatementDeadlineOutlastsAClockStep(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	apiTime := device.clock.Now()
	response := &http.Response{Header: http.Header{"Date": {apiTime.UTC().Format(http.TimeFormat)}}}
	device.sidecarApi.keepApiClock(response, apiTime, apiTime)
	device.clock.(*identityTestClock).advance(time.Minute)
	if got, most := device.statementNotAfterMs(), apiTime.UnixMilli()+configStatementMaxLifetimeMs; most < got {
		t.Fatalf("a clock set a minute forward dates a statement %d ms past the verifier's window", got-most)
	}
	device.settings.StatementTimeout = time.Hour
	if got, want := device.statementNotAfterMs(), apiTime.Add(time.Minute+time.Hour).UnixMilli(); got != want {
		t.Fatalf("an hour's statement is dated %d, want %d", got, want)
	}
}

// A presence key, P-256 as ecdsa-p256-sha256 holds it, registered live for the act authority.
func addTestPresenceKey(t *testing.T, authority *testActAuthority) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keyId := sha256.Sum256(publicKey)
	authority.stateLock.Lock()
	authority.liveKeys = append(authority.liveKeys, &bridge.KeyRow{
		KeyId:     keyId[:],
		Alg:       bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256,
		PublicKey: publicKey,
		Purpose:   bridge.KeyPurpose_KEY_PURPOSE_PRESENCE,
	})
	authority.covered[bridge.SignedType_SIGNED_OWNER_CONFIRM] = true
	authority.covered[bridge.SignedType_SIGNED_SUSPEND] = true
	authority.stateLock.Unlock()
	return key, keyId[:]
}

// The check a presence key's holder runs: its signature over the countersigned bytes, and the bytes it saw.
func testPresenceCheck(t *testing.T, key *ecdsa.PrivateKey, keyId []byte, seen *[]byte) SidecarPresenceCheck {
	return func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		*seen = bytes.Clone(countersignedBytes)
		digest := sha256.Sum256(countersignedBytes)
		signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			return nil, err
		}
		return &bridge.WebAuthnEvidence{KeyId: keyId, Signature: signature}, nil
	}
}

// An act of two covered statements, an OwnerConfirm and a Suspend.
func addTestStatements(t *testing.T, act *sidecarAct) {
	t.Helper()
	if err := act.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, &protocol.OwnerConfirm{SidecarId: NewId().Bytes()}); err != nil {
		t.Fatal(err)
	}
	if err := act.Add(bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: NewId().Bytes(), SuspendId: NewId().Bytes()}); err != nil {
		t.Fatal(err)
	}
}

// D-TEAM-32: whether presence applies comes from the log, so an act the log covers refuses to run without a check, and
// a caller has no way to say it needs none.
func TestPresenceFromLogNotCaller(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	addTestPresenceKey(t, authority)
	act, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	addTestStatements(t, act)
	_, required, err := act.CountersignedBytes()
	if err != nil || !required {
		t.Fatalf("required %v: %v", required, err)
	}
	if _, err := act.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("no check: %v", err)
	}
	if len(deltaApi.postsSoFar()) != 0 {
		t.Error("a statement was posted")
	}

	// the same statements, uncovered once the key is gone, run on the confirmation alone
	authority.stateLock.Lock()
	authority.liveKeys = nil
	authority.stateLock.Unlock()
	uncovered, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	addTestStatements(t, uncovered)
	if _, err := uncovered.Run(t.Context(), nil); err != nil {
		t.Fatalf("no live key: %v", err)
	}
	for _, post := range deltaApi.postsSoFar() {
		signed := &bridge.Signed{}
		proto.Unmarshal(post, signed)
		if signed.GetWebauthn() != nil {
			t.Error("a countersignature the log does not require")
		}
	}
}

// A check that fails, is refused, or answers evidence that does not verify against a live key signs nothing, keeps
// nothing pending and posts nothing.
func TestFailedCheckSignsNothing(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	key, keyId := addTestPresenceKey(t, authority)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var seen []byte
	checks := map[string]SidecarPresenceCheck{
		"refused": func([]byte) (*bridge.WebAuthnEvidence, error) { return nil, errors.New("the person refused") },
		"no evidence": func([]byte) (*bridge.WebAuthnEvidence, error) {
			return &bridge.WebAuthnEvidence{}, nil
		},
		"another key's signature": testPresenceCheck(t, otherKey, keyId, &seen),
		"an unknown key_id":       testPresenceCheck(t, key, []byte("not a registered key"), &seen),
	}
	for name, check := range checks {
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		addTestStatements(t, act)
		if _, err := act.Run(t.Context(), check); !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(deltaApi.postsSoFar()) != 0 {
		t.Error("a statement was posted")
	}
	if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("pending %d: %v", len(pendings), err)
	}
}

// The check is over exactly the act's countersigned bytes, PresenceActBytes over RFC 9162's root of the statements'
// signed bytes, and every statement posted carries a countersignature that verifies alone, as api and every member
// device check it, with its identity signature beside it.
func TestCheckCoversExactBytes(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	key, keyId := addTestPresenceKey(t, authority)
	act, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	addTestStatements(t, act)
	var seen []byte
	pins, err := act.Run(t.Context(), testPresenceCheck(t, key, keyId, &seen))
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 2 {
		t.Fatalf("%d pins", len(pins))
	}
	root, err := bridge.PresenceActRoot(act.digests())
	if err != nil {
		t.Fatal(err)
	}
	identity := sidecar.currentIdentity()
	if want := bridge.PresenceActBytes(identity.SidecarId.Bytes(), 2, root); !bytes.Equal(seen, want) {
		t.Fatal("the check did not cover the act's countersigned bytes")
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 2 {
		t.Fatalf("%d posts", len(posts))
	}
	publicKey := authority.LiveKeys(identity.SidecarId)[0].GetPublicKey()
	for index, post := range posts {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(post, signed); err != nil {
			t.Fatal(err)
		}
		signedType := bridge.SignedType(signed.GetType())
		purpose, _ := sidecarIdentitySignedPurpose(signedType)
		if err := bridge.VerifyPresenceCountersign(signed, purpose, bridge.SignedKeyAlgEcdsaP256, publicKey); err != nil {
			t.Errorf("statement %d's countersignature: %v", index, err)
		}
		if err := bridge.VerifySigned(signed, purpose, signedType, bridge.SignedKeyAlgSigning, identity.IdentityPublicKey); err != nil {
			t.Errorf("statement %d's identity signature: %v", index, err)
		}
		if signed.GetWebauthn().GetActIndex() != uint32(index) || signed.GetWebauthn().GetActSize() != 2 {
			t.Errorf("statement %d's act fields: %+v", index, signed.GetWebauthn())
		}
	}
	if pendings, _ := sidecar.pendingStatements(); len(pendings) != 0 {
		t.Errorf("%d still pending after landing", len(pendings))
	}
}

// §5.6's sign row: a kill, or a lost answer, after the check leaves the signed statements pending, and the next start
// posts the very same bytes, never a new signature, until each lands; a refusal drops its statement.
func TestKillAfterCheckRepostsSameBytes(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	key, keyId := addTestPresenceKey(t, authority)
	act, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	addTestStatements(t, act)
	deltaApi.answers = []string{"lost"}
	var seen []byte
	if _, err := act.Run(t.Context(), testPresenceCheck(t, key, keyId, &seen)); err == nil || errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a lost answer: %v", err)
	}
	pendings, err := sidecar.pendingStatements()
	if err != nil || len(pendings) != 2 {
		t.Fatalf("pending %d: %v", len(pendings), err)
	}
	firstPost := deltaApi.postsSoFar()[0]

	// the restarted daemon posts what is pending, as it was signed
	deltaApi.answers = []string{"ok", "refused"}
	if err := sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 3 {
		t.Fatalf("%d posts", len(posts))
	}
	reposted := false
	for _, post := range posts[1:] {
		if bytes.Equal(post, firstPost) {
			reposted = true
		}
	}
	if !reposted {
		t.Error("the lost statement was not posted again byte for byte")
	}
	if pendings, _ := sidecar.pendingStatements(); len(pendings) != 0 {
		t.Errorf("%d still pending after landing and a refusal", len(pendings))
	}

	// past its not_after a pending statement is dropped, never posted
	late, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := late.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes()}); err != nil {
		t.Fatal(err)
	}
	deltaApi.answers = []string{"lost"}
	late.Run(t.Context(), nil)
	sidecar.clock.(*identityTestClock).advance(sidecar.settings.StatementTimeout + time.Second)
	before := len(deltaApi.postsSoFar())
	if err := sidecar.PostPendingStatements(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(deltaApi.postsSoFar()) != before {
		t.Error("an expired statement was posted")
	}
}

// A grant's activation past the plan's public addresses is over: it is dropped, so it activates nothing later, when another
// address ends. Any other statement at a limit waits for room, as an admission does, and so does a grant's at another limit.
func TestAStatementPastItsLimit(t *testing.T) {
	grantId := bytes.Repeat([]byte{7}, 32)
	activate := &protocol.GrantActivate{GrantId: grantId}
	for _, c := range []struct {
		signedType bridge.SignedType
		statement  proto.Message
		limitKey   string
		over       bool
	}{
		{signedType: bridge.SignedType_SIGNED_GRANT_ACTIVATE, statement: activate, limitKey: AclTlsEndpointsLimitKey, over: true},
		{signedType: bridge.SignedType_SIGNED_GRANT_ACTIVATE, statement: activate, limitKey: "config_admissions"},
		{signedType: bridge.SignedType_SIGNED_REPO_CREATE, statement: &protocol.RepoCreate{RepoId: NewId().Bytes()}, limitKey: "config_admissions"},
	} {
		sidecar, _, deltaApi := newActTestSidecar(t)
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(c.signedType, c.statement); err != nil {
			t.Fatal(err)
		}
		deltaApi.answers = []string{c.limitKey}
		_, err = act.Run(t.Context(), nil)
		limited := (*SidecarApiError)(nil)
		if !errors.As(err, &limited) || limited.QuotaRefusal == nil || limited.QuotaRefusal.LimitKey != c.limitKey || errors.Is(err, ErrSidecarActRefused) != c.over {
			t.Errorf("%v at %s: %v", c.signedType, c.limitKey, err)
		}
		pendings, err := sidecar.pendingStatements()
		if err != nil || (len(pendings) == 0) != c.over {
			t.Errorf("%v at %s: %d pending, %v", c.signedType, c.limitKey, len(pendings), err)
		}
	}
}

// D-CORE-13: mode grants nothing. MCP, a hook and an unconfirmed control call sign no admission, OwnerConfirm, veto or
// revocation.
func TestMcpModeCannotSign(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		act, err := sidecar.newAct(origin)
		if err != nil {
			t.Fatal(err)
		}
		for signedType, statement := range map[bridge.SignedType]proto.Message{
			bridge.SignedType_SIGNED_OWNER_CONFIRM:  &protocol.OwnerConfirm{SidecarId: NewId().Bytes()},
			bridge.SignedType_SIGNED_SIDECAR_ADMIT:  &protocol.SidecarAdmit{SidecarId: NewId().Bytes()},
			bridge.SignedType_SIGNED_RECOVERY_VETO:  &protocol.RecoveryVeto{ProposalId: make([]byte, 32)},
			bridge.SignedType_SIGNED_SIDECAR_REVOKE: &bridge.SidecarRevoke{SidecarId: NewId().Bytes()},
		} {
			if err := act.Add(signedType, statement); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("origin %d, type %#x: %v", origin, int32(signedType), err)
			}
		}
	}
}

// §5.8's own-resource filings sign from any mode.
func TestOwnResourceFilingFromAnyMode(t *testing.T) {
	sidecar, _, deltaApi := newActTestSidecar(t)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, SidecarActConfirmed} {
		act, err := sidecar.newAct(origin)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: NewId().Bytes()}); err != nil {
			t.Fatalf("origin %d: %v", origin, err)
		}
		if _, err := act.Run(t.Context(), nil); err != nil {
			t.Fatalf("origin %d: %v", origin, err)
		}
	}
	if len(deltaApi.postsSoFar()) != 4 {
		t.Errorf("%d posts", len(deltaApi.postsSoFar()))
	}
}

// A statement that landed has the follower read the log on to its entry with no hint of it, and one at an entry that the
// follower has already applied has it read nothing.
func TestALandedStatementHasTheLogFollowed(t *testing.T) {
	sidecar, _, deltaApi := newActTestSidecar(t)
	client := &ConfigClient{wake: make(chan struct{}, 1), position: NewMonitorValue[uint64](101)}
	sidecar.configFollower.Store(&SidecarConfigFollower{client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)})
	// testDeltaApi's entries begin at 101
	for index, wakes := range []int{0, 1} {
		act, err := sidecar.newAct(SidecarActConfirmed)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.Add(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: NewId().Bytes()}); err != nil {
			t.Fatal(err)
		}
		if pins, err := act.Run(t.Context(), nil); err != nil || len(pins) != 1 || pins[0].GetVersion() != uint64(101+index) {
			t.Fatalf("statement %d landed at %v: %v", index, pins, err)
		}
		if len(client.wake) != wakes {
			t.Errorf("after the entry %d the follower was woken %d times", 101+index, len(client.wake))
		}
	}
	if len(deltaApi.postsSoFar()) != 2 {
		t.Errorf("%d posts", len(deltaApi.postsSoFar()))
	}
}

// The device's own filing of its Team's directory and team record signs with nobody asked (§7.5; owner decision 303), and
// nothing else: no other kind, no inbox and no other statement. An act a tool, a hook or an unconfirmed control call begins
// signs neither.
func TestTeamRepoCreateFromTheDevicesOwnFiling(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		for kindNumber := range protocol.RepoKind_name {
			kind := protocol.RepoKind(kindNumber)
			team := kind == protocol.RepoKind_REPO_KIND_DIRECTORY || kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD
			if kind == protocol.RepoKind_REPO_KIND_AGENTS || kind == protocol.RepoKind_REPO_KIND_AGENT {
				// a registration's, which any mode signs
				continue
			}
			for _, own := range []bool{true, false} {
				for _, inbox := range []protocol.RepoInbox{protocol.RepoInbox_REPO_INBOX_NONE, protocol.RepoInbox_REPO_INBOX_TEAM} {
					act, err := sidecar.newAct(origin)
					if err != nil {
						t.Fatal(err)
					}
					act.teamRepo = own
					err = act.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind, Inbox: inbox})
					if signs := own && team && inbox == protocol.RepoInbox_REPO_INBOX_NONE; signs && err != nil || !signs && !errors.Is(err, ErrSidecarActMode) {
						t.Errorf("origin %d, own %t, kind %s, inbox %s: %v", origin, own, kind, inbox, err)
					}
				}
			}
		}
		act, err := sidecar.newAct(origin)
		if err != nil {
			t.Fatal(err)
		}
		act.teamRepo = true
		if err := act.Add(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: NewId().Bytes()}); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d deletes: %v", origin, err)
		}
	}
}

// A device's own filing of itself as an admin of its member's mailbox (§15.7) or vault (§11.12) signs with nobody asked, and
// nothing else: not another device, no removal and no other statement. An act a tool, a hook or an unconfirmed control call
// begins signs none.
func TestMailboxAdminFromTheDevicesOwnFiling(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	self := sidecar.Identity().SidecarId
	add, remove := protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD, protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		for name, mark := range map[string]func(act *sidecarAct){
			"the mailbox's filing": func(act *sidecarAct) { act.mailboxAdmin = true },
			"the vault's filing":   func(act *sidecarAct) { act.vaultAdmin = true },
			"no filing":            nil,
		} {
			for _, admin := range []*protocol.RepoAdmin{
				{SidecarId: self.Bytes(), Change: add},
				{SidecarId: self.Bytes(), Change: remove},
				{SidecarId: NewId().Bytes(), Change: add},
			} {
				act, err := sidecar.newAct(origin)
				if err != nil {
					t.Fatal(err)
				}
				if mark != nil {
					mark(act)
				}
				admin.RepoId = NewId().Bytes()
				err = act.Add(bridge.SignedType_SIGNED_REPO_ADMIN, admin)
				signs := mark != nil && admin.GetChange() == add && bytes.Equal(admin.GetSidecarId(), self.Bytes())
				if signs && err != nil || !signs && !errors.Is(err, ErrSidecarActMode) {
					t.Errorf("origin %d, %s, %v: %v", origin, name, admin, err)
				}
			}
			act, err := sidecar.newAct(origin)
			if err != nil {
				t.Fatal(err)
			}
			if mark != nil {
				mark(act)
			}
			if err := act.Add(bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: NewId().Bytes()}); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("origin %d, %s deletes: %v", origin, name, err)
			}
		}
	}
}

// A device a store left files the general repos its own island starts with, with nobody asked (DESIGN 11.13.1's move row),
// and nothing else: no other kind, no inbox and no other statement, and no act but that filing's own.
func TestLeftRepoCreateFromTheDevicesOwnFiling(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	add := func(own bool, signedType bridge.SignedType, statement proto.Message) error {
		act, err := sidecar.newAct(SidecarActUnconfirmed)
		if err != nil {
			t.Fatal(err)
		}
		act.leftRepo = own
		return act.Add(signedType, statement)
	}
	for kindNumber := range protocol.RepoKind_name {
		kind := protocol.RepoKind(kindNumber)
		if kind == protocol.RepoKind_REPO_KIND_AGENTS || kind == protocol.RepoKind_REPO_KIND_AGENT {
			// a registration's, which any mode signs
			continue
		}
		for _, own := range []bool{true, false} {
			for _, inbox := range []protocol.RepoInbox{protocol.RepoInbox_REPO_INBOX_NONE, protocol.RepoInbox_REPO_INBOX_TEAM} {
				err := add(own, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind, Inbox: inbox})
				signs := own && kind == protocol.RepoKind_REPO_KIND_GENERAL && inbox == protocol.RepoInbox_REPO_INBOX_NONE
				if signs && err != nil || !signs && !errors.Is(err, ErrSidecarActMode) {
					t.Errorf("own %t, kind %s, inbox %s: %v", own, kind, inbox, err)
				}
			}
		}
	}
	if err := add(true, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{RepoId: NewId().Bytes()}); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("the filing deletes: %v", err)
	}
}

// The RepoCreate of the member's agents repo and of an agent's own sign from any mode, as registering an agent makes them
// (DESIGN-COMPUTE §20.4, §20.5). A repo of another kind, an inbox and any other statement on a repo do not, whatever
// type the caller says it is.
func TestAgentRepoCreateFromAnyMode(t *testing.T) {
	sidecar, _, deltaApi := newActTestSidecar(t)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		for _, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT} {
			act, err := sidecar.newAct(origin)
			if err != nil {
				t.Fatal(err)
			}
			if err := act.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: kind}); err != nil {
				t.Fatalf("origin %d, kind %s: %v", origin, kind, err)
			}
			if _, err := act.Run(t.Context(), nil); err != nil {
				t.Fatalf("origin %d, kind %s: %v", origin, kind, err)
			}
		}
		act, err := sidecar.newAct(origin)
		if err != nil {
			t.Fatal(err)
		}
		for kind := range protocol.RepoKind_name {
			create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind(kind)}
			if create.Kind == protocol.RepoKind_REPO_KIND_AGENTS || create.Kind == protocol.RepoKind_REPO_KIND_AGENT {
				create.Inbox = protocol.RepoInbox_REPO_INBOX_TEAM
			}
			if err := act.Add(bridge.SignedType_SIGNED_REPO_CREATE, create); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("origin %d, a repo of kind %s with inbox %s: %v", origin, create.Kind, create.Inbox, err)
			}
		}
		for signedType, statement := range map[bridge.SignedType]proto.Message{
			bridge.SignedType_SIGNED_REPO_GRANT:  &protocol.RepoGrant{RepoId: NewId().Bytes()},
			bridge.SignedType_SIGNED_REPO_DELETE: &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENT},
		} {
			if err := act.Add(signedType, statement); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("origin %d, type %#x: %v", origin, int32(signedType), err)
			}
		}
	}
	if posts := len(deltaApi.postsSoFar()); posts != 6 {
		t.Errorf("%d posts, not the six agent repos", posts)
	}
}

// Every statement but an own-resource filing needs the person's confirmation, and a statement with no header field
// or a type the identity key does not sign as a statement is refused before anything is built.
func TestOtherStatementsNeedConfirm(t *testing.T) {
	sidecar, _, _ := newActTestSidecar(t)
	act, err := sidecar.newAct(SidecarActHook)
	if err != nil {
		t.Fatal(err)
	}
	if err := act.Add(bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{RepoId: NewId().Bytes()}); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a hook's RepoCreate: %v", err)
	}
	confirmed, err := sidecar.newAct(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if err := confirmed.Add(bridge.SignedType_SIGNED_READER_KEY, &protocol.ReaderKey{}); !errors.Is(err, ErrSidecarSignRefused) {
		t.Errorf("a ReaderKey is no statement: %v", err)
	}
	if err := confirmed.Add(bridge.SignedType_SIGNED_OWNER_CONFIRM, &bridge.AuthPin{}); !errors.Is(err, ErrSidecarSignRefused) {
		t.Errorf("a message with no header: %v", err)
	}
	if _, err := confirmed.Run(t.Context(), nil); !errors.Is(err, ErrSidecarActState) {
		t.Errorf("an empty act: %v", err)
	}
	if _, err := (&Sidecar{}).newAct(SidecarActConfirmed); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Errorf("no authority: %v", err)
	}
}
