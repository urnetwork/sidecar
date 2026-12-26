//go:build !sidecar_http && !js

package sidecar

// A pre-approved key's bundle and the enrollment it admits (identity_bundle.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's side of one network's log in memory: it serves the test network's entries a page at a time and appends a
// statement the log takes, refusing any other as api does.
type testEnrollLog struct {
	stateLock sync.Mutex
	net       *testConfigNet
	// what it answers in place of the log's own, zero for none
	pageLength int
	through    uint64
	genesis    []byte
	refusal    *testApiRefusal
	// the next reads' answers, "lost" or "away", api's 503, its own when they run out; how many reads came; and told as
	// each comes
	readAnswers []string
	readCount   int
	onRead      func()
	// told as each statement comes, before it is judged
	onAppend func()
	// the statements it holds, each with its entry's position
	held map[string]uint64
}

// A network of networkId whose owner's member owns the tags ci and deploy, its log's times the present's.
func newTestEnrollLog(t *testing.T, networkId Id) *testEnrollLog {
	t.Helper()
	return &testEnrollLog{net: newTestConfigNetId(t, networkId, time.Now().Add(-time.Hour).UnixMilli()), held: map[string]uint64{}}
}

// newTestConfigNetAt's network under networkId.
func newTestConfigNetId(t *testing.T, networkId Id, startMs int64) *testConfigNet {
	t.Helper()
	net := newTestConfigNetOfId(t, networkId, testConfigLogSettings(), startMs)
	net.withTagOwner(testConfigId("tag ci"), net.ownerMemberId)
	net.withTagOwner(testConfigId("tag deploy"), net.ownerMemberId)
	return net
}

// GET /network/config/projection's answer.
func (self *testEnrollLog) projection(afterText string) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readCount += 1
	if self.onRead != nil {
		self.onRead()
	}
	if 0 < len(self.readAnswers) {
		answer := self.readAnswers[0]
		self.readAnswers = self.readAnswers[1:]
		if answer == "lost" {
			return nil, errors.New("the answer was lost")
		}
		return testApiAnswer(http.StatusServiceUnavailable, map[string]string{"error": "synthetic away", "code": "unavailable"})
	}
	if self.refusal != nil {
		return testApiAnswer(self.refusal.status, map[string]string{"error": "synthetic refusal", "code": self.refusal.code})
	}
	after, _ := strconv.ParseUint(afterText, 10, 64)
	entries := self.net.entries
	if self.through != 0 {
		entries = entries[:self.through]
	}
	tip := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entries[len(entries)-1], tip); err != nil {
		return nil, err
	}
	chain, err := bridge.AuthChainDigest(tip.GetN(), tip.GetPrevChain(), tip.GetKind(), tip.GetTimeMs(), tip.GetBody())
	if err != nil {
		return nil, err
	}
	reply := &sidecarConfigProjectionReply{Entries: entries[min(after, uint64(len(entries))):], Tip: &sidecarConfigPinReply{N: tip.GetN(), Chain: chain[:]}}
	if self.pageLength != 0 && self.pageLength < len(reply.Entries) {
		reply.Entries, reply.More = reply.Entries[:self.pageLength], true
	}
	if after == 0 {
		reply.Genesis = self.net.signedGenesis
		if self.genesis != nil {
			reply.Genesis = self.genesis
		}
	}
	for _, rows := range self.net.source.rows {
		reply.Rows = append(reply.Rows, rows)
	}
	return testApiAnswer(http.StatusOK, reply)
}

// POST /network/config/delta's answer: the statement judged at the tip and appended, or a held one's entry again.
func (self *testEnrollLog) append(signed []byte) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.onAppend != nil {
		self.onAppend()
	}
	if n, ok := self.held[string(signed)]; ok {
		return testApiAnswer(http.StatusOK, map[string]any{"n": n, "chain": make([]byte, sha256.Size)})
	}
	self.net.timeMs = max(self.net.timeMs, time.Now().UnixMilli())
	if verdict := self.net.log.Check(signed, self.net.timeMs+1000); !verdict.Accepted() {
		return testApiAnswer(http.StatusForbidden, map[string]string{"error": "refused at the tip", "code": "config_refused"})
	}
	verdict := self.net.push(self.net.makeEntry(bridge.AuthEntryKindStatement, signed))
	self.held[string(signed)] = verdict.Pin.GetVersion()
	return testApiAnswer(http.StatusOK, map[string]any{"n": verdict.Pin.GetVersion(), "chain": verdict.Pin.GetChain()})
}

// A Delegation of the network's owner for maxAdmits agents of the tag ci, and the bundle a pre-approved key of it
// carries, its head the log's own.
func (self *testEnrollLog) preApproved(t *testing.T, label string, maxAdmits uint32) (*testConfigDelegation, *AuthKeyBundle) {
	t.Helper()
	net := self.net
	readerSeed := sha256.Sum256([]byte("bundle test reader seed " + label))
	readerKey, err := LoadGkmDelegationKey(readerSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	ci := testConfigId("tag ci")
	statement, delegation := net.delegationStatement(label, []Id{ci}, maxAdmits, net.timeMs+30*24*60*60*1000)
	statement.ReaderXwingPublicKey = readerKey.PublicKey().Bytes()
	posted := net.mustPost(net.owner, bridge.SignedType_SIGNED_DELEGATION, statement)
	delegation.id = bytes.Clone(posted.StatementId[:])
	genesisSha256 := bridge.GenesisChain(net.signedGenesis)
	return delegation, &AuthKeyBundle{
		GenesisSha256:         genesisSha256[:],
		HeadVersion:           net.n,
		HeadChain:             bytes.Clone(net.chain[:]),
		DelegationId:          bytes.Clone(delegation.id),
		DelegationSigningSeed: bytes.Clone(delegation.seed),
		DelegationReaderSeed:  readerSeed[:],
		TagIds:                [][]byte{ci.Bytes()},
	}
}

// The key a person holds, its bundle after the #.
func testBundleKey(t *testing.T, bundle *AuthKeyBundle) string {
	t.Helper()
	text, err := formatAuthKey(testAuthKeyBearer(), bundle)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// An enrollment's world whose api serves a log.
func newTestBundleWorld(t *testing.T) *testEnrollWorld {
	t.Helper()
	world := newTestEnrollWorld(t)
	world.api.log = newTestEnrollLog(t, world.api.networkId)
	world.sidecar.settings.Bundle.RetryInterval = time.Millisecond
	world.sidecar.settings.Bundle.RetryMaxInterval = time.Millisecond
	return world
}

// The enrolled device's id, from the instance's record.
func testEnrolledSidecarId(t *testing.T, world *testEnrollWorld) Id {
	t.Helper()
	records := world.instance.Networks()
	if len(records) != 1 {
		t.Fatalf("%d networks", len(records))
	}
	return records[0].SidecarId
}

// START-3, §5.6, §7.8, C-03: a pre-approved key's device admits itself, on a log it reads in several pages: one
// SidecarAdmit by the Delegation, carrying exactly its tags and not_after, on the log its key names, posted only once
// the device is enrolled on disk; the reader seed is what stays, the signing seed is nowhere, and neither seed nor the
// bundle is in a request or a log line.
func TestAPreApprovedKeyAdmitsItsDevice(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	log.pageLength = 1
	key := testBundleKey(t, bundle)
	committed := false
	log.onAppend = func() {
		names, err := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace).List(sidecarPendingStatementPrefix)
		committed = len(world.instance.Networks()) == 1 && err == nil && len(names) == 1
	}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	if !committed {
		t.Error("the admission was posted before the enrollment and its record were kept")
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	state := log.net.log.State()
	row := state.SidecarRow(identity.SidecarId)
	if row == nil || !bytes.Equal(row.GetDelegationId(), delegation.id) || row.GetNotAfter() != delegation.notAfter || row.GetEphemeral() ||
		len(row.GetTagIds()) != 1 || !bytes.Equal(row.GetTagIds()[0], delegation.tagIds[0].Bytes()) || !state.IdentityKeyMatches(identity.SidecarId, identity.IdentityPublicKey) {
		t.Fatalf("the admission's row %+v", row)
	}
	if admissions := state.Delegation(delegation.id).GetAdmissions(); admissions != 1 {
		t.Errorf("%d admissions", admissions)
	}
	anchor, err := world.sidecar.Anchor()
	if err != nil || anchor.Source != SidecarAnchorAuthKey || !bytes.Equal(anchor.GenesisSha256, bundle.GenesisSha256) || anchor.Head.GetVersion() != bundle.HeadVersion {
		t.Errorf("the anchor %+v: %v", anchor, err)
	}
	privateKey, err := world.sidecar.delegationPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	wantKey, _ := LoadGkmDelegationKey(bundle.DelegationReaderSeed)
	if !bytes.Equal(privateKey.PublicKey().Bytes(), wantKey.PublicKey().Bytes()) {
		t.Error("another reader key was kept")
	}
	secrets := world.sidecar.currentCoreSecrets()
	names, err := secrets.List("")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		value, _ := secrets.Get(name)
		if strings.HasPrefix(name, sidecarPendingStatementPrefix) || bytes.Contains(value, delegation.seed) {
			t.Errorf("%s stays in the keychain", name)
		}
	}
	everything := world.api.everythingSent() + world.log.text()
	for _, secret := range [][]byte{delegation.seed, bundle.DelegationReaderSeed} {
		for _, needle := range []string{string(secret), hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret)} {
			if strings.Contains(everything, needle) {
				t.Error("a seed left the device")
			}
		}
	}
	if strings.Contains(everything, key[strings.Index(key, "#")+1:]) || strings.Contains(world.api.everythingSent(), "#") {
		t.Error("the bundle left the device")
	}
}

// A reusable key's second device admits itself while the Delegation has admissions left; one more use signs nothing.
// An ephemeral key's device's row carries its mark and the Delegation's not_after, no other; the mark is the key's, so a
// device that keeps no state on a key that is not ephemeral is admitted without it.
func TestAPreApprovedKeyAdmitsAsManyAsItsDelegation(t *testing.T) {
	first := newTestBundleWorld(t)
	log := first.api.log
	delegation, bundle := log.preApproved(t, "ci", 2)
	key := testBundleKey(t, bundle)
	first.api.closeCapability = "synthetic-close-capability"
	if err := first.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key, Ephemeral: true}); err != nil {
		t.Fatal(err)
	}
	row := log.net.log.State().SidecarRow(testEnrolledSidecarId(t, first))
	if !row.GetEphemeral() || row.GetNotAfter() != delegation.notAfter || !bytes.Equal(row.GetDelegationId(), delegation.id) {
		t.Errorf("the ephemeral device's row %+v", row)
	}
	for i, want := range []error{nil, ErrSidecarDelegationAdmit} {
		world := newTestEnrollWorld(t)
		world.api.networkId, world.api.log = first.api.networkId, log
		if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key, Ephemeral: true}); !errors.Is(err, want) {
			t.Fatalf("use %d: %v, want %v", i+2, err, want)
		}
		if want == nil && log.net.log.State().SidecarRow(testEnrolledSidecarId(t, world)).GetEphemeral() {
			t.Error("a key that is not ephemeral admitted an ephemeral device")
		}
	}
	if admissions := log.net.log.State().Delegation(delegation.id).GetAdmissions(); admissions != 2 {
		t.Errorf("%d admissions of 2", admissions)
	}
}

// Every refusal before the enrollment is kept: nothing signed is posted, the log holds no admission, nothing is on the
// disk, the new client is removed, and the bundle's seeds are zero.
func TestAPreApprovedKeysRefusalsKeepNothing(t *testing.T) {
	day := int64(24 * 60 * 60 * 1000)
	for name, test := range map[string]struct {
		edit func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle)
		want error
	}{
		"another genesis in the key": {want: ErrSidecarAnchorMismatch, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			genesis := sha256.Sum256([]byte("another network's genesis"))
			bundle.GenesisSha256 = genesis[:]
		}},
		"another genesis served": {want: ErrSidecarAnchorMismatch, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			log.genesis = newTestConfigNetOf(t, "another network").signedGenesis
		}},
		"a log below the key's head": {want: ErrSidecarAnchorMismatch, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			log.through = bundle.HeadVersion - 1
		}},
		"another chain at the key's head": {want: ErrSidecarAnchorMismatch, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			chain := sha256.Sum256([]byte("another chain"))
			bundle.HeadChain = chain[:]
			log.net.delegate(log.net.owner, "a later entry", []Id{testConfigId("tag ci")}, 1, log.net.timeMs+day)
		}},
		"a revoked Delegation": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, log.net.delegationRevoke(delegation.id, 0))
		}},
		"a Delegation past its not_after": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			log.net.timeMs = delegation.notAfter
			log.net.tick(&bridge.ApiTick{})
		}},
		"a used Delegation": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			agent := log.net.device("an earlier agent", Id{})
			if verdict := log.net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, log.net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
				t.Fatal(verdict.Refusal)
			}
		}},
		"a Delegation the log does not hold": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			id := sha256.Sum256(delegation.id)
			bundle.DelegationId = id[:]
		}},
		"wider tags": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			bundle.TagIds = append(bundle.TagIds, testConfigId("tag deploy").Bytes())
		}},
		"other tags": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			bundle.TagIds = [][]byte{testConfigId("tag deploy").Bytes()}
		}},
		"a tag named twice": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			bundle.TagIds = append(bundle.TagIds, bundle.TagIds[0])
		}},
		"another key's seed": {want: ErrSidecarDelegationAdmit, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			bundle.DelegationSigningSeed = bytes.Repeat([]byte{0x33}, authKeySeedByteCount)
		}},
		"no tags": {want: ErrSidecarEnrollBundle, edit: func(t *testing.T, log *testEnrollLog, delegation *testConfigDelegation, bundle *AuthKeyBundle) {
			bundle.TagIds = nil
		}},
	} {
		world := newTestBundleWorld(t)
		log := world.api.log
		delegation, bundle := log.preApproved(t, "ci", 1)
		test.edit(t, log, delegation, bundle)
		admissions := log.net.log.State().Delegation(delegation.id).GetAdmissions()
		before := backendSnapshot(t, world.backend)
		signingSeed, readerSeed := bundle.DelegationSigningSeed, bundle.DelegationReaderSeed
		err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer(), Bundle: bundle})
		if !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", name, err, test.want)
		}
		if !bytes.Equal(signingSeed, make([]byte, authKeySeedByteCount)) || !bytes.Equal(readerSeed, make([]byte, authKeySeedByteCount)) {
			t.Errorf("%s: a seed was not erased", name)
		}
		if len(world.api.deltaPosts) != 0 || log.net.log.State().Delegation(delegation.id).GetAdmissions() != admissions {
			t.Errorf("%s: an admission was posted", name)
		}
		if !snapshotsEqual(before, backendSnapshot(t, world.backend)) || len(world.instance.Networks()) != 0 {
			t.Errorf("%s: something was kept", name)
		}
		if len(world.api.removed) != len(world.api.clients) {
			t.Errorf("%s: %d clients enrolled and %d removed", name, len(world.api.clients), len(world.api.removed))
		}
	}
}

// Waits for the first generation to run and for its own repost of what was pending at its start to end.
func awaitTestBundleRepost(t *testing.T, world *testEnrollWorld) {
	t.Helper()
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	for {
		// the status names the generation before it is published
		number, changed := world.sidecar.runningGenerationNumber.Get()
		if number == 1 {
			break
		}
		<-changed
	}
	<-world.sidecar.runningGeneration().pendingDone
}

// A crash or a lost answer between the enrollment and its admission: the signed bytes stay with the enrollment, and
// the device's next start posts the same ones, once on the log, though the signing seed is long gone.
func TestAPreApprovedKeysAdmissionSurvivesACrash(t *testing.T) {
	backend := NewSidecarMemoryBackend()
	world := newTestEnrollWorldOn(t, backend)
	world.api.log = newTestEnrollLog(t, world.api.networkId)
	// one post by the enrollment, one as its generation starts, and none after
	world.sidecar.settings.Bundle.RetryInterval = time.Hour
	world.sidecar.settings.Bundle.RetryMaxInterval = time.Hour
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	// the enrollment's own post and its generation's first one go unanswered
	world.api.deltaAnswers = []string{"lost", "lost"}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	awaitTestBundleRepost(t, world)
	if admissions := log.net.log.State().Delegation(delegation.id).GetAdmissions(); admissions != 0 {
		t.Fatalf("%d admissions before the restart", admissions)
	}
	if err := world.sidecar.PostPendingStatements(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(world.api.deltaPosts) != 3 {
		t.Fatalf("%d posts", len(world.api.deltaPosts))
	}
	for i, post := range world.api.deltaPosts {
		if !bytes.Equal(post, world.api.deltaPosts[0]) {
			t.Errorf("post %d is another statement", i)
		}
	}
	state := log.net.log.State()
	if state.Delegation(delegation.id).GetAdmissions() != 1 || state.SidecarRow(world.sidecar.currentIdentity().SidecarId) == nil {
		t.Error("the device is not admitted once")
	}
	if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d pending: %v", len(pendings), err)
	}
}

// An api away for longer than the enrollment waits: the enrollment succeeds, and the running device posts the same
// admission until the log takes it, with no restart. A log that is being restored refuses nothing.
func TestAPreApprovedKeysAdmissionLandsOnceApiAnswers(t *testing.T) {
	world := newTestBundleWorld(t)
	world.sidecar.settings.Bundle.PostTimeout = 20 * time.Millisecond
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	// more than the enrollment's own tries, 20 at the most, and its generation's one
	for range 20 {
		world.api.deltaAnswers = append(world.api.deltaAnswers, "restoring", "lost")
	}
	unanswered := len(world.api.deltaAnswers)
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	awaitTestBundleRepost(t, world)
	select {
	case <-world.sidecar.runningGeneration().admissionDone:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the admission is still posted")
	}
	if len(world.api.deltaPosts) != unanswered+1 {
		t.Errorf("%d posts for %d unanswered", len(world.api.deltaPosts), unanswered)
	}
	for i, post := range world.api.deltaPosts {
		if !bytes.Equal(post, world.api.deltaPosts[0]) {
			t.Errorf("post %d is another statement", i)
		}
	}
	state := log.net.log.State()
	if state.Delegation(delegation.id).GetAdmissions() != 1 || state.SidecarRow(world.sidecar.currentIdentity().SidecarId) == nil {
		t.Error("the device is not admitted once")
	}
	if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d pending: %v", len(pendings), err)
	}
}

// Marks an enrollment's context, and so each request the enrollment itself makes.
type testEnrollmentRequestKey struct{}

// A transport that never answers a post of an admission by the enrollment, and says whether one could wait past limit. The
// generation's own posts go through.
type testUnansweredAdmissionTransport struct {
	http.RoundTripper
	limit     time.Duration
	unbounded atomic.Bool
}

// Holds an enrollment's post until its context ends. One that would wait longer than limit fails at once, for the test to
// say so without the wait.
func (self *testUnansweredAdmissionTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/network/config/delta" || request.Context().Value(testEnrollmentRequestKey{}) == nil {
		return self.RoundTripper.RoundTrip(request)
	}
	if deadline, ok := request.Context().Deadline(); !ok || self.limit < time.Until(deadline) {
		self.unbounded.Store(true)
		return nil, errors.New("synthetic: the post waits past the enrollment's bound")
	}
	<-request.Context().Done()
	return nil, request.Context().Err()
}

// An admission's post that nobody answers, on a connection that stays open, ends the enrollment's wait at PostTimeout like
// a lost one: the device is enrolled, and its generation posts the admission.
func TestAPreApprovedKeysHangingPostEndsWithItsTimeout(t *testing.T) {
	world := newTestBundleWorld(t)
	world.sidecar.settings.Bundle.PostTimeout = 100 * time.Millisecond
	transport := &testUnansweredAdmissionTransport{RoundTripper: world.api, limit: world.sidecar.settings.Bundle.PostTimeout}
	world.sidecar.sidecarApi.setTransport(transport)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	ctx := context.WithValue(t.Context(), testEnrollmentRequestKey{}, true)
	if err := world.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	if transport.unbounded.Load() {
		t.Error("the enrollment waits past its PostTimeout for one post")
	}
	awaitTestBundleRepost(t, world)
	select {
	case <-world.sidecar.runningGeneration().admissionDone:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the admission is still posted")
	}
	state := log.net.log.State()
	if state.Delegation(delegation.id).GetAdmissions() != 1 || state.SidecarRow(world.sidecar.currentIdentity().SidecarId) == nil {
		t.Error("the device is not admitted once")
	}
}

// A read of the log that api did not answer is asked again, since the key's use is spent: the device is admitted by its
// one client. A log no read reaches in LogTimeout, and one api refuses, once asked, end the enrollment, its client
// removed.
func TestAPreApprovedKeyOutlivesALostRead(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	log.pageLength = 1
	log.readAnswers = []string{"lost", "away", "lost"}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	if len(world.api.clients) != 1 || len(world.api.removed) != 0 || log.net.log.State().Delegation(delegation.id).GetAdmissions() != 1 {
		t.Errorf("%d clients, %d removed, the admissions %d", len(world.api.clients), len(world.api.removed), log.net.log.State().Delegation(delegation.id).GetAdmissions())
	}

	world = newTestBundleWorld(t)
	log = world.api.log
	world.sidecar.settings.Bundle.LogTimeout = 20 * time.Millisecond
	_, bundle = log.preApproved(t, "ci", 1)
	for range 1000 {
		log.readAnswers = append(log.readAnswers, "away")
	}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err == nil {
		t.Error("a log nothing answered for admitted a device")
	}
	if len(world.api.removed) != 1 || len(world.instance.Networks()) != 0 {
		t.Errorf("api away: %d removed, %d networks", len(world.api.removed), len(world.instance.Networks()))
	}

	world = newTestBundleWorld(t)
	log = world.api.log
	_, bundle = log.preApproved(t, "ci", 1)
	log.refusal = &testApiRefusal{status: http.StatusForbidden, code: "forbidden"}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err == nil {
		t.Error("a refused log admitted a device")
	}
	if log.readCount != 1 || len(world.api.removed) != 1 {
		t.Errorf("a refused read: %d reads, %d removed", log.readCount, len(world.api.removed))
	}
}

// A real transport's answer to a request whose context has ended: none.
type testEndedContextTransport struct {
	http.RoundTripper
}

// No answer to a request whose context ended.
func (self testEndedContextTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	return self.RoundTripper.RoundTrip(request)
}

// A caller that is gone while the log is read, as a local request past its bound: nothing is kept and the client the key
// minted is removed all the same. The default bounds end an enrollment within a local request's.
func TestAPreApprovedKeysGoneCallerLeavesNoClient(t *testing.T) {
	world := newTestBundleWorld(t)
	world.sidecar.sidecarApi.setTransport(testEndedContextTransport{RoundTripper: world.api})
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log.readAnswers = []string{"lost"}
	log.onRead = cancel
	if err := world.sidecar.Enroll(ctx, &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err == nil {
		t.Fatal("a gone caller enrolled")
	}
	if len(world.api.clients) != 1 || len(world.api.removed) != 1 || world.api.removed[0] != world.api.clients[0] {
		t.Errorf("%d clients enrolled and %d removed", len(world.api.clients), len(world.api.removed))
	}
	if len(world.instance.Networks()) != 0 || len(world.api.deltaPosts) != 0 || log.net.log.State().Delegation(delegation.id).GetAdmissions() != 0 {
		t.Error("something was kept or posted")
	}
	bounds := DefaultSidecarBundleSettings()
	if bound := DefaultSidecarSettings().LocalSettings.RequestTimeout; bound <= bounds.LogTimeout+bounds.PostTimeout {
		t.Errorf("an enrollment's %s and %s are not within a local request's %s", bounds.LogTimeout, bounds.PostTimeout, bound)
	}
}

// A medium that refuses the next commit of sidecar.json, as a kill just before it.
type testCommitFaultBackend struct {
	SidecarStoreBackend
	stateLock sync.Mutex
	armed     bool
}

// Has the next commit refused.
func (self *testCommitFaultBackend) arm() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.armed = true
}

// A file whose rename the backend may refuse.
func (self *testCommitFaultBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.SidecarStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &testCommitFaultFile{SidecarStoreBackendFile: file, backend: self}, nil
}

// A file whose rename onto state.json fails once while its backend is armed, as a process that ends right before its
// commit.
type testCommitFaultFile struct {
	SidecarStoreBackendFile
	backend *testCommitFaultBackend
}

// Refuses the one rename onto state.json that is armed.
func (self *testCommitFaultFile) Rename(path string) error {
	self.backend.stateLock.Lock()
	refused := self.backend.armed && path == stateJsonPath
	if refused {
		self.backend.armed = false
	}
	self.backend.stateLock.Unlock()
	if refused {
		return errors.New("a synthetic kill before the commit")
	}
	return self.SidecarStoreBackendFile.Rename(path)
}

// An enrollment that ended after its keychain writes and before its commit leaves an anchor, a reader seed and a signed
// admission of a sidecar that never was. The next key's enrollment stands on its own: another head is no mismatch, a
// plain key brings no anchor, and the old admission is never posted, so it spends no use and admits no ghost.
func TestAKilledEnrollmentLeavesTheNextKeyNothing(t *testing.T) {
	for _, plain := range []bool{false, true} {
		backend := &testCommitFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
		world := newTestEnrollWorldOn(t, backend)
		world.api.log = newTestEnrollLog(t, world.api.networkId)
		log := world.api.log
		killed, bundle := log.preApproved(t, "killed", 1)
		backend.arm()
		if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err == nil {
			t.Fatal("an enrollment that was not committed succeeded")
		}
		secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
		if names, err := secrets.List(sidecarPendingStatementPrefix); err != nil || len(names) != 1 || len(world.api.deltaPosts) != 0 {
			t.Fatalf("the killed enrollment kept %v and posted %d: %v", names, len(world.api.deltaPosts), err)
		}

		next, nextBundle := log.preApproved(t, "next", 1)
		key, admitted := testBundleKey(t, nextBundle), uint32(1)
		if plain {
			key, admitted = testAuthKeyBearer(), 0
		}
		if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key}); err != nil {
			t.Fatalf("plain %t: %v", plain, err)
		}
		awaitTestBundleRepost(t, world)
		// the enrollment and its generation's start may each post the admission, the same bytes, which the log takes once
		state, posts := log.net.log.State(), world.api.deltaPosts
		otherPosted := slices.ContainsFunc(posts, func(post []byte) bool { return !bytes.Equal(post, posts[0]) })
		if state.Delegation(killed.id).GetAdmissions() != 0 || state.Delegation(next.id).GetAdmissions() != admitted ||
			len(posts) < int(admitted) || 2*int(admitted) < len(posts) || otherPosted {
			t.Errorf("plain %t: %d killed and %d next admissions of %d posts", plain, state.Delegation(killed.id).GetAdmissions(),
				state.Delegation(next.id).GetAdmissions(), len(world.api.deltaPosts))
		}
		anchor, err := world.sidecar.Anchor()
		_, keyErr := world.sidecar.delegationPrivateKey()
		if plain {
			if !errors.Is(err, ErrSidecarStoreAbsent) || !errors.Is(keyErr, ErrGkmKeyMissing) {
				t.Errorf("a plain key's device holds the anchor %+v, %v, and a reader key, %v", anchor, err, keyErr)
			}
		} else if err != nil || anchor.Head.GetVersion() != nextBundle.HeadVersion || keyErr != nil {
			t.Errorf("the next key's anchor %+v: %v, %v", anchor, err, keyErr)
		}
	}
}

// A log that refuses the posted admission, as when its Delegation ends in between, leaves the device enrolled and not
// admitted, which Enroll says; nothing is posted again.
func TestAPreApprovedKeysRefusedAdmissionIsNotRetried(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 1)
	revoked := false
	log.onAppend = func() {
		if !revoked {
			revoked = true
			log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_DELEGATION_REVOKE, log.net.delegationRevoke(delegation.id, 0))
		}
	}
	err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)})
	if !errors.Is(err, ErrSidecarBundleRefused) {
		t.Fatalf("%v", err)
	}
	awaitTestBundleRepost(t, world)
	if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Errorf("%d pending: %v", len(pendings), err)
	}
	if log.net.log.State().SidecarRow(world.sidecar.currentIdentity().SidecarId) != nil {
		t.Error("the refused device is admitted")
	}
}

// A re-enrollment keeps the device's identity and admission, so its key's bundle signs nothing; one of another
// network's genesis is refused before anything is sent.
func TestAReenrollmentSignsNothingByItsBundle(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 5)
	key := testBundleKey(t, bundle)
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	awaitTestBundleRepost(t, world)
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	genesis := sha256.Sum256([]byte("another network's genesis"))
	other := bundle.clone()
	other.GenesisSha256 = genesis[:]
	enrolled := len(world.api.clients)
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, other)}); !errors.Is(err, ErrSidecarAnchorMismatch) {
		t.Fatalf("another genesis: %v", err)
	}
	if len(world.api.clients) != enrolled {
		t.Error("another genesis reached api")
	}
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: key}); err != nil {
		t.Fatal(err)
	}
	if admissions := log.net.log.State().Delegation(delegation.id).GetAdmissions(); admissions != 1 {
		t.Errorf("%d admissions", admissions)
	}
}

// A device that recorded no anchor, enrolled by a plain key, takes the one its next key names, though the bundle signs
// nothing: another network's genesis is refused from then on.
func TestAReenrollmentRecordsItsKeysAnchor(t *testing.T) {
	world := newTestBundleWorld(t)
	log := world.api.log
	delegation, bundle := log.preApproved(t, "ci", 5)
	if err := world.enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	awaitTestBundleRepost(t, world)
	if _, err := world.sidecar.Anchor(); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("a plain key brought an anchor: %v", err)
	}
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	if err := world.sidecar.Enroll(context.Background(), &SidecarEnrollCredential{AuthKey: testBundleKey(t, bundle)}); err != nil {
		t.Fatal(err)
	}
	anchor, err := world.sidecar.Anchor()
	if err != nil || anchor.Source != SidecarAnchorAuthKey || !bytes.Equal(anchor.GenesisSha256, bundle.GenesisSha256) || anchor.Head.GetVersion() != bundle.HeadVersion {
		t.Errorf("the anchor %+v: %v", anchor, err)
	}
	if admissions := log.net.log.State().Delegation(delegation.id).GetAdmissions(); admissions != 0 || len(world.api.deltaPosts) != 0 {
		t.Errorf("%d admissions, %d posts", admissions, len(world.api.deltaPosts))
	}
}
