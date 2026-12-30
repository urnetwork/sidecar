package sidecar

// CORE-M2-06: code-only recovery in §5.6's and §7.9's order, on a test network's real verified log, real sealed
// bindings and real config heads, with fakes of KEYS-M2-24's recovery client and of the head reader. §22.7's admission
// rows: until admitted the device reads only the log and its member's wraps and signs nothing but its admission; §7.9's
// table picks a plain admission or a proposal by the log's own judge; FS-16's forged genesis whose log admits the real
// rotators raises head_alarm (fork) and stops, and so does a forged RecoveryWrap; a code a cascade voided, and the one
// it replaced, recover nothing (QD-1034); an admitted device uploads its ReaderKey, and signs no more, before the
// anchor; a restart resumes the one admission it filed, with the same bytes.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A recovery code's words, from entropy counting up from fill.
func recoverTestWords(t *testing.T, fill byte) string {
	t.Helper()
	code, err := NewRecoveryCode(bytes.NewReader(countingBytes(fill, recoveryCodeByteCount)))
	if err != nil {
		t.Fatal(err)
	}
	words, err := code.Words()
	code.Erase()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(words, " ")
}

// A fresh code of the words, as a person types them.
func recoverTestCode(t *testing.T, words string) *RecoveryCode {
	t.Helper()
	code, err := ParseRecoveryCode(words)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// The keys the words derive.
func recoverTestKeys(t *testing.T, words string) *RecoveryKeys {
	t.Helper()
	keys, err := recoverTestCode(t, words).Keys()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// A test network like newTestConfigNet's, its owner's first device another, so another genesis for the same network
// id, as a forged log carries.
func newRecoverTestNetOwnedBy(t *testing.T, ownerLabel string) *testConfigNet {
	t.Helper()
	self := &testConfigNet{
		t:             t,
		networkId:     testConfigId("network"),
		ownerMemberId: testConfigId("owner member"),
		source:        newTestConfigRowsSource(),
		timeMs:        testConfigStartMs,
		statesAt:      map[uint64]*ConfigState{},
		verdicts:      map[uint64]ConfigVerdict{},
	}
	self.owner = testConfigDevice{sidecarId: testConfigId(ownerLabel), memberId: self.ownerMemberId, key: testConfigDeviceKey(ownerLabel)}
	self.signedGenesis = self.sign(self.owner, bridge.SignedType_SIGNED_GENESIS, &bridge.Genesis{
		NetworkId:              self.networkId.Bytes(),
		ConfigRepoId:           testConfigId("config repo").Bytes(),
		OwnerMemberId:          self.ownerMemberId.Bytes(),
		OwnerSidecarId:         self.owner.sidecarId.Bytes(),
		OwnerIdentityPublicKey: self.owner.publicKey(),
		TimeMs:                 testConfigStartMs,
	})
	self.chain = bridge.GenesisChain(self.signedGenesis)
	log, err := NewConfigLog(testConfigLogSettings(), self.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	self.log = log
	self.statesAt[0] = log.State()
	rows := &bridge.ProjectionRows{
		Members: []*bridge.MemberRow{{MemberId: self.ownerMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}},
		Sidecars: []*bridge.SidecarRow{{
			SidecarId:         self.owner.sidecarId.Bytes(),
			AdmissionSigners:  [][]byte{self.owner.sidecarId.Bytes()},
			IdentityKeySha256: testSigningKeyHash(self.owner.publicKey()),
			IdentityAlg:       configIdentityAlgDouble,
			MemberId:          self.ownerMemberId.Bytes(),
			AdmissionSha256:   self.chain[:],
		}},
	}
	if verdict := self.pushBase(self.owner, rows, 0, 1, 0); !verdict.Accepted() {
		t.Fatalf("base 1: %v", verdict.Refusal)
	}
	return self
}

// §7.9's verified state as the recovering device reads it, over the net's own log: ConfigAuthority's answers, from
// the same ConfigState, and the judge and anchor view this task adds.
type recoverTestAuthority struct {
	world *recoverTestWorld
	// what this device read last, until it reads the log again; nil while it follows
	behind *ConfigState
	// why it cannot read the log now
	unread error
}

var (
	_ SidecarAuthority          = (*recoverTestAuthority)(nil)
	_ SidecarStatementJudge     = (*recoverTestAuthority)(nil)
	_ SidecarRecoveryLogView    = (*recoverTestAuthority)(nil)
	_ SidecarAuthorityProposals = (*recoverTestAuthority)(nil)
	_ SidecarRecoveryEndView    = (*recoverTestAuthority)(nil)
	_ SidecarRecoveryEndView    = (*codeRecoveryAuthority)(nil)

	_ sidecarRecoveryStandingAuthority = (*recoverTestAuthority)(nil)
)

func (self *recoverTestAuthority) state() *ConfigState {
	if self.behind != nil {
		return self.behind
	}
	return self.world.net.log.State()
}

func (self *recoverTestAuthority) Pin() *bridge.AuthPin {
	return self.state().Pin()
}

func (self *recoverTestAuthority) Admission(sidecarId Id) *AclSidecar {
	return configCloneAclSidecar(self.state().Sidecar(sidecarId))
}

func (self *recoverTestAuthority) MemberDevices(memberId Id) []*AclSidecar {
	state := self.state()
	devices := []*AclSidecar{}
	for _, sidecarId := range state.SidecarIds() {
		if rowMemberId, untagged := configRowMember(state.SidecarRow(sidecarId)); untagged && rowMemberId == memberId {
			devices = append(devices, configCloneAclSidecar(state.Sidecar(sidecarId)))
		}
	}
	return devices
}

func (self *recoverTestAuthority) Consented(sidecarId Id, memberId Id) bool {
	acl, err := self.state().Acl()
	return err == nil && acl.ConsentedFor(sidecarId, memberId)
}

func (self *recoverTestAuthority) CurrentBinding(memberId Id) *bridge.RecoveryBindingRow {
	binding := self.state().CurrentBinding(memberId)
	if binding == nil {
		return nil
	}
	return proto.Clone(binding).(*bridge.RecoveryBindingRow)
}

func (self *recoverTestAuthority) PresenceRequired(statement *SidecarStatement) bool {
	return self.state().PresenceRequired(statement)
}

func (self *recoverTestAuthority) LiveKeys(sidecarId Id) []*bridge.KeyRow {
	return self.state().LiveKeys(sidecarId)
}

func (self *recoverTestAuthority) Cascade(targetId Id, sinceN uint64) ([]DeviceRevokeItem, error) {
	return nil, nil
}

func (self *recoverTestAuthority) ProposedSince(lostAt time.Time) (uint64, time.Time, bool) {
	return 0, time.Time{}, false
}

func (self *recoverTestAuthority) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	return func() {}
}

func (self *recoverTestAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	state := self.state()
	if len(proposalId) != sha256.Size {
		return nil
	}
	proposal := state.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil || !proposal.open(state.timeMs) {
		return nil
	}
	return proto.Clone(proposal.row).(*bridge.ProposalRow)
}

// What the authority's state says of the statement, always known.
func (self *recoverTestAuthority) recoveryStanding(statementId []byte) (sidecarRecoveryStanding, bool) {
	return self.state().recoveryStanding(statementId), true
}

func (self *recoverTestAuthority) Settings() *bridge.ProjectionSettings {
	return self.state().Settings()
}

func (self *recoverTestAuthority) JudgeStatement(signedBytes []byte) error {
	return configJudgeStatement(self.world.net.log, signedBytes, self.world.clock.Now())
}

func (self *recoverTestAuthority) RecoveryEnd(filed *SidecarRecoveryFiled) SidecarRecoveryEnd {
	return configRecoveryEnd(self.state(), filed, self.world.clock.Now())
}

func (self *recoverTestAuthority) ReadRecoveryEnd(ctx context.Context, filed *SidecarRecoveryFiled) (SidecarRecoveryEnd, error) {
	if self.unread != nil {
		return SidecarRecoveryEndNone, self.unread
	}
	self.behind = nil
	return self.RecoveryEnd(filed), nil
}

func (self *recoverTestAuthority) RecoveryLog() (*SidecarRecoveryLog, error) {
	return configRecoveryLog(self.world.net.log)
}

// api's delta route over the world's net, judging and appending as its sequencer does: a statement the log refuses
// answers 403 and appends nothing, and a retry of one it holds answers that entry. answers scripts each post: ok,
// lost (appended, the answer lost) or down (nothing appended, 503). Every route asked is kept.
type recoverTestApi struct {
	world *recoverTestWorld

	stateLock sync.Mutex
	routes    []string
	posts     [][]byte
	answers   []string
	landed    map[[sha256.Size]byte]*bridge.AuthPin
}

func (self *recoverTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	request.Body.Close()
	if err != nil {
		return nil, err
	}
	respond := func(status int, value any) *http.Response {
		encoded, _ := json.Marshal(value)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routes = append(self.routes, request.Method+" "+request.URL.Path)
	if request.URL.Path != "/network/config/delta" {
		return respond(http.StatusNotFound, map[string]any{"error": "No such route.", "code": "not_found"}), nil
	}
	answer := "ok"
	if 0 < len(self.answers) {
		answer, self.answers = self.answers[0], self.answers[1:]
	}
	wire := &sidecarConfigDeltaWire{}
	if err := json.Unmarshal(body, wire); err != nil {
		return nil, err
	}
	self.posts = append(self.posts, wire.Signed)
	if answer == "conflict" {
		return respond(http.StatusConflict, map[string]any{"error": "Not now.", "code": "config_conflict"}), nil
	}
	if answer == "down" {
		return respond(http.StatusServiceUnavailable, map[string]any{"error": "The log is unavailable.", "code": "unavailable"}), nil
	}
	if answer == "refused" {
		return respond(http.StatusForbidden, map[string]any{"error": "The statement fails at the tip.", "code": "config_refused"}), nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(wire.Signed, signed); err != nil {
		return nil, err
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, _ := ConfigStatementPurpose(signedType)
	statementId := bridge.SignedBytesSha256(purpose, signedType, signed.GetBody())
	pin := self.landed[statementId]
	if pin == nil {
		net := self.world.net
		if verdict := net.log.Check(wire.Signed, net.timeMs+1000); verdict.Refusal != nil {
			return respond(http.StatusForbidden, map[string]any{"error": "The statement fails at the tip.", "code": "config_refused"}), nil
		}
		pin = net.push(net.makeEntry(bridge.AuthEntryKindStatement, wire.Signed)).Pin
		self.landed[statementId] = pin
	}
	if answer == "lost" {
		return nil, errors.New("the answer was lost")
	}
	return respond(http.StatusOK, &sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()}), nil
}

// The routes asked so far, and every post's statement, decoded.
func (self *recoverTestApi) routesSoFar() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.routes)
}

func (self *recoverTestApi) postsSoFar(t *testing.T) []*bridge.Signed {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	signeds := []*bridge.Signed{}
	for _, post := range self.posts {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(post, signed); err != nil {
			t.Fatal(err)
		}
		signeds = append(signeds, signed)
	}
	return signeds
}

// KEYS-M2-24's recovery client as its contract reads (gkm_recovery.go): the fetch keeps nothing of note; the anchor
// waits while this device is not admitted as its member's, or no wrap has given it the config group's key, runs the
// check once on that key, stops for good on a check that failed and changes nothing on one that could not run; the pass
// runs only once anchored, and has nothing to do for a device no recovery key admitted. Every call is kept, in order.
type recoverTestGroups struct {
	world *recoverTestWorld
	calls []string
	// the config group's key a RecoveryWrap gives the device, nil for none yet
	key   *EvsRepoKey
	phase SidecarRecoveryPhase
	// how many of the next anchor checks gkm answers with a 503
	unanswered int
	// what each run of the check answered
	anchorErrs []error
	repos      []*GkmRecoveryRepo
	// the binding whose wraps stand in the member's groups, nil for none yet
	wrapped []byte
}

func (self *recoverTestGroups) RecoveryCodeOpens(bindingKeySha256 []byte) bool {
	return self.wrapped != nil && bytes.Equal(self.wrapped, bindingKeySha256)
}

func (self *recoverTestGroups) FetchRecoveryWraps(ctx context.Context, binding *GkmRecoveryBinding, admitted bool) (int, error) {
	self.calls = append(self.calls, fmt.Sprintf("fetch admitted=%v", admitted))
	if err := checkGkmRecoveryBinding(binding); err != nil {
		return 0, err
	}
	return 1, nil
}

func (self *recoverTestGroups) AnchorRecovery(ctx context.Context, args *GkmRecoverArgs) error {
	self.calls = append(self.calls, "anchor")
	if 0 < self.unanswered {
		self.unanswered -= 1
		return &GkmError{Status: http.StatusServiceUnavailable}
	}
	switch self.phase {
	case SidecarRecoveryAnchored:
		return nil
	case SidecarRecoveryStopped:
		return ErrGkmRecoveryStopped
	}
	if err := checkGkmRecoveryBinding(args.Binding); err != nil {
		return err
	}
	if args.Anchor == nil {
		return ErrGkmUnavailable
	}
	if args.ConfigRepoId != testConfigId("config repo") {
		return fmt.Errorf("%w: repo %s", ErrGkmNoRepo, args.ConfigRepoId)
	}
	state := self.world.net.log.State()
	row := state.SidecarRow(self.world.selfId)
	if !gkmRowStanding(row) || !gkmRowDeviceOf(row, args.Binding.MemberId) {
		return fmt.Errorf("%w: not admitted as the member's", ErrGkmWait)
	}
	if self.key == nil {
		return fmt.Errorf("%w: no wrap of the config group yet", ErrGkmWait)
	}
	err := args.Anchor(ctx, self.key)
	self.anchorErrs = append(self.anchorErrs, err)
	if errors.Is(err, ErrGkmRecoveryAnchor) {
		self.phase = SidecarRecoveryStopped
		return fmt.Errorf("%w: %w", ErrGkmRecoveryStopped, err)
	}
	if err != nil {
		return err
	}
	self.phase = SidecarRecoveryAnchored
	return nil
}

func (self *recoverTestGroups) RunRecovery(ctx context.Context, args *GkmRecoverArgs) ([]*GkmRecoveryRepo, error) {
	self.calls = append(self.calls, "run")
	switch self.phase {
	case SidecarRecoveryAnchored:
		if state := self.world.net.log.State(); !gkmRecoveryAdmitted(state, state.SidecarRow(self.world.selfId)) {
			return []*GkmRecoveryRepo{}, nil
		}
		return self.repos, nil
	case SidecarRecoveryStopped:
		return nil, ErrGkmRecoveryStopped
	}
	return nil, ErrGkmRecoveryNotAnchored
}

// The config head reader: the heads the test built by config version, opened under the world's config key alone,
// its keyAt answering that key's generation; or, set, a forged head answered under any key, as a server that forged
// the wrap gives one of its own; ladderKey, set, is what keyAt answers for every generation.
type recoverTestHeads struct {
	world     *recoverTestWorld
	heads     map[uint64]*ConfigHead
	forged    *ConfigHead
	ladderKey *EvsRepoKey
	reads     []uint64
	// How many of the next reads the store doesn't answer.
	unanswered int
	// Runs once when recovery first reads a head.
	beforeFirstRead func()
}

func (self *recoverTestHeads) ReadRecoveryHead(ctx context.Context, key *EvsRepoKey, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, func(generation uint64) *EvsRepoKey, error) {
	self.reads = append(self.reads, configVersion)
	if self.beforeFirstRead != nil {
		self.beforeFirstRead()
		self.beforeFirstRead = nil
	}
	if 0 < self.unanswered {
		self.unanswered -= 1
		return nil, nil, fmt.Errorf("%w: the store has not read version %d yet", ErrConfigHeadUnavailable, configVersion)
	}
	if !bytes.Equal(configHeadSha256, testConfigHeadSha256(configVersion)) {
		return nil, nil, fmt.Errorf("%w: the ref's chain at %d is another", ErrConfigHeadMismatch, configVersion)
	}
	keyAt := func(generation uint64) *EvsRepoKey {
		if self.ladderKey != nil {
			return self.ladderKey
		}
		if generation == key.Generation() {
			return key
		}
		return nil
	}
	if self.forged != nil {
		return self.forged, keyAt, nil
	}
	head := self.heads[configVersion]
	if head == nil {
		return nil, nil, fmt.Errorf("%w: version %d not pushed", ErrConfigHeadUnavailable, configVersion)
	}
	configKey := self.world.configKey
	if key == nil || key.Generation() != configKey.Generation() || !bytes.Equal(key.repoKey, configKey.repoKey) {
		return nil, nil, fmt.Errorf("%w: the head does not open under this key", ErrGkmAuthentication)
	}
	return head, keyAt, nil
}

// The recovering device's world: a test network whose log the test drives, member M with a consented laptop and a
// recovery code that laptop bound with a real sealed body, and the device recovering by that code, enrolled as M's
// client and unadmitted, with the world's authority, api, recovery client and head reader.
type recoverTestWorld struct {
	t         *testing.T
	ctx       context.Context
	net       *testConfigNet
	memberId  Id
	laptop    testConfigDevice
	words     string
	configKey *EvsRepoKey
	byJwt     string
	// at k = 2, the admin's device that cosigns M's binding, nil for none
	cosigner *testConfigDevice
	// set before a startDevice that signs in as a new device
	again string

	instance  *SidecarInstance
	clock     *identityTestClock
	sidecar   *Sidecar
	selfId    Id
	events    *alarmTestEvents
	authority *recoverTestAuthority
	// the log as a client of the device's own reads it, which stands in for authority; nil for none
	joining *codeRecoveryAuthority
	api     *recoverTestApi
	groups  *recoverTestGroups
	heads   *recoverTestHeads
}

// The world on net: M is net's owner when owner is set, a personal network's member or, with a cosigner, an AdminSet
// member at k = 2 whose binding that admin's device cosigns; else a member outside the AdminSet. Its code is bound
// over net's own genesis, and the device enrolled.
func newRecoverTestWorldOn(t *testing.T, net *testConfigNet, owner bool, cosigner *testConfigDevice) *recoverTestWorld {
	t.Helper()
	world := &recoverTestWorld{t: t, ctx: context.Background(), net: net, configKey: testConfigSealKey(1), cosigner: cosigner}
	if owner {
		world.memberId, world.laptop = net.ownerMemberId, net.owner
	} else {
		world.memberId, world.laptop = net.consentedMember("m")
	}
	world.words = recoverTestWords(t, 0x40)
	genesisSha256 := sha256.Sum256(net.signedGenesis)
	world.bind(world.words, genesisSha256[:])
	world.authority = &recoverTestAuthority{world: world}
	world.api = &recoverTestApi{world: world, landed: map[[sha256.Size]byte]*bridge.AuthPin{}}
	world.groups = &recoverTestGroups{world: world, key: world.configKey}
	world.heads = &recoverTestHeads{world: world, heads: map[uint64]*ConfigHead{}}
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	world.heads.heads[1] = head
	world.startDevice()
	return world
}

func newRecoverTestWorld(t *testing.T, owner bool) *recoverTestWorld {
	return newRecoverTestWorldOn(t, newTestConfigNet(t), owner, nil)
}

// Binds the words' code to M by M's laptop: a RecoveryBind where M has no binding, else a RecoveryRebind of the
// binding in effect, its body sealed under the config key with a genesis_sig over genesisSha256.
func (self *recoverTestWorld) bind(words string, genesisSha256 []byte) {
	self.bindBy(self.laptop, words, genesisSha256)
}

func (self *recoverTestWorld) bindBy(signer testConfigDevice, words string, genesisSha256 []byte) {
	t := self.t
	t.Helper()
	keys := recoverTestKeys(t, words)
	defer keys.Erase()
	genesisSig, err := keys.SignGenesis(self.net.networkId, genesisSha256)
	if err != nil {
		t.Fatal(err)
	}
	body := &protocol.RecoveryBindBody{XwingPublicKey: keys.XwingPublicKey(), SigningPublicKey: keys.SigningPublicKey(), GenesisSig: genesisSig}
	header := self.net.header()
	current := self.net.log.State().Member(self.memberId).GetRecoveryKeySha256()
	if len(current) == 0 {
		sealed, err := SealConfigBody(self.configKey, NewConfigSealContext(bridge.SignedType_SIGNED_RECOVERY_BIND, header), body, nil)
		if err != nil {
			t.Fatal(err)
		}
		self.post(signer, bridge.SignedType_SIGNED_RECOVERY_BIND, &protocol.RecoveryBind{
			Header: header, MemberId: self.memberId.Bytes(), SigningKeySha256: keys.KeySha256(), SealedBody: sealed,
		})
		return
	}
	sealed, err := SealConfigBody(self.configKey, NewConfigSealContext(bridge.SignedType_SIGNED_RECOVERY_REBIND, header), body, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.post(signer, bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
		Header: header, MemberId: self.memberId.Bytes(), PrevSha256: bytes.Clone(current), SigningKeySha256: keys.KeySha256(),
		Reason: bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_ROUTINE, SealedBody: sealed,
	})
}

// Posts a binding by signer, failing the test unless it takes effect: on its own, or with a cosigner as an
// AuthorityProposal that cosigner's device completes.
func (self *recoverTestWorld) post(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) {
	self.t.Helper()
	if self.cosigner == nil || signer.sidecarId != self.laptop.sidecarId {
		self.net.mustPost(signer, signedType, body)
		return
	}
	proposed, proposalId := self.net.propose(signer, signedType, body)
	if !proposed.Accepted() {
		self.t.Fatalf("the binding's proposal: %v", proposed.Refusal)
	}
	if completed := self.net.cosign(*self.cosigner, proposalId); !completed.Accepted() || len(completed.CompletedProposalId) == 0 {
		self.t.Fatalf("the binding's cosign: %v", completed.Refusal)
	}
}

// Enrolls the recovering device as a client of M: an identity in the network and a token naming M, unadmitted.
func (self *recoverTestWorld) startDevice() {
	t := self.t
	t.Helper()
	instance, secrets := newIdentityTestSecrets(t, self.net.networkId)
	self.instance = instance
	identityKeys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer identityKeys.erase()
	binding := &SidecarIdentityBinding{
		NetworkId:  self.net.networkId,
		SidecarId:  testConfigId("recovering device" + self.again),
		ClientId:   testConfigId("recovering client" + self.again),
		Generation: 1,
		IssuedAt:   time.UnixMilli(self.net.timeMs),
	}
	signedBinding, err := NewSidecarIdentityBinding(binding, identityKeys.identitySeed, identityKeys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, identityKeys, signedBinding); err != nil {
		t.Fatal(err)
	}
	self.byJwt = testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"user_id":%q}`, self.net.networkId, binding.ClientId, self.memberId))
	if err := persistSidecarByJwt(secrets, self.byJwt); err != nil {
		t.Fatal(err)
	}
	self.clock = &identityTestClock{current: time.UnixMilli(self.net.timeMs)}
	self.restart()
}

// A Sidecar over the device's keychain, as a restart builds one: nothing but the keychain kept, the world's seams
// installed again.
func (self *recoverTestWorld) restart() {
	t := self.t
	t.Helper()
	sidecar := newSidecarBase(nil, cheapKeychainSettings())
	sidecar.instance = self.instance
	sidecar.clock = self.clock
	if !sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	if err := sidecar.adoptIdentity(self.instance.secrets(self.net.networkId, sidecarCoreSecretsNamespace)); err != nil {
		t.Fatal(err)
	}
	if !sidecar.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: 1}) {
		t.Fatal("no move to offline")
	}
	networkId := self.net.networkId
	sidecar.networkId = &networkId
	api, err := newSidecarApi(sidecar.settings, self.api, self.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(self.byJwt)
	sidecar.sidecarApi = api
	self.sidecar = sidecar
	self.selfId = sidecar.currentIdentity().SidecarId
	self.events = &alarmTestEvents{}
	t.Cleanup(sidecar.AddEventCallback(self.events.add))
	authority := SidecarAuthority(self.authority)
	if self.joining != nil {
		authority = self.joining
	}
	t.Cleanup(sidecar.InstallAuthority(authority))
	t.Cleanup(sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: self.groups, Heads: self.heads}))
}

// Restarts the device with a client of its own over what projection serves, as one that isn't in yet reads the log.
func (self *recoverTestWorld) readByClient(projection *testConfigProjection, store *testConfigClientStore) {
	self.t.Helper()
	client := newTestJoiningClient(self.t, self.net, projection, store, self.clock)
	self.joining = &codeRecoveryAuthority{ConfigAuthority: client.Authority()}
	self.restart()
}

// The client of a device that isn't in net yet: it reads what projection serves, and has no key of a head.
func newTestJoiningClient(t *testing.T, net *testConfigNet, projection *testConfigProjection, store *testConfigClientStore, clock Clock) *ConfigClient {
	t.Helper()
	joiner := newTestConfigJoiner(false)
	settings := DefaultConfigClientSettings()
	settings.LogSettings, settings.Log = testConfigLogSettings(), NewNoopLogger()
	client, err := NewConfigClient(t.Context(), &ConfigClientArgs{
		NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Projection: projection,
		Heads: newTestConfigKeyedHeads(newTestConfigHeadReader(net), joiner), Store: store, Gkm: &testConfigGkm{},
		Joiner: joiner, Clock: clock, Settings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// Holds the device to a request that stands at end after each of a few looks at the log, neither let in nor removed.
func (self *recoverTestWorld) mustStayOut(name string, end SidecarRecoveryEnd) {
	self.t.Helper()
	for range 3 {
		_, readErr := self.joining.client.ReadUnconfirmedState(self.ctx)
		result, err := self.sidecar.Recovery()
		if err != nil || result == nil || result.Phase != SidecarRecoveryPending || result.Ended != end {
			self.t.Fatalf("%s: %+v %v, the log's read %v", name, result, err, readErr)
		}
		if self.sidecar.admittedBy(self.joining) || self.sidecar.removedBy(self.joining) || slices.Contains(self.groups.calls, "anchor") {
			self.t.Fatalf("%s: the device takes itself for let in or removed", name)
		}
		self.restart()
	}
}

// RecoverWithCode with the world's words, as the person types them again.
func (self *recoverTestWorld) recover() (*SidecarRecovery, error) {
	return self.sidecar.RecoverWithCode(self.ctx, recoverTestCode(self.t, self.words), SidecarActConfirmed)
}

// recover, failing the test on an error or another phase.
func (self *recoverTestWorld) mustRecover(phase SidecarRecoveryPhase) *SidecarRecovery {
	self.t.Helper()
	result, err := self.recover()
	if err != nil {
		self.t.Fatalf("a recovery: %v", err)
	}
	if result.Phase != phase {
		self.t.Fatalf("a recovery at %s, not %s: %+v", result.Phase, phase, result)
	}
	return result
}

// Moves the net's entry clock and the device's clock on together.
func (self *recoverTestWorld) wait(ms int64) {
	self.net.wait(ms)
	self.clock.advance(time.Duration(ms) * time.Millisecond)
}

// Turns self_admit off in a base folding the log to its tip.
func (self *recoverTestWorld) selfAdmitOff() {
	self.t.Helper()
	self.net.source.settings[[sha256.Size]byte(testConfigHeadSha256(2))] = &protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF}
	self.foldTo(2)
}

// A base at configVersion folding the log through its tip, and the head it names, which holds the genesis and a
// record of every entry through the fold, as a config writer saves it.
func (self *recoverTestWorld) foldTo(configVersion uint64) {
	t := self.t
	t.Helper()
	through := self.net.n
	records, ok := self.net.log.foldedRecords(1, through)
	if !ok {
		t.Fatal("the net does not keep every entry")
	}
	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: self.net.signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	if head, err = head.WithFold(records, through); err != nil {
		t.Fatal(err)
	}
	if settings := self.net.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))]; settings != nil {
		signedSettings := self.net.sign(self.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
		if head, err = head.WithFile(ConfigHeadServiceSettingsPath, signedSettings); err != nil {
			t.Fatal(err)
		}
	}
	self.heads.heads[configVersion] = head
	if verdict := self.net.fold(self.net.owner, through, configVersion); !verdict.Accepted() {
		t.Fatalf("the fold at %d: %v", configVersion, verdict.Refusal)
	}
}

// The device's admission row, nil while none.
func (self *recoverTestWorld) row() *bridge.SidecarRow {
	return self.net.log.State().SidecarRow(self.selfId)
}

// What Sign answers for each type while the gate is up: a statement, a rotation, a push, a wrap, a ReaderKey, this
// device's sign-out and another's revocation; and what AgentSubkey answers, whose certificate stands only under the
// identity key's signature over the entries it rides in (owner decision 821). nil for one it signed.
func (self *recoverTestWorld) signs() map[string]error {
	sidecar := self.sidecar
	identity := sidecar.currentIdentity()
	ownSignOut := testConfigMarshal(self.t, &bridge.SidecarRevoke{SidecarId: identity.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED})
	otherRevoke := testConfigMarshal(self.t, &bridge.SidecarRevoke{SidecarId: self.laptop.sidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST})
	answers := map[string]error{}
	sign := func(name string, signedType bridge.SignedType, body []byte) {
		purpose, _ := sidecarIdentitySignedPurpose(signedType)
		_, err := sidecar.Sign(purpose, signedType, body, nil)
		answers[name] = err
	}
	sign("owner confirm", bridge.SignedType_SIGNED_OWNER_CONFIRM, []byte("a statement"))
	sign("gen rotate", bridge.SignedType_SIGNED_GEN_ROTATE, []byte("a rotation"))
	sign("evs push", bridge.SignedType_SIGNED_EVS_PUSH, []byte("a push"))
	sign("reader wrap", bridge.SignedType_SIGNED_READER_WRAP, []byte("a wrap"))
	sign("reader key", bridge.SignedType_SIGNED_READER_KEY, []byte("a reader key"))
	sign("own sign-out", bridge.SignedType_SIGNED_SIDECAR_REVOKE, ownSignOut)
	sign("another's revocation", bridge.SignedType_SIGNED_SIDECAR_REVOKE, otherRevoke)
	_, err := sidecar.AgentSubkey(NewId())
	answers["agent subkey"] = err
	return answers
}

// Fails the test unless Sign signed exactly the types named.
func (self *recoverTestWorld) expectSigns(context string, signed ...string) {
	self.t.Helper()
	for name, err := range self.signs() {
		switch {
		case slices.Contains(signed, name) && err != nil:
			self.t.Errorf("%s: %s refused: %v", context, name, err)
		case !slices.Contains(signed, name) && !errors.Is(err, ErrSidecarRecoveryUnanchored):
			self.t.Errorf("%s: %s: %v", context, name, err)
		}
	}
}

// §22.7's admission row: until it is admitted a code-only device reads only the log and its member's recovery wraps,
// and signs one statement, its admission by the code's key; it asks api for nothing but that post and gkm for nothing
// but the wraps under recovery:<member_id>, and its identity key signs only its ReaderKey and its own sign-out. Once
// an admin's cosign admits it, the next call anchors and only then runs KEYS-M2-24's pass.
func TestUntilAdmittedACodeOnlyDeviceReadsOnlyTheLogAndItsWraps(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.selfAdmitOff()
	result := world.mustRecover(SidecarRecoveryPending)
	if !result.Proposal || result.ProposalKind != bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED || result.Entry == nil ||
		!strings.Contains(result.Waiting, "cosign") || result.MemberId != world.memberId {
		t.Fatalf("the filing: %+v", result)
	}
	if routes := world.api.routesSoFar(); !slices.Equal(routes, []string{"POST /network/config/delta"}) {
		t.Errorf("an unadmitted device asked api for %v", routes)
	}
	if !slices.Equal(world.groups.calls, []string{"fetch admitted=false"}) {
		t.Errorf("an unadmitted device asked gkm for %v", world.groups.calls)
	}
	if len(world.heads.reads) != 0 {
		t.Errorf("an unadmitted device read a config head")
	}
	// the one statement: the code's key proposing this device, as M
	posts := world.api.postsSoFar(t)
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL ||
		!bytes.Equal(posts[0].GetSignerId(), world.memberId.Bytes()) || !bytes.Equal(posts[0].GetKeyId(), keys.KeySha256()) ||
		!bytes.Equal(posts[0].GetPublicKey(), keys.SigningPublicKey()) || len(posts[0].GetSignature()) != bridge.SigningSignatureSize {
		t.Fatalf("the posts: %+v", posts)
	}
	statementId := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, posts[0].GetBody())
	if !bytes.Equal(result.StatementId, statementId[:]) {
		t.Errorf("the result names another statement")
	}
	world.expectSigns("before admission", "reader key", "own sign-out")
	if !world.sidecar.RecoveryAwaitingAnchor() {
		t.Error("an unadmitted recovery awaits no anchor")
	}
	if kept, err := world.sidecar.Recovery(); err != nil || kept.Phase != SidecarRecoveryPending || !bytes.Equal(kept.StatementId, statementId[:]) {
		t.Errorf("the kept recovery: %+v %v", kept, err)
	}

	// an admin's cosign admits it; the next call anchors on the config group's key, then runs the pass
	if completed := world.net.cosign(world.net.owner, result.StatementId); !completed.Accepted() || world.row() == nil {
		t.Fatalf("the admin's cosign: %v", completed.Refusal)
	}
	world.expectSigns("admitted, before the anchor", "reader key", "own sign-out")
	world.groups.repos = []*GkmRecoveryRepo{{RepoId: testConfigId("config repo"), Generation: 1}}
	recovered := world.mustRecover(SidecarRecoveryAnchored)
	if !recovered.OfferRotate || len(recovered.Repos) != 1 || !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run"}) {
		t.Fatalf("the recovery once admitted: %+v, calls %v", recovered, world.groups.calls)
	}
	if len(world.groups.anchorErrs) != 1 || world.groups.anchorErrs[0] != nil || !slices.Equal(world.heads.reads, []uint64{2}) {
		t.Fatalf("the anchor: %v, heads read %v", world.groups.anchorErrs, world.heads.reads)
	}
	world.expectSigns("anchored", "owner confirm", "gen rotate", "evs push", "reader wrap", "reader key", "own sign-out", "another's revocation", "agent subkey")
	if world.sidecar.RecoveryAwaitingAnchor() {
		t.Error("an anchored recovery still awaits its anchor")
	}
	if posts := world.api.postsSoFar(t); len(posts) != 1 {
		t.Errorf("%d posts", len(posts))
	}
}

// §7.9's table, outside the AdminSet with self_admit on: the code's key admits the device plainly, at its position,
// which the same call sees, anchors on and recovers from: the fetch before the admission, the anchor before the pass,
// one post and one head read.
func TestARecoveryAdmitsPlainlyOutsideTheAdminSetWithSelfAdmitOn(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	result := world.mustRecover(SidecarRecoveryAnchored)
	if result.Proposal || result.Entry == nil || !result.OfferRotate {
		t.Fatalf("the recovery: %+v", result)
	}
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	row := world.row()
	if row == nil || row.GetAdmittedAt() != result.Entry.GetVersion() || len(row.GetAdmissionSigners()) != 1 ||
		!bytes.Equal(row.GetAdmissionSigners()[0], keys.KeySha256()) || !bytes.Equal(row.GetMemberId(), world.memberId.Bytes()) {
		t.Fatalf("the admission: %v", row)
	}
	posts := world.api.postsSoFar(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || !bytes.Equal(posts[0].GetKeyId(), keys.KeySha256()) ||
		!bytes.Equal(posts[0].GetPublicKey(), keys.SigningPublicKey()) {
		t.Fatalf("the posts: %+v", posts)
	}
	if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run"}) || !slices.Equal(world.heads.reads, []uint64{1}) {
		t.Fatalf("calls %v, heads read %v", world.groups.calls, world.heads.reads)
	}
	// a second call files nothing and anchors no more: the pass runs again as the log moves
	again := world.mustRecover(SidecarRecoveryAnchored)
	if len(world.api.postsSoFar(t)) != 1 || !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run", "run"}) || again.Entry != nil {
		t.Errorf("a second call: %+v, calls %v", again, world.groups.calls)
	}
}

// A verified tick lands after admission while recovery is reading the head. Only the proof
// made against the new tip may anchor the group, even though both reads name the same base.
func TestRecoveryRechecksTheTipWhenTheLogAdvancesDuringAHeadRead(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	reading := make(chan struct{})
	resume := make(chan struct{})
	world.heads.beforeFirstRead = func() {
		close(reading)
		<-resume
	}

	code := recoverTestCode(t, world.words)
	done := make(chan error, 1)
	go func() {
		result, err := world.sidecar.RecoverWithCode(t.Context(), code, SidecarActConfirmed)
		if err == nil && (result.Phase != SidecarRecoveryAnchored || !result.OfferRotate) {
			err = fmt.Errorf("recovery finished at %s, offer rotate %t", result.Phase, result.OfferRotate)
		}
		done <- err
	}()
	select {
	case <-reading:
	case err := <-done:
		t.Fatalf("recovery returned before reading the head: %v", err)
	}
	verdict := world.net.tick(&bridge.ApiTick{})
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !verdict.Accepted() {
		t.Fatalf("the tick did not advance the log: %v", verdict.Refusal)
	}
	if len(world.groups.anchorErrs) != 2 || !errors.Is(world.groups.anchorErrs[0], errRecoveryAnchorMoved) || world.groups.anchorErrs[1] != nil {
		t.Fatalf("the two anchor decisions: %v", world.groups.anchorErrs)
	}
	if !slices.Equal(world.heads.reads, []uint64{1, 1}) || len(world.api.postsSoFar(t)) != 1 {
		t.Fatalf("head reads %v, admission posts %d", world.heads.reads, len(world.api.postsSoFar(t)))
	}
}

// §7.9's table, the rows that propose: a personal network's owner (k = 1) and an AdminSet member at k = 2 propose and
// wait out the window, the second also for a counted cosign; the device is admitted only at the activating tick, which
// the call after it anchors on.
func TestARecoveryProposesInTheAdminSetAndWaitsOutTheWindow(t *testing.T) {
	for _, team := range []bool{false, true} {
		var net *testConfigNet
		var cosigner *testConfigDevice
		if team {
			configTeam := newTestConfigTeam(t)
			net, cosigner = configTeam.testConfigNet, &configTeam.adminB
		} else {
			net = newTestConfigNet(t)
		}
		world := newRecoverTestWorldOn(t, net, true, cosigner)
		result := world.mustRecover(SidecarRecoveryPending)
		if !result.Proposal || result.ProposalKind != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY {
			t.Fatalf("team %v: the filing: %+v", team, result)
		}
		proposalRow := world.authority.PendingProposal(result.StatementId)
		if proposalRow == nil || !result.ActivatesAfter.Equal(time.UnixMilli(proposalRow.GetWindowTimeMs()+DefaultConfigRecoverySettings().Window.Milliseconds())) {
			t.Fatalf("team %v: the window: %v, activates after %v", team, proposalRow, result.ActivatesAfter)
		}
		if team {
			if cosigned := net.cosign(*cosigner, result.StatementId); !cosigned.Accepted() {
				t.Fatalf("the counted cosign: %v", cosigned.Refusal)
			}
		}
		world.wait(71 * testConfigHourMs)
		if early := net.activate(result.StatementId); early.Accepted() {
			t.Fatalf("team %v: an activation before the window ran", team)
		}
		world.mustRecover(SidecarRecoveryPending)
		world.wait(testConfigHourMs)
		if activated := net.activate(result.StatementId); !activated.Accepted() || world.row() == nil {
			t.Fatalf("team %v: the activation: %v", team, activated.Refusal)
		}
		world.mustRecover(SidecarRecoveryAnchored)
		if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run"}) {
			t.Errorf("team %v: calls %v", team, world.groups.calls)
		}
		if posts := world.api.postsSoFar(t); len(posts) != 1 {
			t.Errorf("team %v: %d posts", team, len(posts))
		}
	}
}

func (self *recoverTestWorld) veto(proposalId []byte) {
	self.t.Helper()
	self.net.mustPost(self.laptop, bridge.SignedType_SIGNED_RECOVERY_VETO, &protocol.RecoveryVeto{Header: self.net.header(), ProposalId: proposalId})
}

// Holds the kept recovery to end, over a restart too.
func (self *recoverTestWorld) mustHaveEnded(end SidecarRecoveryEnd) {
	self.t.Helper()
	for range 2 {
		result, err := self.sidecar.Recovery()
		if err != nil || result == nil || result.Phase != SidecarRecoveryPending || result.Ended != end || !result.ActivatesAfter.IsZero() {
			self.t.Fatalf("ended %q: %+v %v", end, result, err)
		}
		self.restart()
	}
}

// A request another device stopped gives the next one nothing: that has its own id and its own 72 hours, in which the
// other devices can stop it again, and the stopped one never takes effect.
func TestAStoppedRecoveryStartsOverAndCanBeStoppedAgain(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	window := DefaultConfigRecoverySettings().Window
	refused := func(name string, proposalId []byte) {
		t.Helper()
		if verdict := world.net.activate(proposalId); verdict.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Fatalf("%s: %v", name, verdict.Refusal)
		}
	}
	filed := [][]byte{}
	for round := range 3 {
		filedAt := world.clock.Now()
		result := world.mustRecover(SidecarRecoveryPending)
		if result.Ended != SidecarRecoveryEndNone || slices.ContainsFunc(filed, func(id []byte) bool { return bytes.Equal(id, result.StatementId) }) {
			t.Fatalf("request %d: %+v", round+1, result)
		}
		if waits := result.ActivatesAfter.Sub(filedAt); waits < window || window+time.Minute < waits {
			t.Fatalf("request %d waits %s", round+1, waits)
		}
		filed = append(filed, result.StatementId)
		// by now the first request's 72 hours are long over
		world.wait(71 * testConfigHourMs)
		refused(fmt.Sprintf("request %d after 71 hours", round+1), result.StatementId)
		if round < 2 {
			world.veto(result.StatementId)
			world.mustHaveEnded(SidecarRecoveryVetoed)
		}
	}
	world.wait(testConfigHourMs)
	refused("the first request", filed[0])
	refused("the second request", filed[1])
	if activated := world.net.activate(filed[2]); !activated.Accepted() {
		t.Fatalf("the third request after 72 hours: %v", activated.Refusal)
	}
	world.mustRecover(SidecarRecoveryAnchored)
}

// The log's newest base carries open requests alone, so a device that was off meanwhile finds no word of its own.
func TestARecoveryThatABaseDroppedHasEnded(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	first := world.mustRecover(SidecarRecoveryPending)
	world.foldTo(2)
	if result, err := world.sidecar.Recovery(); err != nil || result.Ended != SidecarRecoveryEndNone || !result.ActivatesAfter.Equal(first.ActivatesAfter) {
		t.Fatalf("an open request over a base: %+v %v", result, err)
	}
	world.veto(first.StatementId)
	world.foldTo(3)
	world.mustHaveEnded(SidecarRecoveryGone)
	if again := world.mustRecover(SidecarRecoveryPending); again.Ended != SidecarRecoveryEndNone || bytes.Equal(again.StatementId, first.StatementId) {
		t.Fatalf("the next request: %+v", again)
	}
}

// A request whose post never reached api and that api refuses when it goes again is over, whatever code is entered next.
func TestARecoveryRefusedWhenItsPostGoesAgainHasEnded(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	world.api.answers = []string{"down"}
	first := world.mustRecover(SidecarRecoveryPending)
	if first.Entry != nil || first.Ended != SidecarRecoveryEndNone {
		t.Fatalf("a post without an answer: %+v", first)
	}
	oldWords := world.words
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	world.words = recoverTestWords(t, 0x22)
	world.bind(world.words, genesisSha256[:])
	if err := world.sidecar.PostPendingStatements(world.ctx); err != nil {
		t.Fatal(err)
	}
	world.mustHaveEnded(SidecarRecoveryVoided)
	newWords := world.words
	world.words = oldWords
	if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryUnbound) {
		t.Fatalf("the old code: %v", err)
	}
	world.words = newWords
	if again := world.mustRecover(SidecarRecoveryPending); again.Ended != SidecarRecoveryEndNone || bytes.Equal(again.StatementId, first.StatementId) {
		t.Fatalf("the new code's request: %+v", again)
	}
}

// A recovery that another device stopped, that a new code replaced or that ran out says so, over a restart too, and the
// code can be entered again.
func TestARecoveryThatEndedCanBeAskedForAgain(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := [][]byte{}
	file := func() {
		t.Helper()
		result := world.mustRecover(SidecarRecoveryPending)
		if result.Ended != SidecarRecoveryEndNone || result.ActivatesAfter.IsZero() ||
			slices.ContainsFunc(filed, func(id []byte) bool { return bytes.Equal(id, result.StatementId) }) {
			t.Fatalf("filing %d: %+v", len(filed)+1, result)
		}
		filed = append(filed, result.StatementId)
		if again := world.mustRecover(SidecarRecoveryPending); !bytes.Equal(again.StatementId, result.StatementId) {
			t.Fatalf("filing %d went twice", len(filed))
		}
		if posts := world.api.postsSoFar(t); len(posts) != len(filed) {
			t.Fatalf("%d posts for %d filings", len(posts), len(filed))
		}
	}

	file()
	world.veto(filed[0])
	world.mustHaveEnded(SidecarRecoveryVetoed)

	file()
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	world.words = recoverTestWords(t, 0x22)
	world.bind(world.words, genesisSha256[:])
	world.mustHaveEnded(SidecarRecoveryVoided)

	file()
	world.wait(8 * 24 * testConfigHourMs)
	world.mustHaveEnded(SidecarRecoveryExpired)

	file()
	world.wait(72 * testConfigHourMs)
	if activated := world.net.activate(filed[3]); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.mustRecover(SidecarRecoveryAnchored)
}

// A request that nobody was there to end in its 7 days, the whole way: it says so and never lands, the code asks anew with
// 72 hours of its own, and that request lets the device in.
func TestARecoveryThatRanOutIsAskedForAgainAndLetsTheDeviceIn(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	window := DefaultConfigRecoverySettings().Window
	lands := func(proposalId []byte, landing bool) {
		t.Helper()
		verdict := world.net.activate(proposalId)
		if verdict.Accepted() != landing || !landing && !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Fatalf("the activation, which should land %t: %v", landing, verdict.Refusal)
		}
	}
	first := world.mustRecover(SidecarRecoveryPending)
	world.wait(7*24*testConfigHourMs - 60*1000)
	if result, err := world.sidecar.Recovery(); err != nil || result.Ended != SidecarRecoveryEndNone {
		t.Fatalf("a minute before its 7 days ran out: %+v %v", result, err)
	}
	world.wait(2 * 60 * 1000)
	world.mustHaveEnded(SidecarRecoveryExpired)
	lands(first.StatementId, false)

	askedAt := world.clock.Now()
	second := world.mustRecover(SidecarRecoveryPending)
	if second.Ended != SidecarRecoveryEndNone || bytes.Equal(second.StatementId, first.StatementId) || len(world.api.postsSoFar(t)) != 2 {
		t.Fatalf("the second request: %+v", second)
	}
	if waits := second.ActivatesAfter.Sub(askedAt); waits < window || window+time.Minute < waits {
		t.Fatalf("the second request waits %s", waits)
	}
	world.wait(71 * testConfigHourMs)
	lands(second.StatementId, false)
	world.wait(testConfigHourMs)
	lands(first.StatementId, false)
	lands(second.StatementId, true)
	world.mustRecover(SidecarRecoveryAnchored)
	if row := world.row(); row == nil || row.GetRevokedAt() != 0 {
		t.Fatalf("the device's admission: %v", row)
	}
}

// A request that another device stopped stays stopped: a restart, the posts that go again and the end of its window bring
// nothing back, and nothing new is asked before the code is entered.
func TestAStoppedRecoveryDoesNotComeBackByItself(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	stopped := world.mustRecover(SidecarRecoveryPending)
	world.veto(stopped.StatementId)
	for range 9 {
		world.mustHaveEnded(SidecarRecoveryVetoed)
		if err := world.sidecar.PostPendingStatements(world.ctx); err != nil {
			t.Fatal(err)
		}
		if verdict := world.net.activate(stopped.StatementId); verdict.Accepted() {
			t.Fatal("the stopped request took effect")
		}
		world.wait(24 * testConfigHourMs)
	}
	if posts := world.api.postsSoFar(t); len(posts) != 1 || world.row() != nil {
		t.Fatalf("%d posts, the row %v", len(posts), world.row())
	}
}

// Api's refusal of a post that goes again says nothing of the first one, whose answer was lost: the request stands in the
// log, so it isn't over and the code files none beside it.
func TestARecoveryInTheLogIsNotOverWhenItsPostIsRefused(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	before := world.net.log.State()
	world.api.answers = []string{"lost", "conflict"}
	filed := world.mustRecover(SidecarRecoveryPending)
	if err := world.sidecar.PostPendingStatements(world.ctx); err != nil {
		t.Fatal(err)
	}
	stands := func(name string, result *SidecarRecovery, err error) {
		t.Helper()
		if err != nil || result.Ended != SidecarRecoveryEndNone || !bytes.Equal(result.StatementId, filed.StatementId) || result.ActivatesAfter.IsZero() {
			t.Fatalf("%s: %+v %v", name, result, err)
		}
		if posts := world.api.postsSoFar(t); len(posts) != 2 || !bytes.Equal(posts[0].GetBody(), posts[1].GetBody()) {
			t.Fatalf("%s: %d posts", name, len(posts))
		}
	}
	result, err := world.sidecar.Recovery()
	stands("the request in the log", result, err)
	result, err = world.recover()
	stands("the code again", result, err)

	// a device that last read the log before its first post landed looks again before it files another
	world.authority.behind, world.authority.unread = before, errors.New("the log does not answer")
	if result, err := world.recover(); !errors.Is(err, world.authority.unread) || !bytes.Equal(result.StatementId, filed.StatementId) {
		t.Fatalf("a log that does not answer: %+v %v", result, err)
	}
	world.authority.unread = nil
	result, err = world.recover()
	stands("a device behind the log", result, err)

	world.wait(72 * testConfigHourMs)
	if activated := world.net.activate(filed.StatementId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.mustRecover(SidecarRecoveryAnchored)
}

// A request that ran out isn't replaced while the log can't be read, over a restart too: the words answer why, nothing is
// filed and the old request is kept. The same words ask anew once the log answers.
func TestARecoveryThatRanOutIsKeptWhileTheLogDoesNotAnswer(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	first := world.mustRecover(SidecarRecoveryPending)
	world.wait(8 * 24 * testConfigHourMs)
	world.authority.unread = errors.New("the log does not answer")
	for range 2 {
		result, err := world.recover()
		if !errors.Is(err, world.authority.unread) || result == nil || !bytes.Equal(result.StatementId, first.StatementId) {
			t.Fatalf("the code while the log does not answer: %+v %v", result, err)
		}
		if posts := world.api.postsSoFar(t); len(posts) != 1 {
			t.Fatalf("%d posts", len(posts))
		}
		world.mustHaveEnded(SidecarRecoveryExpired)
	}
	world.authority.unread = nil
	second := world.mustRecover(SidecarRecoveryPending)
	if second.Ended != SidecarRecoveryEndNone || bytes.Equal(second.StatementId, first.StatementId) || len(world.api.postsSoFar(t)) != 2 {
		t.Fatalf("the code once the log answers: %+v", second)
	}
}

// A device that read the log last while its request waited, and was let in since, goes on: its request isn't over.
func TestARecoveryThatLandedUnseenIsNotAskedForAgain(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := world.mustRecover(SidecarRecoveryPending)
	world.authority.behind = world.net.log.State()
	world.wait(72 * testConfigHourMs)
	if activated := world.net.activate(filed.StatementId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.wait(5 * 24 * testConfigHourMs)
	if result := world.mustRecover(SidecarRecoveryAnchored); !bytes.Equal(result.StatementId, filed.StatementId) || len(world.api.postsSoFar(t)) != 1 {
		t.Fatalf("the recovery: %+v", result)
	}
}

// A device that was let in and removed before its app was opened again: the request is over, and since the log admits no
// removed identity again, the code asks nothing there. Signed in as a new device, it gets the person in.
func TestARecoveryOfADeviceRemovedSinceHasEnded(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	filed := world.mustRecover(SidecarRecoveryPending)
	letIn := func(proposalId []byte) {
		t.Helper()
		world.wait(72 * testConfigHourMs)
		if activated := world.net.activate(proposalId); !activated.Accepted() {
			t.Fatalf("the activation: %v", activated.Refusal)
		}
	}
	letIn(filed.StatementId)
	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.net.header(), SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	world.mustHaveEnded(SidecarRecoveryRemoved)
	if result, err := world.recover(); !errors.Is(err, ErrSidecarRevoked) || result.Ended != SidecarRecoveryRemoved {
		t.Fatalf("the code on a removed device: %+v %v", result, err)
	}
	if posts := world.api.postsSoFar(t); len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}

	world.again = ", signed in again"
	world.startDevice()
	second := world.mustRecover(SidecarRecoveryPending)
	letIn(second.StatementId)
	world.mustRecover(SidecarRecoveryAnchored)
}

// A server that hides what the log gained, each answer an empty page, only makes the device wait. It takes the pages for
// the log's end, and still it is neither in nor removed before it saw the entry. Once the request's 7 days are over the
// words ask again: an owner's second request lands and can never take effect, any other member's is refused, since the
// first let the device in at once. Either way the device goes by the log as soon as the server shows it.
func TestAServerThatHidesTheLogOnlyMakesARecoveryWait(t *testing.T) {
	for _, outcome := range []struct {
		name    string
		owner   bool
		removed bool
	}{
		{name: "an owner let in", owner: true},
		{name: "an owner's device removed since", owner: true, removed: true},
		{name: "a member let in"},
		{name: "a member's device removed since", removed: true},
	} {
		world := newRecoverTestWorld(t, outcome.owner)
		projection := newTestConfigProjection(world.net)
		world.readByClient(projection, newTestConfigClientStore())
		if _, err := world.joining.client.ReadUnconfirmedState(world.ctx); err != nil {
			t.Fatalf("%s: %v", outcome.name, err)
		}
		projection.withhold(world.net.n + 1)
		filed := world.mustRecover(SidecarRecoveryPending)
		world.wait(72 * testConfigHourMs)
		if outcome.owner {
			if activated := world.net.activate(filed.StatementId); !activated.Accepted() {
				t.Fatalf("%s: the activation: %v", outcome.name, activated.Refusal)
			}
		}
		if row := world.row(); row == nil || row.GetRevokedAt() != 0 {
			t.Fatalf("%s: the log did not let the device in", outcome.name)
		}
		if outcome.removed {
			world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				Header: world.net.header(), SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
			})
		}
		projection.publish(world.net)
		world.mustStayOut(outcome.name+", unseen", SidecarRecoveryEndNone)
		if result := world.mustRecover(SidecarRecoveryPending); !bytes.Equal(result.StatementId, filed.StatementId) || len(world.api.postsSoFar(t)) != 1 {
			t.Fatalf("%s: the words while the server hides the log: %+v", outcome.name, result)
		}

		world.wait(5 * 24 * testConfigHourMs)
		world.mustStayOut(outcome.name+", past the 7 days", SidecarRecoveryExpired)
		second, err := world.recover()
		if posts := world.api.postsSoFar(t); len(posts) != 2 {
			t.Fatalf("%s: %d posts", outcome.name, len(posts))
		}
		last := filed.StatementId
		if outcome.owner {
			if err != nil || bytes.Equal(second.StatementId, filed.StatementId) {
				t.Fatalf("%s: a second request: %+v %v", outcome.name, second, err)
			}
			last = second.StatementId
			world.mustStayOut(outcome.name+", asked again", SidecarRecoveryEndNone)
		} else {
			if !errors.Is(err, ErrSidecarActRefused) {
				t.Fatalf("%s: a second request, which the log refuses: %v", outcome.name, err)
			}
			world.mustStayOut(outcome.name+", refused", SidecarRecoveryExpired)
		}

		projection.publish(world.net)
		projection.withhold(0)
		if _, err := world.joining.client.ReadUnconfirmedState(world.ctx); err != nil {
			t.Fatalf("%s: %v", outcome.name, err)
		}
		result, err := world.recover()
		if outcome.removed {
			if !errors.Is(err, ErrSidecarRevoked) || result.Ended != SidecarRecoveryRemoved {
				t.Fatalf("%s, shown late: %+v %v", outcome.name, result, err)
			}
		} else if err != nil || result.Phase != SidecarRecoveryAnchored || !bytes.Equal(result.StatementId, last) {
			t.Fatalf("%s, shown late: %+v %v", outcome.name, result, err)
		}
		if posts := world.api.postsSoFar(t); len(posts) != 2 {
			t.Fatalf("%s: %d posts at the end", outcome.name, len(posts))
		}
	}
}

// A server that shows a restarted device no entry at all tells it nothing of its request either: it stays out, and the
// words file nothing again while the request may still let it in. A device that lost what it read files nothing after that
// either, over a log that holds no binding of the words. One that kept the log and its newest base's rows (D-EVS-76) goes
// by them, as one that never stopped: its request's 7 days are over there, so the words ask again, once.
func TestAServerThatShowsNoEntryLeavesARecoveryWaiting(t *testing.T) {
	for _, kept := range []bool{false, true} {
		world := newRecoverTestWorld(t, true)
		projection, store := newTestConfigProjection(world.net), newTestConfigClientStore()
		world.readByClient(projection, store)
		if _, err := world.joining.client.ReadUnconfirmedState(world.ctx); err != nil {
			t.Fatal(err)
		}
		filed := world.mustRecover(SidecarRecoveryPending)
		projection.publish(world.net)
		world.mustStayOut("a request that waits", SidecarRecoveryEndNone)

		world.joining.client.Close()
		if !kept {
			store = newTestConfigClientStore()
		}
		projection.withhold(1)
		world.readByClient(projection, store)
		world.mustStayOut("a log without an entry", SidecarRecoveryEndNone)
		words := func(name string, postCount int) (*SidecarRecovery, error) {
			t.Helper()
			result, err := world.recover()
			if posts := world.api.postsSoFar(t); len(posts) != postCount || world.sidecar.admittedBy(world.joining) || world.sidecar.removedBy(world.joining) {
				t.Fatalf("kept %t: the words over a log without an entry, %s: %d posts", kept, name, len(posts))
			}
			return result, err
		}
		words("while the request may land", 1)
		world.wait(8 * 24 * testConfigHourMs)
		postCount := 1
		if kept {
			postCount = 2
		}
		if again, err := words("once its 7 days are over", postCount); kept && (err != nil || again.Phase != SidecarRecoveryPending || again.Ended != SidecarRecoveryEndNone) {
			t.Fatalf("the words over the kept rows: %+v, %v", again, err)
		}
		words("typed again", postCount)

		projection.withhold(0)
		if _, err := world.joining.client.ReadUnconfirmedState(world.ctx); err != nil {
			t.Fatalf("kept %t: the log shown again: %v", kept, err)
		}
		second := world.mustRecover(SidecarRecoveryPending)
		if second.Ended != SidecarRecoveryEndNone || bytes.Equal(second.StatementId, filed.StatementId) || len(world.api.postsSoFar(t)) != 2 {
			t.Fatalf("kept %t: the words once the log is shown again: %+v", kept, second)
		}
	}
}

// FS-16's forged genesis: a server serves the device a log of its own, on another genesis for the same network id,
// that binds M to the code's real key and admits the device, and a RecoveryWrap of its own that opens that log's head,
// even carrying the real network's genesis_sig. The anchor fails: head_alarm (fork) with that base's AuthPin, the
// record kept stopped, no pass run, nothing more signed, now or after a restart. A forged head claiming the real
// genesis over the forged log fails too.
func TestForgedGenesisRaisesForkAndStops(t *testing.T) {
	for _, claimsRealGenesis := range []bool{false, true} {
		real := newTestConfigNet(t)
		forgedNet := newRecoverTestNetOwnedBy(t, "forger's device")
		if bytes.Equal(real.signedGenesis, forgedNet.signedGenesis) {
			t.Fatal("the forged genesis is the real one")
		}
		world := newRecoverTestWorldOn(t, forgedNet, false, nil)
		// the binding in the forged log carries the real network's genesis_sig
		realGenesisSha256 := sha256.Sum256(real.signedGenesis)
		world.words = recoverTestWords(t, 0x60)
		world.bind(world.words, realGenesisSha256[:])
		if claimsRealGenesis {
			forgedHead, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: real.signedGenesis})
			if err != nil {
				t.Fatal(err)
			}
			world.heads.forged = forgedHead
		}

		result, err := world.recover()
		if !errors.Is(err, ErrSidecarRecoveryStopped) || !errors.Is(err, ErrGkmRecoveryAnchor) || result == nil || result.Phase != SidecarRecoveryStopped {
			t.Fatalf("real genesis claimed %v: a forged genesis: %+v %v", claimsRealGenesis, result, err)
		}
		if world.row() == nil {
			t.Fatal("the forged log did not admit the device")
		}
		alarms := world.events.of(SidecarEventHeadAlarm)
		basePin := world.net.log.State().Base()
		wantPin := configPinBytes(&bridge.AuthPin{Version: basePin.GetVersion(), Chain: bytes.Clone(world.net.log.State().base.chain[:])})
		if len(alarms) != 1 || alarms[0].HeadAlarm != SidecarHeadAlarmFork || !bytes.Equal(alarms[0].Evidence[0], wantPin) {
			t.Fatalf("real genesis claimed %v: the alarms: %+v", claimsRealGenesis, alarms)
		}
		if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor"}) {
			t.Errorf("real genesis claimed %v: calls %v", claimsRealGenesis, world.groups.calls)
		}
		world.expectSigns("stopped", "own sign-out")
		// it acts no further, now or after a restart, and alarms no more
		if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryStopped) || len(world.groups.calls) != 2 {
			t.Errorf("a call after the stop: %v, calls %v", err, world.groups.calls)
		}
		world.restart()
		if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryStopped) || len(world.groups.calls) != 2 {
			t.Errorf("a call after a restart: %v, calls %v", err, world.groups.calls)
		}
		world.expectSigns("stopped, restarted", "own sign-out")
		if len(world.events.of(SidecarEventHeadAlarm)) != 0 {
			t.Error("a restarted stop alarmed again")
		}
		if kept, err := world.sidecar.Recovery(); err != nil || kept.Phase != SidecarRecoveryStopped {
			t.Errorf("the kept recovery: %+v %v", kept, err)
		}
	}
}

// §22.7's forged RecoveryWrap: one a server sealed to M's public recovery key, under a generation whose C_g it chose,
// gives the anchor a key that is not the config group's. Whether the real head does not open under it, a forged head
// opens that does not chain to the verified log, or the real head's records are served with the forged key behind
// them, so the binding's body opens to nothing, the anchor fails with head_alarm and the device stops.
func TestForgedRecoveryWrapStops(t *testing.T) {
	forgedKey := &EvsRepoKey{repoId: testConfigId("config repo"), generation: 1, repoKey: bytes.Repeat([]byte{0xee}, gkmRepoKeyByteCount)}
	for _, served := range []string{"the real head, which does not open", "a forged head", "the real head over the forged key"} {
		world := newRecoverTestWorld(t, false)
		world.groups.key = forgedKey
		switch served {
		case "a forged head":
			forged, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: world.net.signedGenesis})
			if err != nil {
				t.Fatal(err)
			}
			// a record the verified log does not hold
			if forged, err = forged.WithFold([]ConfigFoldRecord{{Id: bytes.Repeat([]byte{1}, 32), N: 1, TimeMs: testConfigStartMs, Kind: bridge.AuthEntryKindStatement, Body: []byte("a forged record")}}, 1); err != nil {
				t.Fatal(err)
			}
			world.heads.forged = forged
		case "the real head over the forged key":
			world.heads.forged = world.heads.heads[1]
			world.heads.ladderKey = forgedKey
		}
		result, err := world.recover()
		if !errors.Is(err, ErrSidecarRecoveryStopped) || result.Phase != SidecarRecoveryStopped {
			t.Fatalf("%s: %+v %v", served, result, err)
		}
		if alarms := world.events.of(SidecarEventHeadAlarm); len(alarms) != 1 || alarms[0].HeadAlarm != SidecarHeadAlarmFork {
			t.Errorf("%s: the alarms: %+v", served, alarms)
		}
		if slices.Contains(world.groups.calls, "run") {
			t.Errorf("%s: the pass ran", served)
		}
		world.expectSigns(served, "own sign-out")
	}
}

// §7.9's cascade and QD-1034: a void leaves M no binding, nothing earlier restored. A stolen device rebinds M to
// another code and a compromise revocation of it voids that binding: the code the rebind replaced and the voided code
// are each refused as unbound, with self_admit on or off, nothing signed, kept, posted or asked of gkm. M's laptop,
// outside the cascade, then binds a fresh code (`ur keychain recovery-rotate`), by which the device recovers as by any
// code in effect.
func TestACodeACascadeVoidedRecoversNothing(t *testing.T) {
	for _, selfAdmit := range []bool{true, false} {
		world := newRecoverTestWorld(t, false)
		net := world.net
		stolen := net.device("m stolen", world.memberId)
		net.admitDevice(world.laptop, stolen, 0)
		sinceN := net.n + 1
		genesisSha256 := sha256.Sum256(net.signedGenesis)
		voidedWords := recoverTestWords(t, 0x70)
		world.bindBy(stolen, voidedWords, genesisSha256[:])
		net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(stolen, sinceN))
		if !selfAdmit {
			world.selfAdmitOff()
		}
		if state := net.log.State(); state.CurrentBinding(world.memberId) != nil || state.SelfAdmit() != selfAdmit {
			t.Fatalf("self_admit %v: the void left M a binding", selfAdmit)
		}

		tip := net.n
		for _, words := range []string{world.words, voidedWords} {
			_, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, words), SidecarActConfirmed)
			if !errors.Is(err, ErrSidecarRecoveryNoBinding) || !errors.Is(err, ErrSidecarRecoveryUnbound) {
				t.Errorf("self_admit %v: a code with no binding in effect: %v", selfAdmit, err)
			}
		}
		if kept, err := world.sidecar.Recovery(); err != nil || kept != nil {
			t.Errorf("self_admit %v: a record: %+v %v", selfAdmit, kept, err)
		}
		if pending, err := world.sidecar.pendingStatements(); err != nil || len(pending) != 0 {
			t.Errorf("self_admit %v: %d statements pending: %v", selfAdmit, len(pending), err)
		}
		if world.sidecar.RecoveryAwaitingAnchor() {
			t.Errorf("self_admit %v: the gate is up", selfAdmit)
		}
		if len(world.groups.calls) != 0 || len(world.api.postsSoFar(t)) != 0 || net.n != tip || world.row() != nil {
			t.Errorf("self_admit %v: gkm calls %v, %d posts, the log at %d from %d", selfAdmit, world.groups.calls, len(world.api.postsSoFar(t)), net.n, tip)
		}
		if !selfAdmit {
			continue
		}

		// the laptop binds a fresh code: a RecoveryBind, since M has no binding to replace
		world.words = recoverTestWords(t, 0x33)
		world.bind(world.words, genesisSha256[:])
		keys := recoverTestKeys(t, world.words)
		if binding := net.log.State().CurrentBinding(world.memberId); binding == nil || !bytes.Equal(binding.GetKeySha256(), keys.KeySha256()) ||
			binding.GetReason() != bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_UNSPECIFIED {
			t.Fatalf("the fresh binding: %v", binding)
		}
		keys.Erase()
		result := world.mustRecover(SidecarRecoveryAnchored)
		if result.Proposal || result.Entry == nil || !result.OfferRotate || world.row() == nil {
			t.Fatalf("the recovery by the fresh code: %+v", result)
		}
	}
}

// §7.9's anchor: admitted and not yet anchored, the device's upkeep uploads its ReaderKey, for which a rotator seals to
// it, and its identity key signs nothing else but its own sign-out; once the config group's key reaches it the anchor
// passes, and only then does it sign the rest.
func TestAnAdmittedRecoveryUploadsItsReaderKeyAloneBeforeItsAnchor(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	// gkm serves no wrap of the config group yet
	world.groups.key = nil
	waiting := world.mustRecover(SidecarRecoveryAdmitted)
	if waiting.Proposal || world.row() == nil || !strings.Contains(waiting.Waiting, "config group's key") ||
		!slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor"}) {
		t.Fatalf("admitted with no key: %+v, calls %v", waiting, world.groups.calls)
	}

	upkeepApi := &gkmTestUpkeepApi{}
	upkeepArgs, err := world.sidecar.GkmUpkeepArgs(upkeepApi, nil)
	if err != nil {
		t.Fatal(err)
	}
	upkeep, err := newGkmUpkeep(world.ctx, upkeepArgs)
	if err != nil {
		t.Fatal(err)
	}
	upkeep.pass(world.ctx)
	if len(upkeepApi.readerKeys) != 1 {
		t.Fatalf("before the anchor: %d ReaderKeys", len(upkeepApi.readerKeys))
	}
	world.expectSigns("admitted, before the anchor", "reader key", "own sign-out")

	// the config group's key reaches the device: the anchor passes, then the rest is signed
	world.groups.key = world.configKey
	world.mustRecover(SidecarRecoveryAnchored)
	if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "anchor", "run"}) {
		t.Errorf("calls %v", world.groups.calls)
	}
	world.expectSigns("anchored", "owner confirm", "gen rotate", "evs push", "reader wrap", "reader key", "own sign-out", "another's revocation", "agent subkey")
}

// §7.9's restart row: the device keeps its identity, sidecar_id and the statement's id, and a restart resumes the
// admission it filed. A post whose answer was lost goes again with the same bytes, which api answers with the entry it
// holds, so the log carries it once; a call after the restart files nothing new, refuses another code, and anchors
// once the window activates the proposal.
func TestRestartResumesProposal(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	world.api.answers = []string{"lost"}
	result := world.mustRecover(SidecarRecoveryPending)
	if result.Entry != nil || !result.Proposal {
		t.Fatalf("a lost answer: %+v", result)
	}
	tip := world.net.n
	posts := world.api.postsSoFar(t)
	if len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	statementId := result.StatementId

	world.restart()
	resumed := world.mustRecover(SidecarRecoveryPending)
	if !bytes.Equal(resumed.StatementId, statementId) || world.net.n != tip {
		t.Fatalf("the resumed recovery: %+v, the log at %d from %d", resumed, world.net.n, tip)
	}
	reposted := world.api.postsSoFar(t)
	if len(reposted) != 2 || !proto.Equal(reposted[0], reposted[1]) {
		t.Fatalf("the repost is not the same bytes: %d posts", len(reposted))
	}
	// nothing more goes once it has landed, and another code is refused
	world.restart()
	world.mustRecover(SidecarRecoveryPending)
	if len(world.api.postsSoFar(t)) != 2 {
		t.Errorf("a landed statement went again")
	}
	if _, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, recoverTestWords(t, 0x11)), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryOtherCode) {
		t.Errorf("another code: %v", err)
	}

	world.wait(72 * testConfigHourMs)
	if activated := world.net.activate(statementId); !activated.Accepted() {
		t.Fatalf("the activation: %v", activated.Refusal)
	}
	world.restart()
	world.mustRecover(SidecarRecoveryAnchored)
	if !slices.Equal(world.groups.calls, []string{"fetch admitted=false", "anchor", "run"}) {
		t.Errorf("calls %v", world.groups.calls)
	}
}

// A present membership claim determines which signed binding to look up. An invalid explicit claim cannot select
// the personal fallback.
func TestRecoveryMembershipHintUsesExplicitMemberClaim(t *testing.T) {
	userId, memberId := NewId(), NewId()
	for _, testCase := range []struct {
		name   string
		claims string
		want   Id
	}{
		{name: "personal", claims: fmt.Sprintf(`{"user_id":%q}`, userId), want: userId},
		{name: "team", claims: fmt.Sprintf(`{"user_id":%q,"member_id":%q}`, userId, memberId), want: memberId},
		{name: "empty member", claims: fmt.Sprintf(`{"user_id":%q,"member_id":""}`, userId)},
		{name: "malformed member", claims: fmt.Sprintf(`{"user_id":%q,"member_id":42}`, userId)},
		{name: "zero member", claims: fmt.Sprintf(`{"user_id":%q,"member_id":%q}`, userId, Id{})},
	} {
		func(t *testing.T) {
			memberId, ok := sidecarJwtRecoveryMemberId(testClientJwt(testCase.claims))
			if memberId != testCase.want || ok != (testCase.want != Id{}) {
				t.Fatalf("recovery membership hint is %s (accepted %t), want %s", memberId, ok, testCase.want)
			}
		}(t)
	}
}

// A wrong code counts, on the disk before it is compared, whether the member's binding or a recovery under way refuses
// it. Past five the right one is refused too, until the interval has passed, and a right one clears the count.
func TestRecoveryCodeTriesAreLimited(t *testing.T) {
	// an owner's recovery waits, where another member's lets the device in at once
	world := newRecoverTestWorld(t, true)
	attempts := func() int { return len(world.sidecar.instance.currentDocument().PassAttemptMillis) }
	try := func(words string, want error) {
		t.Helper()
		if _, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, words), SidecarActConfirmed); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	wrong := recoverTestWords(t, 0x11)
	try(wrong, ErrSidecarRecoveryUnbound)
	if attempts() != 1 {
		t.Fatalf("%d tries after a wrong code", attempts())
	}
	world.mustRecover(SidecarRecoveryPending)
	if attempts() != 0 {
		t.Fatalf("%d tries after the right code", attempts())
	}
	for range 5 {
		try(wrong, ErrSidecarRecoveryOtherCode)
	}
	try(wrong, ErrSidecarPassLimited)
	try(world.words, ErrSidecarPassLimited)
	if attempts() != 5 {
		t.Fatalf("%d tries", attempts())
	}
}

// What a recovery refuses keeps nothing: no statement, no record, no gate. Origins other than the person's
// confirmation; a code that is not M's binding in effect, another member's or one a rebind retired; a device admitted
// already by its member's laptop; no authority, no recovery seams, no judge; and api's refusal at the tip. A wrong code's
// count is all that stays (TestRecoveryCodeTriesAreLimited).
func TestRecoveryRefusalsKeepNothing(t *testing.T) {
	keepsNothing := func(world *recoverTestWorld, context string) {
		t.Helper()
		if kept, err := world.sidecar.Recovery(); err != nil || kept != nil {
			t.Errorf("%s: a record: %+v %v", context, kept, err)
		}
		if pending, err := world.sidecar.pendingStatements(); err != nil || len(pending) != 0 {
			t.Errorf("%s: %d statements pending: %v", context, len(pending), err)
		}
		if world.sidecar.RecoveryAwaitingAnchor() {
			t.Errorf("%s: the gate is up", context)
		}
	}

	world := newRecoverTestWorld(t, false)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, world.words), origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	keepsNothing(world, "a mode")
	if _, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, recoverTestWords(t, 0x11)), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryUnbound) {
		t.Errorf("an unbound code: %v", err)
	}
	keepsNothing(world, "an unbound code")
	genesisSha256 := sha256.Sum256(world.net.signedGenesis)
	retired := world.words
	world.words = recoverTestWords(t, 0x22)
	world.bind(world.words, genesisSha256[:])
	if _, err := world.sidecar.RecoverWithCode(world.ctx, recoverTestCode(t, retired), SidecarActConfirmed); !errors.Is(err, ErrSidecarRecoveryUnbound) {
		t.Errorf("a retired code: %v", err)
	}
	keepsNothing(world, "a retired code")
	world.api.answers = []string{"ok"}
	func() {
		removeRecovery := world.sidecar.InstallRecovery(nil)
		defer world.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: world.groups, Heads: world.heads})
		removeRecovery()
		if _, err := world.recover(); !errors.Is(err, ErrSidecarRecoveryUnavailable) {
			t.Errorf("no recovery seams: %v", err)
		}
	}()
	keepsNothing(world, "no seams")
	if len(world.api.postsSoFar(t)) != 0 {
		t.Errorf("a refused recovery posted")
	}

	// api refuses the statement at the tip: nothing is kept
	refused := newRecoverTestWorld(t, false)
	refused.net.mustPost(refused.net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: refused.net.header(), MemberId: refused.memberId.Bytes()})
	if _, err := refused.recover(); err == nil {
		t.Errorf("a removed member's code recovered")
	}
	keepsNothing(refused, "a removed member")

	// a device its member's laptop admitted needs no code
	admitted := newRecoverTestWorld(t, false)
	identity := admitted.sidecar.currentIdentity()
	admitted.net.mustPost(admitted.laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: admitted.net.header(), NetworkId: admitted.net.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
		IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, MemberId: admitted.memberId.Bytes(),
	})
	if _, err := admitted.recover(); !errors.Is(err, ErrSidecarRecoveryAdmitted) {
		t.Errorf("an admitted device: %v", err)
	}
	keepsNothing(admitted, "an admitted device")
}

// The anchor's own rows on a log with a fold, the binding a record of the head's: a head that chains passes; one
// missing a record, on another genesis or of another network fails; a sealed body under a generation the ladder does
// not reach, or a log that holds nothing the head's records reach, could not run, which stops nothing.
func TestTheAnchorChecksTheHeadAndTheBindingOnItsChain(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.foldTo(2)
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	log, err := configRecoveryLog(world.net.log)
	if err != nil {
		t.Fatal(err)
	}
	keyAt := func(generation uint64) *EvsRepoKey {
		if generation == world.configKey.Generation() {
			return world.configKey
		}
		return nil
	}
	args := func(head *ConfigHead) *recoveryCodeAnchorArgs {
		return &recoveryCodeAnchorArgs{log: log, head: head, keyAt: keyAt, networkId: world.net.networkId, memberId: world.memberId, signingPublicKey: keys.SigningPublicKey()}
	}
	head := world.heads.heads[2]
	if err := checkRecoveryCodeAnchor(args(head)); err != nil {
		t.Fatalf("a head that chains: %v", err)
	}

	records, err := head.RecordsIn(0, head.FoldedThrough())
	if err != nil {
		t.Fatal(err)
	}
	short, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: world.net.signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	shortRecords := []ConfigFoldRecord{}
	for _, record := range records[:len(records)-1] {
		shortRecords = append(shortRecords, ConfigFoldRecord{Id: record.GetId(), N: record.GetN(), TimeMs: record.GetTimeMs(), Kind: record.GetKind(), Body: record.GetBody()})
	}
	if short, err = short.WithFold(shortRecords, head.FoldedThrough()); err != nil {
		t.Fatal(err)
	}
	otherGenesis, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: newRecoverTestNetOwnedBy(t, "another owner").signedGenesis})
	if err != nil {
		t.Fatal(err)
	}
	edited := func(head *ConfigHead, edit func(edited *recoveryCodeAnchorArgs)) *recoveryCodeAnchorArgs {
		anchorArgs := args(head)
		edit(anchorArgs)
		return anchorArgs
	}
	otherKeys := testRecoveryKeys(t, 0x77)
	for name, failing := range map[string]*recoveryCodeAnchorArgs{
		"a head missing a record": args(short),
		"another genesis":         args(otherGenesis),
		"another network":         edited(head, func(edited *recoveryCodeAnchorArgs) { edited.networkId = testConfigId("another network") }),
		"another member":          edited(head, func(edited *recoveryCodeAnchorArgs) { edited.memberId = testConfigId("another member") }),
		// its hash names no binding of the member's on the chain
		"another code's signing key": edited(head, func(edited *recoveryCodeAnchorArgs) { edited.signingPublicKey = otherKeys.SigningPublicKey() }),
	} {
		if err := checkRecoveryCodeAnchor(failing); !errors.Is(err, ErrGkmRecoveryAnchor) {
			t.Errorf("%s: %v", name, err)
		}
	}
	trimmed := *log
	trimmed.HeldFrom = head.FoldedThrough() + 2
	for name, unrun := range map[string]*recoveryCodeAnchorArgs{
		"no ladder to the body's generation":     edited(head, func(edited *recoveryCodeAnchorArgs) { edited.keyAt = nil }),
		"no head":                                args(nil),
		"a log holding nothing the head reaches": edited(head, func(edited *recoveryCodeAnchorArgs) { edited.log = &trimmed }),
		// keys erased or cut short say nothing about the network
		"no signing key":                       edited(head, func(edited *recoveryCodeAnchorArgs) { edited.signingPublicKey = nil }),
		"the signing key's Ed25519 half alone": edited(head, func(edited *recoveryCodeAnchorArgs) { edited.signingPublicKey = keys.SigningPublicKey()[:32] }),
	} {
		if err := checkRecoveryCodeAnchor(unrun); err == nil || errors.Is(err, ErrGkmRecoveryAnchor) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A device that has a store's keys already holds the words to that store's Genesis all the same: a log another made up
// names the device, the member and the code's hash, and its binding signs another Genesis.
func TestAHeldKeyAnchorsAStoreAsAWrapDoes(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	anchor := func() error {
		return (&recoveryAnchor{
			networkId: world.net.networkId, memberId: world.memberId, keys: keys, authority: world.authority, view: world.authority, heads: world.heads,
		}).runHeld(world.ctx, world.configKey)
	}
	if err := anchor(); err != nil {
		t.Fatalf("the member's own store: %v", err)
	}
	moved := 0
	world.heads.beforeFirstRead = func() {
		moved += 1
		world.net.createRepo("made during the check")
	}
	if err := anchor(); err != nil || moved != 1 {
		t.Fatalf("a log that moved under the check %d times: %v", moved, err)
	}
	world.bind(world.words, bytes.Repeat([]byte{9}, sha256.Size))
	if err := anchor(); !errors.Is(err, ErrGkmRecoveryAnchor) {
		t.Fatalf("a store whose binding signs another Genesis: %v", err)
	}
}

// ConfigAuthority answers the judge and the anchor's view from the client's verified log, as the helpers do: the
// device's own SidecarAdmit by M's laptop takes effect, a garbled one does not, and the view names the log's genesis,
// base and every entry it keeps.
func TestConfigAuthorityJudgesAndShowsTheAnchorItsLog(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	client := &ConfigClient{clock: world.clock}
	client.configLog.Store(world.net.log)
	authority := client.Authority()
	identity := world.sidecar.currentIdentity()
	admit := world.net.sign(world.laptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: world.net.header(), NetworkId: world.net.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
		IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, MemberId: world.memberId.Bytes(),
	})
	if err := authority.JudgeStatement(admit); err != nil {
		t.Errorf("the laptop's admission: %v", err)
	}
	if err := authority.JudgeStatement([]byte("not a statement")); err == nil {
		t.Error("a garbled statement takes effect")
	}
	log, err := authority.RecoveryLog()
	if err != nil {
		t.Fatal(err)
	}
	if log.GenesisChain != bridge.GenesisChain(world.net.signedGenesis) || log.ConfigRepoId != testConfigId("config repo") ||
		log.Base.GetVersion() != 1 || log.BasePin.GetVersion() != 1 || log.HeldFrom != 1 || uint64(len(log.Held)) != world.net.n ||
		log.HeldPrevChain != bridge.GenesisChain(world.net.signedGenesis) {
		t.Errorf("the view: %+v", log)
	}
	pin := authority.Pin()
	if !proto.Equal(log.Tip, pin) {
		t.Fatalf("the anchor log tip %v, want %v", log.Tip, pin)
	}
	log.Tip = nil
	if rebuilt, err := log.anchorTip(); err != nil || !proto.Equal(rebuilt, pin) {
		t.Fatalf("the retained entries give tip %v, want %v: %v", rebuilt, pin, err)
	}
	if (&ConfigAuthority{client: &ConfigClient{}}).JudgeStatement(admit) == nil {
		t.Error("a client with no log judged")
	}
}

// No device keeps the code: after a recovery anchored, neither the state directory's bytes nor any record of the core
// or gkm namespaces as it decrypts holds the code's entropy, its Ed25519 seed or its words, and the record holds the
// key's hash alone.
func TestRecoveryKeepsNoCode(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	world.mustRecover(SidecarRecoveryAnchored)
	code := recoverTestCode(t, world.words)
	entropy := bytes.Clone(code.entropy[:])
	code.Erase()
	keys, err := deriveRecoveryKeys(entropy)
	if err != nil {
		t.Fatal(err)
	}
	needles := testRecoverySecretNeedles(t, entropy, strings.Fields(world.words))
	needles["the words as typed"] = []byte(world.words)
	scan := func(where string, content []byte) {
		for name, needle := range needles {
			if bytes.Contains(content, needle) {
				t.Errorf("%s holds %s", where, name)
			}
		}
	}
	for path, content := range backendSnapshot(t, world.instance.backend) {
		scan(path, content)
	}
	for _, namespace := range []string{sidecarCoreSecretsNamespace, gkmUpkeepSecretsNamespace} {
		secrets := world.instance.secrets(world.net.networkId, namespace)
		names, err := secrets.List("")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			content, err := secrets.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			scan(namespace+"/"+name, content)
		}
	}
	record, err := loadSidecarRecoveryRecord(world.sidecar.currentCoreSecrets())
	if err != nil || record == nil || !bytes.Equal(record.KeySha256, keys.KeySha256()) || record.Phase != SidecarRecoveryAnchored {
		t.Errorf("the record: %+v %v", record, err)
	}
}

// Both a directly effective binding and a cosigned proposal reopen the same recovery public key on a fresh
// folded head, even though the row of the cosigned binding names its approval rather than its proposal.
func TestVerifiedRecoveryBindingOpensAtItsPinAcrossAFold(t *testing.T) {
	for _, cosigned := range []bool{false, true} {
		var world *recoverTestWorld
		if cosigned {
			team := newTestConfigTeam(t)
			world = newRecoverTestWorldOn(t, team.testConfigNet, true, &team.adminB)
		} else {
			world = newRecoverTestWorld(t, false)
		}
		keys := recoverTestKeys(t, world.words)
		keyAt := func(generation uint64) *EvsRepoKey {
			if generation == world.configKey.Generation() {
				return world.configKey
			}
			return nil
		}
		check := func(state *ConfigState) {
			t.Helper()
			key, err := state.recoveryKey(world.memberId, keyAt)
			if err != nil || !bytes.Equal(key.BindingKeySha256, keys.KeySha256()) || !bytes.Equal(key.XwingPublicKey, keys.XwingPublicKey()) {
				t.Fatalf("cosigned %t, binding at %d: %v", cosigned, state.CurrentBinding(world.memberId).GetAt(), err)
			}
		}
		check(world.net.log.State())
		world.foldTo(2)
		check(world.net.log.State())
		head := world.heads.heads[2]
		records, err := head.RecordsIn(0, head.FoldedThrough())
		if err != nil {
			t.Fatal(err)
		}
		state := world.net.log.State()
		fresh := &ConfigState{networkId: state.networkId, genesisChain: state.genesisChain, members: state.members,
			recoveryBodies: configFoldedRecoveryBodies([]*bridge.MemberRow{state.Member(world.memberId)}, records)}
		check(fresh)
		keys.Erase()
	}
}
