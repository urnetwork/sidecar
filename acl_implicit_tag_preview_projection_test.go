//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A native ref with a signed config head, plus an independent full client's accepted base naming that exact position.
type testImplicitTagSpillWorld struct {
	t          *testing.T
	world      *evsTestWorld
	reader     *EvsConfigHeadReader
	client     *ConfigClient
	projection *testConfigProjection
	version    uint64
	chain      [sha256.Size]byte
	blockLog   atomic.Bool
	logReads   atomic.Int64
}

// Publishes a synthetic genesis and BASE over an independently signed native config ref.
func newTestImplicitTagSpillWorld(t *testing.T) *testImplicitTagSpillWorld {
	t.Helper()
	world := newEvsTestWorld(t)
	world.config.repo.Kind = protocol.RepoKind_REPO_KIND_CONFIG
	world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
	fixture := &testImplicitTagSpillWorld{
		t: t, world: world,
	}
	genesis := &bridge.Genesis{
		NetworkId: testNetworkId.Bytes(), ConfigRepoId: world.repoId.Bytes(),
		OwnerMemberId: testConfigId("EVS review owner").Bytes(), OwnerSidecarId: world.signer.sidecarId.Bytes(),
		OwnerIdentityPublicKey: world.signer.publicKey(), TimeMs: testConfigStartMs,
	}
	signedGenesis := fixture.sign(bridge.SignedType_SIGNED_GENESIS, genesis)
	tags := testImplicitTagPreviewTags(t)
	fixture.version, fixture.chain = evsConfigHeadTestPush(t, world, signedGenesis, map[string][]byte{ConfigHeadTagsPath: tags})
	fixture.exactHead()
	transport := evsTestReaderThrough(t, world, http.HandlerFunc(fixture.serve), newEvsTestStore(t), world.gkm, world.signer.sidecarId)
	var err error
	fixture.reader, err = NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: transport.client.Repo(world.repoId)})
	if err != nil {
		t.Fatal(err)
	}

	head, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: signedGenesis, ConfigHeadTagsPath: tags})
	if err != nil {
		t.Fatal(err)
	}
	genesisChain := bridge.GenesisChain(signedGenesis)
	rows, err := CompileProjectionRows(head, configGenesisCompileRows(genesis, genesisChain))
	if err != nil {
		t.Fatal(err)
	}
	rowsHash := sha256.Sum256(rows)
	header := &bridge.ProjectionHeader{
		NetworkId: testNetworkId.Bytes(), Version: 1, PrevChain: genesisChain[:],
		ConfigVersion: fixture.version, ConfigHeadSha256: fixture.chain[:],
		RowsSha256: rowsHash[:], RowsByteCount: uint32(len(rows)),
	}
	entry := testConfigMarshal(t, &bridge.AuthEntry{
		NetworkId: testNetworkId.Bytes(), N: 1, PrevChain: genesisChain[:], Kind: bridge.AuthEntryKindBase,
		TimeMs: testConfigStartMs + 1000, Body: fixture.sign(bridge.SignedType_SIGNED_PROJECTION_HEADER, header),
	})
	fixture.projection = &testConfigProjection{
		networkId: testNetworkId, signedGenesis: signedGenesis, entries: [][]byte{entry},
		rows: map[[sha256.Size]byte][]byte{rowsHash: rows}, pageCount: 1024, retainedFrom: 1,
	}
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = true
	settings.LogSettings = testConfigLogSettings()
	settings.Log = NewNoopLogger()
	fixture.client, err = NewConfigClient(t.Context(), &ConfigClientArgs{
		NetworkId: testNetworkId, GenesisChain: genesisChain, Projection: fixture.projection, Heads: fixture.reader,
		Clock: newTestConfigClock(), Settings: settings,
		beforeWork: func(ctx context.Context) (func(), error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fixture.client.Close)
	if err := fixture.client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	state, checked, err := fixture.client.implicitTagPreviewCheckedBase(t.Context(), world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if state.n != 1 || checked.version != fixture.version || checked.chain != fixture.chain || !checked.head.sameFiles(head) {
		t.Fatal("the native client did not install the accepted signed base and its raw files")
	}
	return fixture
}

// Signs an authority statement with the fixture’s independent EVS writer, the authenticated Genesis Owner.
func (self *testImplicitTagSpillWorld) sign(kind bridge.SignedType, body proto.Message) []byte {
	self.t.Helper()
	signed, err := self.world.signer.sign(bridge.SignedPurposeAuthority, kind, testConfigMarshal(self.t, body), nil)
	if err != nil {
		self.t.Fatal(err)
	}
	return testConfigMarshal(self.t, signed)
}

// Serves native EVS frames in process and can withhold only the raw ref log.
func (self *testImplicitTagSpillWorld) serve(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/log") {
		self.logReads.Add(1)
		if self.blockLog.Load() {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
	}
	self.world.ServeHTTP(writer, request)
}

// Supplies real head summary coordinates with an exact-head capable host.
func (self *testImplicitTagSpillWorld) exactHead() {
	world := self.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	world.headOverride = nil
	summary := world.headSummaryWithLock()
	summary.SupportsExactHead = true
	world.headOverride = summary
}

type testImplicitTagProjectionHeadReader struct {
	ConfigHeadReader
	reads   atomic.Uint64
	blocked *atomic.Bool
}

func (self *testImplicitTagProjectionHeadReader) ReadConfigHead(ctx context.Context, version uint64, chain []byte) (*ConfigHead, error) {
	self.reads.Add(1)
	if self.blocked.Load() {
		return nil, ErrConfigHeadUnavailable
	}
	return self.ConfigHeadReader.ReadConfigHead(ctx, version, chain)
}

type testImplicitTagProjectionBlobStore struct {
	SidecarStore
	blocked *atomic.Bool
	reads   *atomic.Uint64
}

func (self *testImplicitTagProjectionBlobStore) Open(name string) (io.ReadCloser, error) {
	self.reads.Add(1)
	if self.blocked.Load() {
		return nil, ErrConfigHeadUnavailable
	}
	return self.SidecarStore.Open(name)
}

func TestImplicitTagInventoryPreviewUsesNativeSpillProjection(t *testing.T) {
	native := newTestImplicitTagSpillWorld(t)
	client := native.client
	checked := client.localHead.Load()
	tagFile := checked.head.files[ConfigHeadTagsPath]
	if tagFile == nil || tagFile.blob == nil || !tagFile.blob.stored {
		t.Fatal("the verified native tags file did not spill")
	}
	var blocked atomic.Bool
	var storeReads atomic.Uint64
	for _, file := range checked.head.files {
		if file.blob != nil {
			file.blob.store = &testImplicitTagProjectionBlobStore{
				SidecarStore: file.blob.store, blocked: &blocked, reads: &storeReads,
			}
		}
	}
	// The native daemon's reader is also a delegate. Capture uses the exact checked
	// head from the client and works through the normal reader interface.
	heads := &testImplicitTagProjectionHeadReader{ConfigHeadReader: native.reader, blocked: &blocked}
	client.args.Heads = heads
	owner, err := IdFromBytes(client.State().Genesis().GetOwnerMemberId())
	if err != nil {
		t.Fatal(err)
	}
	signer := native.world.signer
	device := testConfigDevice{sidecarId: signer.sidecarId, memberId: owner, key: signer.privateKey}
	running := testImplicitTagPreviewSidecar(&testImplicitTagPreviewWorld{
		t: t, client: client, clock: newTestConfigClock(),
	}, device)
	follower := running.ConfigFollower()
	acl, err := NewAclFollower(follower.ctx, &AclFollowerArgs{
		Source: client,
		Heads:  heads,
		Engine: NewAclEngine(device.sidecarId, &sidecarConfigFollowerAclStates{client: client}, nil, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(acl.Close)
	follower.stateLock.Lock()
	follower.aclFollower = acl
	follower.stateLock.Unlock()
	deadline, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	for {
		local, changed := acl.Local()
		if local != nil {
			break
		}
		select {
		case <-changed:
		case <-deadline.Done():
			t.Fatal("the native ACL follower did not install its checked local policy")
		}
	}
	compiled := acl.local.Load()
	if compiled == nil || compiled.preview == nil || compiled.previewAt != checked || compiled.head != checked.head {
		t.Fatal("the native local compile did not retain the exact checked projection")
	}
	blocked.Store(true)
	native.blockLog.Store(true)
	opens, lookups := storeReads.Load(), heads.reads.Load()
	if opens == 0 || lookups == 0 {
		t.Fatal("the native compile did not exercise both read traps")
	}
	logReads, projectionReads := native.logReads.Load(), native.projection.readCount()
	pin := client.Pin()
	before := backendSnapshot(t, running.instance.backend)
	networkId := client.NetworkId()
	inventory, err := aclReadImplicitTagInventory(networkId, true, testImplicitTagPreviewTags(t), aclImplicitTagNamespaces{})
	if err != nil {
		t.Fatal(err)
	}
	want := implicitTagPreviewOf(networkId, device.sidecarId, checked, inventory)
	result, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
	if err != nil || result == nil || result.ReviewSha256 != want.ReviewSha256 ||
		!slices.Equal(result.Direct, want.Direct) || !slices.Equal(result.Reserved, want.Reserved) {
		t.Fatalf("preview from the checked native projection returned %+v, %v", result, err)
	}

	// The same coordinates on a newly published handle do not inherit the captured projection.
	replacement := *checked
	client.localHead.Store(&replacement)
	result, err = running.PreviewImplicitTagInventory(t.Context(), networkId)
	if result != nil || !errors.Is(err, ErrConfigHeadUnavailable) {
		t.Fatalf("a replacement handle supplied names: %+v, %v", result, err)
	}
	client.localHead.Store(checked)
	if storeReads.Load() != opens || heads.reads.Load() != lookups || native.logReads.Load() != logReads ||
		native.projection.readCount() != projectionReads || !proto.Equal(pin, client.Pin()) ||
		!snapshotsEqual(before, backendSnapshot(t, running.instance.backend)) {
		t.Fatal("preview used its reader or spill store, or changed accepted local state")
	}
}

func TestImplicitTagInventoryProjectionChecksLiveGrantAndClaims(t *testing.T) {
	net, _, _, activatedAt := testConfigGrantActivation(t, testConfigId("projection live grant").Bytes())
	before, after := net.statesAt[activatedAt-1], net.log.State()
	if before == nil || before.Base() != after.Base() {
		t.Fatal("the grant fixture changed the accepted head")
	}
	source := AclDerivedAtom(AclDerivedAtomSidecar, net.owner.sidecarId.Bytes())
	withTag := func(head *ConfigHead, name string, id Id) *ConfigHead {
		t.Helper()
		tags := &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{{Name: name, AtomId: id.Bytes()}}}
		next, err := head.WithFile(ConfigHeadTagsPath, testConfigMarshal(t, tags))
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	projection := testCompileImplicitTagProjection(t, before, withTag(testConfigHead(t, net), "ordinary", source))
	if result, err := projection.review(before); result == nil || err != nil {
		t.Fatalf("unmaterialized source refused the preview: %+v, %v", result, err)
	}
	if result, err := projection.review(after); result != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("late grant source reached the preview: %+v, %v", result, err)
	}

	enclave := newTestEnclaveNet(t)
	before = enclave.log.State()
	enclaveId := testConfigId("projection enclave")
	claimId := EnclaveIdTagAtom(enclaveId)
	enclaveName := strings.TrimPrefix(EnclaveTagName(enclaveId), "tag:")
	head := testConfigHead(t, enclave.testConfigNet)
	alias := testCompileImplicitTagProjection(t, before, withTag(head, "ordinary", claimId))
	reserved := testCompileImplicitTagProjection(t, before, withTag(head, enclaveName, claimId))
	enclave.mustPost(enclave.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		enclave.enclaveAdmission(enclave.incarnation("projection enclave"), enclave.member, enclaveId))
	after = enclave.log.State()
	if before.Base() != after.Base() || after.EnclaveTagClaim(claimId) == nil {
		t.Fatal("the claim fixture did not apply above the same head")
	}
	if result, err := alias.review(before); result == nil || err != nil {
		t.Fatalf("the initially unclaimed tag refused the preview: %+v, %v", result, err)
	}
	if result, err := alias.review(after); result != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("the late claim alias reached the preview: %+v, %v", result, err)
	}
	if result, err := reserved.review(after); result == nil || err != nil || len(result.admissionTagIds) != 0 {
		t.Fatalf("the matching reserved claim was altered: %+v, %v", result, err)
	}
}

func TestImplicitTagInventoryProjectionPreservesCompileAndVisitsMergedAtoms(t *testing.T) {
	raw := testImplicitTagPreviewTags(t)
	world := newTestImplicitTagPreviewWorld(t, "projection compiler bytes", raw)
	state := world.client.State()
	head := world.withFile(ConfigHeadPolicyPath, []byte(`{"tagOwners":{"tag:reviewed":["autogroup:admin"]}}`))
	rows := ConfigCompileRowsOf(state)
	stock, err := CompileProjectionRows(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	id := testConfigId("reviewed ordinary atom")
	defer RegisterConfigAclCompiler(func(head *ConfigHead, rows *ConfigCompileRows) (*protocol.AclRows, error) {
		var projection *aclImplicitTagProjection
		input, err := newAclCompileInput(head, rows, func(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable) {
			projection = newAclImplicitTagProjection(networkId, present, raw, table)
		})
		if err != nil {
			return nil, err
		}
		compiler, err := newAclCompilerWithProjection(input, projection)
		if err != nil {
			return nil, err
		}
		if projection == nil || !projection.atoms[id].materialized || projection.atoms[id].foreign {
			t.Fatal("the compile did not observe its explicit tag")
		}
		if err := compiler.compileBridge(); err != nil {
			return nil, err
		}
		return compiler.rows, nil
	})()
	observed, err := CompileProjectionRows(head, rows)
	if err != nil || !bytes.Equal(stock, observed) {
		t.Fatalf("the observer changed compiled projection bytes: %v", err)
	}

	input, err := NewAclCompileInput(head, rows)
	if err != nil {
		t.Fatal(err)
	}
	compiler, err := newAclCompilerTables(input)
	if err != nil {
		t.Fatal(err)
	}
	compiler.tagProjection = newAclImplicitTagProjection(state.NetworkId(), true, raw, input.Tags)
	alreadyHeld := &protocol.AclAtom{Atom: id.Bytes()}
	compiler.mergeAtom(alreadyHeld)
	if _, err := compiler.atom(AclSelector{Kind: AclSelectorTag, Name: "reviewed"}); err != nil {
		t.Fatal(err)
	}
	if !compiler.tagProjection.atoms[id].materialized || compiler.atoms[id] != alreadyHeld {
		t.Fatal("a fixed visit to a merged row was lost or changed the row")
	}
	compiler.mergeDerivedAtom(&protocol.AclAtom{Atom: id.Bytes()})
	if !compiler.tagProjection.atoms[id].foreign || compiler.atoms[id] != alreadyHeld {
		t.Fatal("the derived visit lost its provenance or replaced the merged row")
	}
}

func TestImplicitTagInventoryProjectionBoundsReservedAndCanonicalFiles(t *testing.T) {
	networkId := testConfigId("bounded projection")
	absent := newAclImplicitTagProjection(networkId, false, nil, nil)
	empty := newAclImplicitTagProjection(networkId, true, nil, &protocol.ConfigAtomTable{})
	if absent == nil || empty == nil || absent.inventory.commitment == empty.inventory.commitment {
		t.Fatal("the summary lost the tags file's presence")
	}
	canonical := testImplicitTagPreviewTags(t)
	noncanonical := slices.Concat(canonical[:1], []byte{canonical[1] | 0x80, 0}, canonical[2:])
	decoded := &protocol.ConfigAtomTable{}
	if err := proto.Unmarshal(noncanonical, decoded); err != nil || len(decoded.GetAtoms()) != 1 {
		t.Fatalf("the nonminimal encoding did not decode to the canonical row: %v", err)
	}
	if p := newAclImplicitTagProjection(networkId, true, noncanonical, decoded); p != nil {
		t.Fatal("noncanonical file bytes were cached")
	}
	settings := DefaultAclImplicitTagSettings()
	if p := newAclImplicitTagProjection(networkId, true, make([]byte, settings.PreviewMaxByteCount+1), nil); p != nil {
		t.Fatal("the byte limit did not cover the whole table")
	}
	table := &protocol.ConfigAtomTable{}
	for index := range settings.PreviewRowMaxCount + 1 {
		name := fmt.Sprintf("enclave-%05d", index)
		table.Atoms = append(table.Atoms, &protocol.ConfigAtomName{Name: name, AtomId: testConfigId(name).Bytes()})
	}
	raw := testConfigMarshal(t, table)
	if len(raw) > settings.PreviewMaxByteCount || newAclImplicitTagProjection(networkId, true, raw, table) != nil {
		t.Fatal("the reserved rows did not exercise the separate row limit")
	}
	world := newTestImplicitTagPreviewWorld(t, "oversized optional projection", nil)
	head := world.withFile(ConfigHeadTagsPath, raw)
	var projection *aclImplicitTagProjection
	input, err := newAclCompileInput(head, ConfigCompileRowsOf(world.client.State()), func(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable) {
		projection = newAclImplicitTagProjection(networkId, present, raw, table)
	})
	if err != nil {
		t.Fatal(err)
	}
	if local, err := compileAclLocal(input, projection); projection != nil || local == nil || err != nil {
		t.Fatalf("the optional row limit affected ordinary compilation: %v", err)
	}
}

func testCompileImplicitTagProjection(t *testing.T, state *ConfigState, head *ConfigHead) *aclImplicitTagProjection {
	t.Helper()
	var projection *aclImplicitTagProjection
	input, err := newAclCompileInput(head, ConfigCompileRowsOf(state), func(networkId Id, present bool, raw []byte, table *protocol.ConfigAtomTable) {
		projection = newAclImplicitTagProjection(networkId, present, raw, table)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compileAclLocal(input, projection); err != nil {
		t.Fatal(err)
	}
	if projection == nil {
		t.Fatal("the fixture did not yield a canonical projection")
	}
	return projection
}

func testApplyImplicitTagAudit(t *testing.T, world *testImplicitTagPreviewWorld, kind bridge.SignedType, body proto.Message) *ConfigState {
	t.Helper()
	base := world.client.State().Base()
	verdict, _ := world.net.propose(world.net.owner, kind, body)
	if !verdict.Accepted() || len(verdict.CompletedProposalId) == 0 {
		t.Fatalf("the signed audit statement did not take effect: %v", verdict.Refusal)
	}
	world.publish()
	current := world.client.State()
	if current.Base() != base {
		t.Fatal("the audit statement changed the accepted head")
	}
	return current
}

func TestImplicitTagInventoryProjectionTracksLiveAudit(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "projection audit tail", testImplicitTagPreviewTags(t))
	readerId := testConfigId("reviewed ordinary atom")
	world.advanceHead(world.withFile(ConfigHeadPolicyPath, []byte(`{"audit":{"reader":"tag:reviewed","repos":["kind:vault"]}}`)))
	state := world.client.State()
	projection := testCompileImplicitTagProjection(t, state, world.head)
	live := testApplyImplicitTagAudit(t, world, bridge.SignedType_SIGNED_AUDIT_OPT_IN, &protocol.AuditOptIn{
		Header: world.net.header(), ReaderAtoms: [][]byte{readerId.Bytes()}, NotAfter: state.TimeMs() + int64(time.Hour/time.Millisecond),
	})
	if result, err := projection.review(live); result == nil || err != nil {
		t.Fatalf("same-head opt-in did not keep the exact inventory: %+v, %v", result, err)
	}
	// A reader newly materialized at the head cannot exceed the physical row bound.
	full := *projection
	full.atomBound = aclRowsMaxAtomCount
	if result, err := full.review(state); result == nil || err != nil {
		t.Fatalf("the inactive reader counted against the atom bound: %+v, %v", result, err)
	}
	if result, err := full.review(live); result != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("a late reader beyond the atom bound returned %+v, %v", result, err)
	}

	world.advanceHead(world.head)
	state = world.client.State()
	projection = testCompileImplicitTagProjection(t, state, world.head)
	isReader := func(atom *protocol.AclAtom) bool { return bytes.Equal(atom.GetAtom(), readerId[:]) }
	if !slices.ContainsFunc(state.aclRows.GetAtoms(), isReader) || projection.atoms[readerId].materialized {
		t.Fatal("the base did not hold a purely audit-materialized row")
	}
	if result, err := projection.review(state); result == nil || err != nil {
		t.Fatalf("the active audit reader did not explain its row: %+v, %v", result, err)
	}
	ended := testApplyImplicitTagAudit(t, world, bridge.SignedType_SIGNED_AUDIT_OPT_OUT, &protocol.AuditOptOut{Header: world.net.header()})
	if !slices.ContainsFunc(ended.aclRows.GetAtoms(), isReader) {
		t.Fatal("the opt-out did not leave the base's physical row to check")
	}
	if result, err := projection.review(ended); result != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("an opted-out audit reader still explained a row: %+v, %v", result, err)
	}
}

func TestImplicitTagInventoryProjectionChecksConditionalAuditTargets(t *testing.T) {
	for _, test := range []struct {
		name         string
		recordAtom   string
		reader       string
		wantsRefusal bool
	}{
		{name: "reader unresolved", reader: "missing", recordAtom: "other reader", wantsRefusal: true},
		{name: "record matches the reader with an unresolved repo", reader: "reviewed", recordAtom: "reviewed ordinary atom", wantsRefusal: true},
		{name: "record names another reader", reader: "reviewed", recordAtom: "other reader"},
	} {
		world := newTestImplicitTagPreviewWorld(t, "projection audit "+test.name, testImplicitTagPreviewTags(t))
		world.advanceHead(world.withFile(ConfigHeadPolicyPath, []byte(fmt.Sprintf(`{"audit":{"reader":"tag:%s","repos":["evs:missing"]}}`, test.reader))))
		state := world.client.State()
		projection := testCompileImplicitTagProjection(t, state, world.head)
		if before, err := projection.review(state); before == nil || err != nil {
			t.Fatalf("%s, before opt-in: %+v, %v", test.name, before, err)
		}
		live := testApplyImplicitTagAudit(t, world, bridge.SignedType_SIGNED_AUDIT_OPT_IN, &protocol.AuditOptIn{
			Header: world.net.header(), ReaderAtoms: [][]byte{testConfigId(test.recordAtom).Bytes()},
			NotAfter: state.TimeMs() + int64(time.Hour/time.Millisecond),
		})
		result, err := projection.review(live)
		want, wantErr := aclReadImplicitTagPreviewInventory(live, world.head)
		if test.wantsRefusal {
			if result != nil || !errors.Is(err, ErrAclCompile) || want != nil || !errors.Is(wantErr, ErrAclCompile) {
				t.Fatalf("%s: summary %+v, %v, compiler %+v, %v", test.name, result, err, want, wantErr)
			}
		} else if result == nil || want == nil || err != nil || wantErr != nil || result.commitment != want.commitment {
			t.Fatalf("%s: summary %+v, %v, compiler %+v, %v", test.name, result, err, want, wantErr)
		}
	}
}
