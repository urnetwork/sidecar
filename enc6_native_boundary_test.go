//go:build linux && !ios_extension && !sidecar_http && sidecar_enc6_companion

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Requires a namespace whose one interface that is up is its loopback. A kernel with tunnel support lists its fallback
// tunnel devices in every new namespace, down, and those carry nothing.
func requireEnc6BoundaryLoopback(t *testing.T) {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	up := []net.Interface{}
	for _, one := range ifs {
		if one.Flags&net.FlagUp != 0 {
			up = append(up, one)
		}
	}
	if len(up) != 1 || up[0].Flags&net.FlagLoopback == 0 {
		t.Fatalf("run the ENC-6 companion in a loopback-only network namespace: %v", up)
	}
}

// This deliberately starts at the Owner-signed admission, before Store selection or migration. The VM is an
// in-process fake cloud resource. No attestation verdict is asserted, and the test has no provider-delete handoff.
func TestEnc6NativeConfidentialStoreCandidateAdmissionRefusesPersistentDiskOnGcp(t *testing.T) {
	testEnc6CandidateAdmissionRefusesPersistentDisk(t, "gcp")
}

// The same on aws. One test a cloud: a process holds one Net at a time.
func TestEnc6NativeConfidentialStoreCandidateAdmissionRefusesPersistentDiskOnAws(t *testing.T) {
	testEnc6CandidateAdmissionRefusesPersistentDisk(t, "aws")
}

// One cloud's candidate, in a network of its own.
func testEnc6CandidateAdmissionRefusesPersistentDisk(t *testing.T, cloud string) {
	t.Helper()
	requireEnc6BoundaryLoopback(t)

	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	owner := network.Owner()
	genesis := world.genesis(network)
	enclaveId := network.Id(cloud + " persistent enclave")
	enclaveTag := "enclave-" + hex.EncodeToString(enclaveId.Bytes())
	// a policy that names the enclave's own tag gives it no owners (acl_validate.go)
	policy := `{"tagOwners":{"tag:enclave":["autogroup:admin"],"tag:` + enclaveTag + `":[],"tag:replacement":["autogroup:admin"]}}`
	plan, _ := network.SaveAclPolicy([]byte(policy), nil)
	var tags []sidecar.Id
	acl, err := network.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"enclave", enclaveTag, "replacement"} {
		tag, ok := sidecartest.AclTagAtom(plan, name)
		if !ok || acl.CanApplyTag(owner.SidecarId, tag) != (name != enclaveTag) {
			t.Fatalf("the signed policy holds tag:%s %t, or lets the Owner apply it by its owners against its row", name, ok)
		}
		tags = append(tags, tag)
	}
	enclaveTags, plainTags := tags[:2], tags[2:]
	if enclaveTags[0] != sidecar.EnclaveTagAtom() || enclaveTags[1] != sidecar.EnclaveIdTagAtom(enclaveId) {
		t.Fatalf("a policy's tag:enclave and tag:%s are %v, not the tags of an enclave's admission", enclaveTag, enclaveTags)
	}

	// The current, ordinary designated Store is a calibration, not an admitted confidential incarnation.
	holder := network.Device("original Store", owner.MemberId)
	anchor := network.AdmitDevice(owner, holder, 0).Pin
	designated := publishCommunityStoreForFollower(t, network, holder)
	reader := world.host(network, communityStoreEnrollAnchor(genesis, anchor))
	client := world.standing(reader, network)
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, holder, designated)

	spec := &computeservice.ComputeVmSpec{
		EnclaveId: enclaveId, Incarnation: 2, ShapeId: cloud + "-snp", ImageVersion: "synthetic-replacement",
	}
	wantVM := &computeservice.ComputeVm{VmId: cloud + "-replacement", State: computeservice.ComputeVmRunning}
	fake := computetest.NewFakeScriptedEnclaveProvider(computetest.FakeScriptedEnclaveProviderArgs{
		Scripts: []computetest.FakeEnclaveVmScript{{
			Match: computetest.FakeEnclaveVmMatch{
				EnclaveId: enclaveId, Incarnation: spec.Incarnation, ShapeId: spec.ShapeId, ImageVersion: spec.ImageVersion,
			},
			Vm: wantVM,
			Steps: []computetest.FakeEnclaveVmStep{{
				Operation: computetest.FakeEnclaveStatus, Vm: wantVM,
			}},
		}},
	})
	provider := computeservice.NewReferenceProvider(fake)
	vm, err := provider.CreateVm(world.ctx, spec)
	if err != nil || vm == nil || vm.VmId != wantVM.VmId {
		t.Fatalf("create fake cloud replacement: %+v, %v", vm, err)
	}
	status, err := provider.VmStatus(world.ctx, vm.VmId)
	if err != nil || status == nil || status.State != computeservice.ComputeVmRunning {
		t.Fatalf("start fake cloud replacement: %+v, %v", status, err)
	}

	// A network indexer enclave is tagged and not a member device. Bit 3 applies to an agents' enclave. Under a tag that is
	// no enclave's there is no enclave whose disk the bit could mean.
	replacement := network.Device(vm.VmId, sidecar.Id{})
	expires := network.Clock().Now().Add(time.Hour).UnixMilli()
	const persistentDisk = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PERSISTENT_DISK)
	before := proto.Clone(client.Pin()).(*bridge.AuthPin)
	for _, refused := range []struct {
		name         string
		tags         []sidecar.Id
		capabilities uint32
		says         string
	}{
		{name: "a plain tag with a disk", tags: plainTags, capabilities: persistentDisk, says: "bit 4 on an admission that is neither bit 3's nor under tag:enclave-<id>"},
	} {
		signed := network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.Admission(replacement, refused.tags, false, expires, refused.capabilities))
		network.MustRefuse(signed, sidecar.ErrConfigRule) // API 403, unchanged tip, refusal by independent tail and rows readers.
		client = world.standing(reader, network)
		verdict := client.Log().Check(signed, network.Clock().Now().UnixMilli())
		if verdict.Accepted() || !errors.Is(verdict.Refusal, sidecar.ErrConfigRule) || !strings.Contains(verdict.Refusal.Error(), refused.says) {
			t.Fatalf("%s: independent client's verdict: %v", refused.name, verdict.Refusal)
		}
		if !proto.Equal(client.Pin(), before) || client.State().SidecarRow(replacement.SidecarId) != nil {
			t.Fatalf("%s: the refused confidential replacement reached the client's signed admission state", refused.name)
		}
		t.Logf("%s, %s, at config pin %d: API 403 and independent %v", cloud, refused.name, before.GetVersion(), verdict.Refusal)
	}
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, holder, designated)
	calls := fake.Calls()
	if len(calls) != 2 || calls[0].Operation != computetest.FakeEnclaveCreate || calls[1].Operation != computetest.FakeEnclaveStatus {
		t.Fatalf("unexpected cloud provider operations in the admission check: %+v", calls)
	}
	t.Logf("%s: original Store unchanged, fake cloud calls create/status only", cloud)

	// Control the same identity, Owner and expiry by admitting it only as an ordinary tagged device.
	// Do not designate this control or use stripping the required bit as a confidential-Store fallback.
	ordinary := network.Admission(replacement, plainTags, false, expires, 0)
	landed := network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, ordinary))
	client = world.standing(reader, network)
	state := client.State()
	row := state.SidecarRow(replacement.SidecarId)
	if row == nil || row.GetAdmittedAt() != landed.Pin.GetVersion() || row.GetCapabilities() != 0 ||
		!state.IdentityKeyMatches(replacement.SidecarId, replacement.PublicKey()) {
		t.Fatalf("ordinary tagged admission control did not land with the exact identity: %+v", row)
	}
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, holder, designated)
	t.Logf("%s ordinary tagged admission control landed at pin %d", cloud, landed.Pin.GetVersion())

	// A policy's tag:enclave and tag:enclave-<id> are the tags of an enclave's own admission (DESIGN-COMPUTE 11.4, 16.5), so
	// the same policy lets the Owner admit the enclave with a disk of its own (owner decisions 816, 817). Its admission alone
	// moves no Store.
	enclave := network.Device(cloud+" enclave with its disk", sidecar.Id{})
	landed = network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, network.Admission(enclave, enclaveTags, false, expires, persistentDisk)))
	client = world.standing(reader, network)
	if row := client.State().SidecarRow(enclave.SidecarId); row == nil || row.GetAdmittedAt() != landed.Pin.GetVersion() || row.GetCapabilities() != persistentDisk {
		t.Fatalf("the enclave's own admission with its disk did not land: %+v", row)
	}
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, holder, designated)
	t.Logf("%s enclave with its disk landed at pin %d", cloud, landed.Pin.GetVersion())
}

// D-TEAM-35 designates the new holder and drops the old Store flag at move start, not completion. This is a
// falsifiable control on interpreting the actual native selector: durable fixture bytes are still on the
// current source's disk, no holder service or transfer exists, yet the independently followed target changes.
func TestEnc6ProspectiveStoreDesignationDoesNotProveCustody(t *testing.T) {
	requireEnc6BoundaryLoopback(t)

	world := newConfigFollowWorld(t, 1, nil)
	network := world.networks[0]
	owner := network.Owner()
	genesis := world.genesis(network)

	source := network.Device("source daemon", owner.MemberId)
	anchor := network.AdmitDevice(owner, source, 0).Pin
	sourceSet := publishCommunityStoreForFollower(t, network, source)
	reader := world.host(network, communityStoreEnrollAnchor(genesis, anchor))
	client := world.standing(reader, network)
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, source, sourceSet)

	sourceDisk, targetDisk := t.TempDir(), t.TempDir()
	const object = "synthetic-rehearsal-object"
	content := sha256.Sum256([]byte("local synthetic ENC-6 custody control"))
	f, err := os.OpenFile(filepath.Join(sourceDisk, object), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.Write(content[:]); err != nil || n != len(content) {
		f.Close()
		t.Fatalf("seed source fixture: %d, %v", n, err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(sourceDisk)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		t.Fatal(err)
	}

	target := network.Device("prospective daemon", owner.MemberId)
	network.AdmitDevice(owner, target, 0)
	targetSet := publishCommunityStoreForFollower(t, network, target)
	client = world.standing(reader, network)
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, source, sourceSet)

	// Equivalent to the old designation's Store bit becoming false in a planned move. The subject is still admitted,
	// and unlike a retirement or revocation, its ordinary services continue to stand in native config.
	var old sidecar.ConfigIndexer
	for _, row := range client.State().Indexers() {
		if row.SidecarId == source.SidecarId && row.Store {
			old = row
		}
	}
	key, _, err := sidecar.NewGkmFirstGeneration(
		mustEnc6ConfigRepoId(t, client), network.Id("custody test config group"),
		&sidecar.GkmGenerationArgs{Cause: sidecar.GkmCauseRequest, Auth: network.Tip(),
			Time: network.Clock().Now(), HoldersSha256: make([]byte, sha256.Size)},
	)
	if err != nil {
		t.Fatal(err)
	}
	header := network.Header()
	sealed, err := sidecar.SealConfigBody(key, sidecar.NewConfigSealContext(bridge.SignedType_SIGNED_INDEXER_SET, header), &protocol.IndexerServices{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if old.At != sourceSet.GetVersion() {
		t.Fatal("missing original Store declaration")
	}
	clear := &protocol.IndexerSet{Header: header, SidecarId: source.SidecarId.Bytes(), Scope: old.Scope, SealedServices: sealed}
	cleared := network.MustLand(network.Sign(owner, bridge.SignedType_SIGNED_INDEXER_SET, clear))
	client = world.standing(reader, network)
	requireCommunityStoreFollowerTarget(t, reader, client, network, genesis, target, targetSet)
	active := client.State().SidecarRow(source.SidecarId)
	if active == nil || active.GetRevokedAt() != 0 {
		t.Fatalf("source ceased standing when its designation changed: %+v", active)
	}
	newSourceRow := false
	for _, row := range client.State().Indexers() {
		if row.SidecarId == source.SidecarId && !row.Store && row.At == cleared.Pin.GetVersion() {
			newSourceRow = true
		}
	}
	if !newSourceRow {
		t.Fatal("the change must retain the former Store as an ordinary indexer")
	}
	if got, err := os.ReadFile(filepath.Join(sourceDisk, object)); err != nil || !bytes.Equal(got, content[:]) {
		t.Fatalf("source fixture contents changed: %x, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(targetDisk, object)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control fixture unexpectedly has destination custody: %v", err)
	}
	t.Logf("signed prospective Store changed from pin %d to %d at config pin %d, while the same fsynced object is readable on source only",
		sourceSet.GetVersion(), targetSet.GetVersion(), cleared.Pin.GetVersion())
}

func mustEnc6ConfigRepoId(t *testing.T, client *sidecar.ConfigClient) sidecar.Id {
	t.Helper()
	id, err := sidecar.IdFromBytes(client.State().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	return id
}
