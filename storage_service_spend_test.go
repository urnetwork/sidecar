//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// A person's approval at a network's own store (§16.6, §8.8): the store's log, the gate its engines judge callers by and
// an export of the store each activate the grant an approved GrantActivate carries, as api and every follower do.

package sidecar

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Without §16.6's spend check a verifier refuses every decision, so a Community network's store answered each publish,
// forward or listen its person approved with 403 config_refused, and its gate and exports read the grant as void.
func TestStorageServiceActivatesAnApprovedGrant(t *testing.T) {
	net := newTestSpendNet(t)
	net.log.settings.AclSpendCheck = NewSpendCheck(nil)
	ruleId := testConfigId("store spend rule").Bytes()
	net.withDialRule(ruleId, []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)}, 1)
	grant := testSpendGrantAction(t, ruleId, net.laptop.sidecarId, aclTestDst(net.phone.sidecarId))
	approvalId := NewId()
	decision := net.deviceDecision(net.phone, grant, approvalId, net.member, net.laptop.sidecarId)
	grantId := AclGrantId(approvalId, grant.PayloadSha256())
	activate := net.sign(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, &protocol.GrantActivate{
		Header: net.header(), GrantId: grantId[:], CanonicalAction: grant.Bytes, Decisions: []*bridge.Signed{decision.Signed},
	})

	disk, err := NewStorageOsFs(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := OpenStorageService(&StorageServiceArgs{NetworkId: net.networkId, Fs: disk, Engines: storageServiceSupportTestEngines})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { service.Close() })
	cluster, err := service.Backend().BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, body []byte) {
		t.Helper()
		if _, err := PutImmutable(t.Context(), cluster, key, body, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for rowsSha256, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, rowsSha256[:]), rows)
	}
	put(ConfigEntryKey(net.networkId, 1), net.entries[0])
	// the gate the store's engines judge a caller by, held since the network's first entry
	openGate := func() *AclGateCache {
		gateSettings := StorageAclGateSettings(nil)
		gate := NewAclGateCache(t.Context(), NewAclGateDirectSource(nil, service.Backend().BlobStore(), gateSettings), nil, gateSettings)
		t.Cleanup(gate.CloseAndWait)
		return gate
	}
	standing := openGate()
	if err := standing.AwaitVersion(t.Context(), net.networkId, 1); err != nil {
		t.Fatal(err)
	}
	for i, entry := range net.entries[1:] {
		put(ConfigEntryKey(net.networkId, uint64(i+2)), entry)
	}
	at := time.UnixMilli(net.timeMs)
	reaches := func(acl *AclState) bool {
		return acl.Reach(AclSidecarSubject(net.laptop.sidecarId), AclSidecarSubject(net.phone.sidecarId), at).Allowed
	}

	// what the store answers a device's post of the activation
	if err := service.ConfigSequencer().WithNetwork(t.Context(), net.networkId, func(log *ConfigLog) error {
		return log.Check(activate, net.timeMs).Refusal
	}); err != nil {
		t.Fatalf("the store refuses the approved grant: %v", err)
	}

	verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, activate))
	if !verdict.Accepted() {
		t.Fatalf("the log refuses the approved grant: %v", verdict.Refusal)
	}
	put(ConfigEntryKey(net.networkId, net.n), net.entries[len(net.entries)-1])

	// the standing gate, and one that starts cold, as the store's daemon does each time it restarts: at the base after
	// the laptop's and the phone's admissions, whose rows name their keys by hash alone
	for name, gate := range map[string]*AclGateCache{"standing": standing, "cold": openGate()} {
		if err := gate.AwaitVersion(t.Context(), net.networkId, net.n); err != nil {
			t.Fatal(err)
		}
		if snapshot, _ := gate.State(net.networkId); snapshot == nil || !reaches(snapshot.Acl) {
			t.Errorf("the store's %s gate does not hold the approved grant", name)
		}
	}

	// the store read back, as an export of it is
	_, state, err := storageExportLog(t.Context(), net.networkId, cluster)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !reaches(acl) {
		t.Error("an export of the store does not hold the approved grant")
	}
}
