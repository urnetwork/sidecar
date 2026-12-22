//go:build !ios_extension && !sidecar_http && !js

// Who wrote the compute block a device compiled (QD-2143; DESIGN-COMPUTE §16.4): `anonymous_eu` lets a network whose
// billing nobody proved use an anonymous TEE holder only while an Owner's own device last wrote the file that holds the
// block. The first test reads each file's writer off the config repo's verified pushes, and the second follows signed
// heads through a device's follower and reads what the router's source answers under each.

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A head names, for each file, the sidecar whose push last wrote it: a later push by another device moves only the
// files it writes, and a file no push wrote names nobody.
func TestEvsConfigHeadNamesEachFilesWriter(t *testing.T) {
	world := newEvsTestWorld(t)
	owner := world.signer
	admin := newEvsTestSigner("another config writer")
	world.config.identityKeys[admin.sidecarId] = admin.publicKey()
	world.config.writers = append(world.config.writers, admin.sidecarId)
	version, chain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, map[string][]byte{
		ConfigHeadComputePath: []byte(`{"compute":{"anonymous_eu":true}}`),
		ConfigHeadNamesPath:   []byte("names"),
	})
	replies := newEvsReadWorkingSetReplies(t, world)
	_, reader := evsConfigHeadTestReader(t, world, replies, newEvsTestStore(t))
	expect := func(when string, want map[string]Id) *ConfigHead {
		t.Helper()
		head, err := reader.ReadConfigHead(t.Context(), version, chain[:])
		if err != nil {
			t.Fatal(err)
		}
		for path, signerId := range want {
			if got, known := head.fileSigner(path); !known || got != signerId {
				t.Errorf("%s: %s was written by %s, %t, want %s", when, path, got, known, signerId)
			}
		}
		return head
	}
	first := expect("the owner's head", map[string]Id{
		ConfigHeadGenesisPath: owner.sidecarId, ConfigHeadComputePath: owner.sidecarId, ConfigHeadNamesPath: owner.sidecarId,
	})
	edited, err := first.WithFile(ConfigHeadComputePath, []byte(`{"compute":{"anonymous_eu":false}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{ConfigHeadComputePath, ConfigHeadTagsPath} {
		if got, known := edited.fileSigner(path); known {
			t.Errorf("%s, which nobody pushed, names %s", path, got)
		}
	}

	world.signer = admin
	version = world.push(&evsTestChange{path: ConfigHeadNamesPath, content: []byte("other names")})
	version, chain = world.head()
	replies = newEvsReadWorkingSetReplies(t, world)
	_, reader = evsConfigHeadTestReader(t, world, replies, newEvsTestStore(t))
	expect("another writer's names", map[string]Id{ConfigHeadComputePath: owner.sidecarId, ConfigHeadNamesPath: admin.sidecarId})

	world.push(&evsTestChange{path: ConfigHeadComputePath, content: []byte(`{"compute":{"anonymous_eu":true} }`)})
	version, chain = world.head()
	replies = newEvsReadWorkingSetReplies(t, world)
	_, reader = evsConfigHeadTestReader(t, world, replies, newEvsTestStore(t))
	expect("another writer's block", map[string]Id{ConfigHeadComputePath: admin.sidecarId, ConfigHeadNamesPath: admin.sidecarId})
}

// `anonymous_eu` admits an anonymous holder only from a block an Owner's standing device wrote: never one an Admin
// wrote, one no push gave or one that says false, not while a newer head's policy is still to install, and no longer
// once the device is revoked.
func TestAnonymousEuNeedsTheOwnersOwnBlock(t *testing.T) {
	net := newTestConfigNet(t)
	adminMemberId, admin := net.consentedMember("admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{adminMemberId.Bytes()},
	})
	if !net.log.State().IsConfigWriter(admin.sidecarId) {
		t.Fatal("the Admin's device writes no config")
	}
	second := net.device("owner phone", net.ownerMemberId)
	net.admitDevice(net.owner, second, 0)
	settings := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureComputePolicy)}
	head, err := NewConfigHead(map[string][]byte{
		ConfigHeadGenesisPath:         net.signedGenesis,
		ConfigHeadServiceSettingsPath: net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings),
	})
	if err != nil {
		t.Fatal(err)
	}
	heads := &testSupportNetworkHead{}
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	acl := &AclFollower{
		args:           &AclFollowerArgs{Source: client, Heads: heads, Engine: NewAclEngine(net.owner.sidecarId, nil, nil, nil)},
		ctx:            t.Context(),
		settings:       DefaultAclSettings(),
		log:            NewNoopLogger(),
		localInstalled: NewMonitorValue[*AclLocalPolicy](nil),
		keyWaits:       NewMonitorValue(false),
	}
	core := newSidecarBase(nil, validSidecarSettings())
	core.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId}
	core.configFollower.Store(&SidecarConfigFollower{
		sidecar: core, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, aclFollower: acl, aclEngine: acl.args.Engine,
	})
	source := &sidecarComputeBlockSource{sidecar: core}
	refusal := func() string {
		t.Helper()
		network, err := source.ComputeNetworkModels(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return inferTeePlacementOf(network, nil).refusal(nil)
	}
	install := func(path string, block string, signerId Id) {
		t.Helper()
		for _, other := range []string{ConfigHeadPolicyPath, ConfigHeadComputePath} {
			var data []byte
			if other == path {
				data = []byte(block)
			}
			if head, err = head.WithFile(other, data); err != nil {
				t.Fatal(err)
			}
		}
		head.files[path].signerId = signerId
		records := []ConfigFoldRecord{}
		for n := head.FoldedThrough() + 1; n <= net.n; n += 1 {
			records = append(records, testConfigRecordAt(net.entries, n))
		}
		if head, err = head.WithFold(records, net.n); err != nil {
			t.Fatal(err)
		}
		state := net.log.State()
		version := state.Base().GetConfigVersion() + 1
		*heads = testSupportNetworkHead{version: version, head: head}
		digest, err := heads.digest()
		if err != nil {
			t.Fatal(err)
		}
		fold, err := net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: net.n})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := CompileProjectionRows(head, fold)
		if err != nil {
			t.Fatal(err)
		}
		net.source.settings[digest] = settings
		if verdict := net.push(net.editedBase(net.baseOverRows(net.owner, rows, net.n, version, state.threshold), func(header *bridge.ProjectionHeader) {
			header.ConfigHeadSha256 = digest[:]
		})); !verdict.Accepted() {
			t.Fatalf("config %d: %v", version, verdict.Refusal)
		}
		local, protected, err := acl.compileLocal(digest)
		if err != nil {
			t.Fatal(err)
		}
		acl.local.Store(&aclFollowerLocal{headSha256: digest, local: local, head: protected})
		if !acl.installWithLock(client.State()) {
			t.Fatalf("config %d did not install", version)
		}
	}
	on, off := `{"compute":{"anonymous_eu":true}}`, `{"compute":{"anonymous_eu":false}}`
	for _, step := range []struct {
		name     string
		path     string
		block    string
		signerId Id
		admitted bool
	}{
		{name: "an Admin's block", path: ConfigHeadComputePath, block: on, signerId: admin.sidecarId},
		{name: "an Owner's block", path: ConfigHeadComputePath, block: on, signerId: net.owner.sidecarId, admitted: true},
		{name: "an Owner's block saying no", path: ConfigHeadComputePath, block: off, signerId: net.owner.sidecarId},
		{name: "a block nobody pushed", path: ConfigHeadComputePath, block: on},
		{name: "a stranger's block", path: ConfigHeadComputePath, block: on, signerId: testConfigId("stranger")},
		{name: "an Owner's document", path: ConfigHeadPolicyPath, block: on, signerId: second.sidecarId, admitted: true},
		{name: "an Admin's edit of the document", path: ConfigHeadPolicyPath, block: `{"grants":[],"compute":{"anonymous_eu":true}}`, signerId: admin.sidecarId},
		{name: "the Owner's document again", path: ConfigHeadPolicyPath, block: on, signerId: second.sidecarId, admitted: true},
	} {
		install(step.path, step.block, step.signerId)
		if reason := refusal(); (reason == "") != step.admitted || (reason != "" && !strings.Contains(reason, "anonymous_eu")) {
			t.Errorf("%s: refused %q, want admitted %t", step.name, reason, step.admitted)
		}
	}

	// the device that wrote the standing block is revoked: its approval goes with it, before any new head
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if !acl.installWithLock(client.State()) {
		t.Fatal("the revocation did not install")
	}
	if reason := refusal(); !strings.Contains(reason, "anonymous_eu") {
		t.Errorf("a revoked Owner device's block still admits: %q", reason)
	}
}
