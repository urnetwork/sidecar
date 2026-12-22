//go:build !ios_extension && !sidecar_http && !js

// Who turned on the anonymous_eu a device compiled (QD-2143; DESIGN-COMPUTE §16.4): it lets a network whose billing
// nobody proved use an anonymous TEE holder only while an Owner's own device made the push that turned it on. The first
// test reads that device off the config repo's verified pushes, the second counts what a reader asks evs for to do so,
// and the third takes the heads those pushes make through a device's follower and reads what the router's source
// answers under each.

package sidecar

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admits sidecarId to the world as a config writer, and answers it as a signer of the world's pushes.
func testAnonymousEuWriter(world *evsTestWorld, sidecarId Id) *evsTestSigner {
	signer := &evsTestSigner{sidecarId: sidecarId, privateKey: newEvsTestSigner(sidecarId.String()).privateKey}
	world.config.identityKeys[sidecarId] = signer.publicKey()
	world.config.writers = append(world.config.writers, sidecarId)
	return signer
}

// The changes that move the compute block out of its own record into the policy document.
func testAnonymousEuDocument(document string) []*evsTestChange {
	return []*evsTestChange{
		{path: "", children: []string{ConfigHeadPolicyPath}},
		{path: ConfigHeadPolicyPath, content: []byte(document)},
		{path: ConfigHeadComputePath},
	}
}

// A head names the sidecar whose push turned anonymous_eu on, not the one that last wrote the file it stands in: a
// save that leaves the value on moves nothing, in either file or from one to the other, and only a push that turns it
// on after it was off is credited. A document nobody can read credits nobody until the value is seen off. A reader
// that followed every push and one that reads them all at once answer the same.
func TestEvsConfigHeadCreditsWhoTurnedAnonymousEuOn(t *testing.T) {
	world := newEvsTestWorld(t)
	owner := world.signer
	admin := testAnonymousEuWriter(world, evsTestId("an admin's device"))
	compute := func(content string) []*evsTestChange {
		return []*evsTestChange{{path: ConfigHeadComputePath, content: []byte(content)}}
	}
	policy := func(content string) []*evsTestChange {
		return []*evsTestChange{{path: ConfigHeadPolicyPath, content: []byte(content)}}
	}
	evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, map[string][]byte{
		ConfigHeadComputePath: []byte(`{"compute":{"anonymous_eu":false}}`),
		ConfigHeadNamesPath:   []byte("names"),
	})
	test, follower := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))
	var head *ConfigHead
	for _, step := range []struct {
		name    string
		signer  *evsTestSigner
		changes []*evsTestChange
		want    Id
	}{
		{name: "a value that is off", signer: owner, changes: []*evsTestChange{{path: ConfigHeadNamesPath, content: []byte("other names")}}},
		{name: "an Admin turns it on", signer: admin, changes: compute(`{"compute":{"anonymous_eu":true}}`), want: admin.sidecarId},
		{name: "the Owner stops a provider", signer: owner, changes: compute(`{"compute":{"anonymous_eu":true,"direct_stopped":["anthropic"]}}`), want: admin.sidecarId},
		{name: "the Owner writes the first document", signer: owner, changes: testAnonymousEuDocument(`{"compute":{"anonymous_eu":true}}`), want: admin.sidecarId},
		{name: "the Owner saves another block", signer: owner, changes: policy(`{"grants":[],"compute":{"anonymous_eu":true}}`), want: admin.sidecarId},
		{name: "the Owner turns it off", signer: owner, changes: policy(`{"grants":[],"compute":{"anonymous_eu":false}}`)},
		{name: "the Owner turns it on", signer: owner, changes: policy(`{"grants":[],"compute":{"anonymous_eu":true}}`), want: owner.sidecarId},
		{name: "an Admin saves another block", signer: admin, changes: policy(`{"compute":{"anonymous_eu":true}}`), want: owner.sidecarId},
		{name: "an Admin drops the block", signer: admin, changes: policy(`{"grants":[]}`)},
		{name: "the Owner writes the block again", signer: owner, changes: policy(`{"compute":{"anonymous_eu":true}}`), want: owner.sidecarId},
		{name: "a document that does not parse", signer: admin, changes: policy(`{"compute":`)},
		{name: "the Owner's repair of it", signer: owner, changes: policy(`{"compute":{"anonymous_eu":true}}`)},
		{name: "off after the repair", signer: admin, changes: policy(`{"compute":{}}`)},
		{name: "on after the repair", signer: owner, changes: policy(`{"compute":{"anonymous_eu":true}}`), want: owner.sidecarId},
	} {
		world.signer = step.signer
		world.push(step.changes...)
		version, chain := world.head()
		test.client.http.transport = wrapSidecarApiTransport(newEvsReadWorkingSetReplies(t, world))
		_, fresh := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))
		for _, reader := range []struct {
			name   string
			reader *EvsConfigHeadReader
		}{{name: "following", reader: follower}, {name: "reading them all", reader: fresh}} {
			var err error
			if head, err = reader.reader.ReadConfigHead(t.Context(), version, chain[:]); err != nil {
				t.Fatalf("%s, %s: %v", step.name, reader.name, err)
			}
			if head.anonymousEuSignerId != step.want {
				t.Errorf("%s, %s: credited to %s, want %s", step.name, reader.name, head.anonymousEuSignerId, step.want)
			}
		}
	}

	// a head made from this one keeps the credit until it changes a file the block may be in
	for _, edit := range []struct {
		path string
		want Id
	}{{path: ConfigHeadNamesPath, want: owner.sidecarId}, {path: ConfigHeadPolicyPath}, {path: ConfigHeadComputePath}} {
		edited, err := head.WithFile(edit.path, []byte(`{"compute":{"anonymous_eu":true}}`))
		if err != nil {
			t.Fatal(err)
		}
		if edited.anonymousEuSignerId != edit.want {
			t.Errorf("an edit of %s nobody pushed is credited to %s, want %s", edit.path, edited.anonymousEuSignerId, edit.want)
		}
	}
}

// A long policy kept on through many saves is asked for once, not once a save: the versions its diffs stand on are in
// the newest one's chain, so a reader that starts over makes as many requests after nine saves as after one.
func TestEvsConfigHeadCreditReadsAChainOnce(t *testing.T) {
	world := newEvsTestWorld(t)
	owner := world.signer
	admin := testAnonymousEuWriter(world, evsTestId("an admin's device"))
	evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, map[string][]byte{
		ConfigHeadPolicyPath: []byte(`{"compute":{"anonymous_eu":false}}`),
	})
	keys, fileId := evsTestKeys(t, world.repoId, world.generation), NewEvsSlotId()
	locators := []*protocol.EvsLocator{}
	var previous []byte
	var previousRecordId Id
	// one save of a policy past an inline record's bound, a checkpoint first and then a diff on the save before it
	save := func(signer *evsTestSigner, n int) {
		t.Helper()
		content := fmt.Appendf(nil, "// save %d\n{\"compute\":{\"anonymous_eu\":true}}\n// %s\n", n, evsTestContent("policy", 2*EvsInlineMaxByteCount))
		header, body := evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_CHECKPOINT, world.generation, content), content
		if previous != nil {
			delta := &bytes.Buffer{}
			if err := EvsGitDeltaEncode(bytes.NewReader(previous), bytes.NewReader(content), delta, DefaultEvsGitDeltaSettings()); err != nil {
				t.Fatal(err)
			}
			header, body = evsTestRecordHeader(protocol.EvsRecordKind_EVS_RECORD_DIFF, world.generation, content), delta.Bytes()
			header.BaseRecordId = previousRecordId
		}
		locators = append(locators, world.segmentRecord(keys, fileId, header, body))
		previous, previousRecordId = content, header.RecordId
		world.signer = signer
		chain := append([]*protocol.EvsLocator{}, locators...)
		world.pushEntry(ConfigHeadPolicyPath, func(pushId Id, baseVersion uint64, version uint64) []byte {
			return world.chainEntry(content, fileId, chain, pushId, baseVersion, version)
		})
	}
	// the requests a reader with nothing kept makes for the newest head
	requests := func() int {
		t.Helper()
		replies := newEvsReadWorkingSetReplies(t, world)
		_, reader := evsConfigHeadTestReader(t, world, replies, newEvsTestStore(t))
		version, chain := world.head()
		head, err := reader.ReadConfigHead(t.Context(), version, chain[:])
		if err != nil {
			t.Fatal(err)
		}
		if head.anonymousEuSignerId != admin.sidecarId {
			t.Errorf("version %d is credited to %s, want the Admin's device", version, head.anonymousEuSignerId)
		}
		if got := head.File(ConfigHeadPolicyPath); !bytes.Equal(got, previous) {
			t.Errorf("version %d reads as a policy of %d bytes, want %d", version, len(got), len(previous))
		}
		return len(replies.replies)
	}
	save(admin, 0)
	save(owner, 1)
	one := requests()
	for n := range 8 {
		save(owner, 2+n)
	}
	if nine := requests(); nine != one {
		t.Errorf("a reader made %d requests after nine saves over the Admin's value and %d after one", nine, one)
	}
}

// `anonymous_eu` admits an anonymous holder only where an Owner's standing device turned it on: never where an Admin
// did, whatever the Owner saves over it, nor a stranger or a push nobody made, nor while it says false, not while a
// newer head's policy is still to install, and no longer once the device is revoked.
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
	world := newEvsTestWorld(t)
	owner, phone := testAnonymousEuWriter(world, net.owner.sidecarId), testAnonymousEuWriter(world, second.sidecarId)
	adminDevice, stranger := testAnonymousEuWriter(world, admin.sidecarId), testAnonymousEuWriter(world, testConfigId("stranger"))
	world.signer = owner
	evsConfigHeadTestPush(t, world, net.signedGenesis, map[string][]byte{
		ConfigHeadServiceSettingsPath: net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings),
		ConfigHeadComputePath:         []byte(`{"compute":{"anonymous_eu":false}}`),
	})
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
	// the head signer's push of changes makes
	push := func(signer *evsTestSigner, changes ...*evsTestChange) *ConfigHead {
		t.Helper()
		world.signer = signer
		world.push(changes...)
		version, chain := world.head()
		_, reader := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))
		head, err := reader.ReadConfigHead(t.Context(), version, chain[:])
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	install := func(head *ConfigHead) {
		t.Helper()
		records := []ConfigFoldRecord{}
		for n := head.FoldedThrough() + 1; n <= net.n; n += 1 {
			records = append(records, testConfigRecordAt(net.entries, n))
		}
		head, err := head.WithFold(records, net.n)
		if err != nil {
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
	compute := func(block string) []*evsTestChange {
		return []*evsTestChange{{path: ConfigHeadComputePath, content: []byte(block)}}
	}
	policy := func(document string) []*evsTestChange {
		return []*evsTestChange{{path: ConfigHeadPolicyPath, content: []byte(document)}}
	}
	// admitted, or refused in words that tell an Owner whether the value is off or on without one's approval
	const admitted, isOff, unapproved = "", "anonymous_eu has no verified exception", "anonymous_eu is on, but not by a current device of the network's Owner"
	expect := func(name string, want string) {
		t.Helper()
		if reason := refusal(); (reason == "") != (want == admitted) || !strings.HasPrefix(reason, want) {
			t.Errorf("%s: refused %q, want %q", name, reason, want)
		}
	}
	on, off := `{"compute":{"anonymous_eu":true}}`, `{"compute":{"anonymous_eu":false}}`
	stopped := `{"compute":{"anonymous_eu":true,"direct_stopped":["anthropic"]}}`
	var head *ConfigHead
	for _, step := range []struct {
		name    string
		signer  *evsTestSigner
		changes []*evsTestChange
		want    string
	}{
		{name: "an Admin turns it on", signer: adminDevice, changes: compute(on), want: unapproved},
		{name: "the Owner stops a provider over the Admin's value", signer: owner, changes: compute(stopped), want: unapproved},
		{name: "the Owner turns it off", signer: owner, changes: compute(off), want: isOff},
		{name: "the Owner turns it on", signer: owner, changes: compute(on), want: admitted},
		{name: "an Admin stops a provider over the Owner's value", signer: adminDevice, changes: compute(stopped), want: admitted},
		{name: "off again", signer: adminDevice, changes: compute(off), want: isOff},
		{name: "a stranger turns it on", signer: stranger, changes: compute(on), want: unapproved},
		{name: "the Owner moves the stranger's value into a document", signer: owner, changes: testAnonymousEuDocument(on), want: unapproved},
		{name: "off in the document", signer: owner, changes: policy(off), want: isOff},
		{name: "the Owner's other device turns it on", signer: phone, changes: policy(on), want: admitted},
	} {
		head = push(step.signer, step.changes...)
		install(head)
		expect(step.name, step.want)
	}
	unpushed, err := head.WithFile(ConfigHeadPolicyPath, []byte(stopped))
	if err != nil {
		t.Fatal(err)
	}
	install(unpushed)
	expect("a document nobody pushed", unapproved)
	install(head)
	expect("the pushed document again", admitted)

	// the device that turned it on is revoked: its approval goes with it, before any new head
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if !acl.installWithLock(client.State()) {
		t.Fatal("the revocation did not install")
	}
	expect("a revoked device of the Owner's", unapproved)
}
