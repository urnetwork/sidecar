//go:build !ios_extension && !sidecar_http && !js

// The guest can serve only the owner's existing searchable mailbox
// index. The owner's private flags remain on the requesting device.
package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Use the real page verdict and guest admission. The fixture has no
// authenticated member mail client and cannot open anyone's flags.
func TestIndexerMailboxSearchRemoteView(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	state := world.net.log.State()
	guest, owner := plan.SidecarId, world.net.sponsorDevice.sidecarId
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	access := acl.EvsAccess(AclSidecarSubject(guest), world.mailbox, AclTokenAudienceEvs, world.grant.Clock.Now())
	if !access.Allowed || !access.Rights.Has(AclEvsRead) || access.Rights.Has(AclEvsWrite) {
		t.Fatal("guest must read as a nonwriter")
	}
	serving := guest
	settings := &SidecarSearchSettings{RemoteServe: true}
	server := &SearchRemoteServer{
		args: SearchRemoteServerArgs{
			Config: world.grant.State, Services: world.grant.Services,
			SelfId: func() (Id, bool) { return serving, true },
		},
		settings: settings, clock: world.grant.Clock,
	}
	witness := server.mailboxSeat(state, guest, owner, world.mailbox)
	source := &memberSearchSource{
		host:   &memberSearchHost{running: &Sidecar{}},
		record: &SidecarRecord{writer: &recordWriter{sidecarId: guest}},
	}
	authorized := true
	mailbox := func() *SearchScopeRepo {
		return &SearchScopeRepo{
			RepoId: world.mailbox, Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
			Readable: true, ReceiptRequired: true, valid: func() bool { return authorized },
			Refs: []*SearchScopeRef{{Default: true}, {Unbuilt: true}},
		}
	}
	repo := mailbox()
	source.holdMailbox(t.Context(), repo, state, witness)
	if witness == nil || repo.Refs[0].Unbuilt || !repo.Refs[1].Unbuilt || !repo.valid() {
		t.Fatal("the signed owner seat did not preserve held refs alone")
	}
	if witness(state, guest, NewId()) || witness(state, NewId(), world.mailbox) ||
		witness(nil, guest, world.mailbox) || server.mailboxSeat(state, owner, guest, world.mailbox) != nil {
		t.Fatal("guest, mailbox or generation was substituted")
	}
	for _, change := range []func(*SearchScopeRepo){
		func(r *SearchScopeRepo) { r.Readable = false },
		func(r *SearchScopeRepo) { r.ReceiptRequired = false },
		func(r *SearchScopeRepo) { r.receiptSkipped = true },
		func(r *SearchScopeRepo) { r.GroupInbox = true },
		func(r *SearchScopeRepo) { r.Kind = protocol.RepoKind_REPO_KIND_VAULT },
		func(r *SearchScopeRepo) { r.RepoId = NewId() },
	} {
		altered := mailbox()
		change(altered)
		source.holdMailbox(t.Context(), altered, state, witness)
		if !altered.Refs[0].Unbuilt {
			t.Fatal("unheld or unrelated mailbox became searchable")
		}
	}
	for _, disallowed := range []memberSearchMailboxSeat{nil, server.mailboxSeat(state, guest, world.net.owner.sidecarId, world.mailbox)} {
		local := mailbox()
		source.holdMailbox(t.Context(), local, state, disallowed)
		if !local.Refs[0].Unbuilt {
			t.Fatal("local or non-owner query borrowed the seat")
		}
	}
	// the guest, which has no table of flags, keeps the index of the mailbox its owner let it into, and of no other
	now := world.grant.Clock.Now()
	if !source.syncsMail(state, acl, world.mailbox, now) {
		t.Fatal("the seated guest keeps no index of the mailbox")
	}
	stranger := &memberSearchSource{host: source.host, record: &SidecarRecord{writer: &recordWriter{sidecarId: owner}}}
	if source.syncsMail(state, acl, NewId(), now) || stranger.syncsMail(state, acl, world.mailbox, now) {
		t.Fatal("a mailbox without a seat, or a device that is no indexer, is indexed")
	}
	settings.RemoteServe = false
	if repo.valid() {
		t.Fatal("serving was turned off")
	}
	settings.RemoteServe = true
	serving = NewId()
	if repo.valid() {
		t.Fatal("the active holder changed")
	}
	serving = guest
	authorized = false
	if repo.valid() {
		t.Fatal("the original reader check failed")
	}
	authorized = true
	if !repo.valid() {
		t.Fatal("the verified seat failed before withdrawal")
	}
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	if repo.valid() {
		t.Fatal("the cursor outlived the seat")
	}
	withdrawn, err := world.grant.State()
	if err != nil {
		t.Fatal(err)
	}
	if acl, err = withdrawn.Acl(); err != nil {
		t.Fatal(err)
	}
	if source.syncsMail(withdrawn, acl, world.mailbox, now) {
		t.Fatal("the index outlived the seat")
	}
}

// A search the enclave serves of its owner's mailbox goes on across a config entry about something else, as a member's own
// does (D-MCP-25), and still ends with the seat.
func TestIndexerMailboxSearchOutlastsConfigEntriesAboutSomethingElse(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	plan := testIndexerSeat(t, world)
	state := world.net.log.State()
	guest := plan.SidecarId
	server := &SearchRemoteServer{
		args: SearchRemoteServerArgs{
			Config: world.grant.State, Services: world.grant.Services,
			SelfId: func() (Id, bool) { return guest, true },
		},
		settings: &SidecarSearchSettings{RemoteServe: true}, clock: world.grant.Clock,
	}
	source := &memberSearchSource{
		host:   &memberSearchHost{running: &Sidecar{}},
		record: &SidecarRecord{writer: &recordWriter{sidecarId: guest}},
	}
	repo := &SearchScopeRepo{
		RepoId: world.mailbox, Kind: protocol.RepoKind_REPO_KIND_MAILBOX,
		Readable: true, ReceiptRequired: true, valid: func() bool { return true },
		Refs: []*SearchScopeRef{{Default: true}},
	}
	source.holdMailbox(t.Context(), repo, state, server.mailboxSeat(state, guest, world.net.sponsorDevice.sidecarId, world.mailbox))
	if repo.Refs[0].Unbuilt || !repo.valid() {
		t.Fatal("the seated guest serves no search")
	}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: world.net.header(), RepoId: testConfigId("another repo").Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if current := world.net.log.State(); current == state || !repo.valid() {
		t.Fatal("another repo ended the search of the mailbox")
	}
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	if repo.valid() {
		t.Fatal("the search outlived the seat")
	}
}

// The network's indexer enclave follows and leases the index of the mailbox its owner let it into, whose main ref it has
// never read: it has no mail client there to pin the ref. It follows none before the owner's yes and none after the
// owner took it back.
func TestMemberSearchFollowsTheMailboxAnIndexerIsLetInto(t *testing.T) {
	world := newTestIndexerGrantWorld(t)
	keys, generations := gkmTestLadder(t, newGkmTestSigner("mailbox"))
	refKey, err := NewEvsRefKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	mainRefId, err := EvsRefId(refKey, EvsMainRefName)
	if err != nil {
		t.Fatal(err)
	}
	held, err := (&gkmHeldGeneration{generation: generations[0], key: keys[0]}).encode()
	if err != nil {
		t.Fatal(err)
	}
	syncWorld, policy := newTestSyncWorld(t, false), newTestEngineWorld(t, nil).policy
	leased := []Id{}
	sourceOf := func(device testConfigDevice) *memberSearchSource {
		source, _ := newTestMemberReposOf(t, world.net.testConfigNet, device, testConfigId("directory repo"))
		running := source.host.running
		running.clock = world.grant.Clock
		if err := running.instance.secrets(world.net.networkId, gkmUpkeepSecretsNamespace).Put(gkmGenerationRecordName(world.mailbox, 1), held); err != nil {
			t.Fatal(err)
		}
		source.evs = newEvsTestClient(t, nil, newEvsTestStore(t)).client
		source.evs.args.NetworkId = world.net.networkId
		source.syncer, source.policy = syncWorld.sync, policy
		source.lease = func(repoId Id, ref *SearchScopeRef) *memberSearchLease {
			leased = append(leased, repoId, ref.indexId())
			return &memberSearchLease{cancel: func() {}}
		}
		return source
	}
	follows := func(source *memberSearchSource) bool {
		t.Helper()
		if _, err := source.Repos(t.Context()); err != nil {
			t.Fatal(err)
		}
		return len(syncWorld.sync.followedRefs(&world.mailbox)) != 0
	}
	guest := sourceOf(world.net.incarnation("search indexer"))
	if follows(guest) {
		t.Fatal("the indexer follows a mailbox nobody let it into")
	}
	plan := testIndexerSeat(t, world)
	if plan.SidecarId != guest.record.writer.sidecarId {
		t.Fatalf("the seat is %s's, not the indexer's", plan.SidecarId)
	}
	for range 2 {
		if !follows(guest) {
			t.Fatal("the indexer follows no index of the mailbox it was let into")
		}
	}
	if !slices.Equal(leased, []Id{world.mailbox, mainRefId}) || syncWorld.sync.refs[[2]Id{world.mailbox, mainRefId}] == nil {
		t.Fatalf("leased %v, want the main ref %s once", leased, mainRefId)
	}
	if err := world.grant.Revoke(t.Context(), plan.Consent, testMemberConfigConfirmed); err != nil {
		t.Fatal(err)
	}
	if follows(guest) {
		t.Fatal("the indexer follows the mailbox past its withdrawal")
	}
	// a member's own device pins the ref as it reads the member's mail, and until then follows nothing
	if follows(sourceOf(world.net.sponsorDevice)) {
		t.Fatal("a device that is no indexer follows a mailbox whose mail it has not read")
	}
}
