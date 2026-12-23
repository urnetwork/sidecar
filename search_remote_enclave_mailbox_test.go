//go:build !ios_extension && !sidecar_http && !js

// The guest can serve only the owner's existing searchable mailbox
// index. The owner's private flags remain on the requesting device.
package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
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
	source.holdMailbox(repo, state, witness)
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
		source.holdMailbox(altered, state, witness)
		if !altered.Refs[0].Unbuilt {
			t.Fatal("unheld or unrelated mailbox became searchable")
		}
	}
	for _, disallowed := range []memberSearchMailboxSeat{nil, server.mailboxSeat(state, guest, world.net.owner.sidecarId, world.mailbox)} {
		local := mailbox()
		source.holdMailbox(local, state, disallowed)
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
