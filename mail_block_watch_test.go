//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A receiver's lease of the block set and its tries for it (mail_block_watch.go).

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A share comes a moment before the key that a lease needs, so a receiver asks again at once, and ever less often where
// that was not it.
func TestMailBlockLeaseRetry(t *testing.T) {
	settings := DefaultMailBlockSettings()
	settings.LeaseRetryMinInterval, settings.RetryInterval = time.Second, 5*time.Second
	watches := &mailBlockWatches{}
	for index, test := range []struct {
		leased bool
		want   time.Duration
	}{
		{leased: true}, {want: time.Second}, {want: 2 * time.Second}, {want: 4 * time.Second}, {want: 5 * time.Second}, {want: 5 * time.Second},
		{leased: true}, {want: time.Second},
	} {
		if wait := watches.retry(settings, test.leased); wait != test.want {
			t.Fatalf("pass %d waits %s, not %s", index, wait, test.want)
		}
	}
	settings.LeaseRetryMinInterval = 0
	if settings.valid() {
		t.Error("a lease that is never asked for again passes as a setting")
	}
}

// A receiver that a member's share admits takes evs's hint of that member's block set, which evs gives to a lease alone.
// Without one it kept the old set until its next look. A lease evs refuses is asked for again, the member's own device
// takes none, and one goes with its share, with the store it stands at and with the receiver.
func TestMailBlockReceiverLeasesASharedSet(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := &mailComponentRun{ctx: ctx, cancel: cancel}
	_, parts, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	evs, repo := &EvsClient{}, world.ingest.repo
	own := []mailBlockSource{{repo: NewId(), mailbox: NewId()}}
	shared := append(own, mailBlockSource{repo: NewId(), mailbox: NewId(), shared: true})
	check := func(at string, wantWatches int, wantStops int) {
		t.Helper()
		if wake, watches, stops, _ := repo.watching(); watches != wantWatches || stops != wantStops || (wake != nil) != (wantStops < wantWatches) {
			t.Fatalf("%s: %d leases taken and %d ended, want %d and %d", at, watches, stops, wantWatches, wantStops)
		}
	}
	if !world.client.leaseMailBlocks(run, evs, parts, own) {
		t.Fatal("a member's own set asked for a lease")
	}
	check("the member's own set", 0, 0)
	repo.failWatch = errors.New("evs refuses the lease")
	if world.client.leaseMailBlocks(run, evs, parts, shared) {
		t.Fatal("a refused lease reads as standing")
	}
	check("a refused lease", 0, 0)
	for range 2 {
		if !world.client.leaseMailBlocks(run, evs, parts, shared) {
			t.Fatal("no lease on the shared set")
		}
		check("the shared set", 1, 0)
	}
	changed := world.client.changed
	wake, _, _, _ := repo.watching()
	wake()
	select {
	case <-changed:
	default:
		t.Fatal("the set's change woke no pass")
	}
	if !world.client.leaseMailBlocks(run, &EvsClient{}, parts, shared) {
		t.Fatal("no lease at the store the device moved to")
	}
	check("another store", 2, 1)
	if !world.client.leaseMailBlocks(run, run.blockWatches.evs, parts, own) {
		t.Fatal("a withdrawn share asked for a lease")
	}
	check("a withdrawn share", 2, 2)
	if !world.client.leaseMailBlocks(run, run.blockWatches.evs, parts, shared) {
		t.Fatal("no lease on the set shared again")
	}
	world.client.stopMailBlockWatches(run)
	check("the receiver's end", 3, 3)
}

// The sets a device reads: its shares that stand now, of members with a mailbox. No other kind of repo counts.
func TestMailBlockSourcesAreTheSharesThatStand(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	receiver, member, stranger := NewId(), NewId(), NewId()
	set, expired, voided, others, unmailed, deleted, general, mailbox := NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId(), NewId()
	repo := func(kind protocol.RepoKind, owner Id, shares ...aclRepoShare) *aclRepoState {
		return &aclRepoState{kind: kind, ownerId: owner, shares: shares, row: &protocol.AclRepo{Kind: kind, OwnerMemberId: owner.Bytes()}}
	}
	secret := protocol.RepoKind_REPO_KIND_SECRET
	state := &AclState{repos: map[Id]*aclRepoState{
		set:      repo(secret, member, aclRepoShare{subject: receiver, valid: true, expiresMs: now.UnixMilli() + 1}),
		expired:  repo(secret, member, aclRepoShare{subject: receiver, valid: true, expiresMs: now.UnixMilli()}),
		voided:   repo(secret, member, aclRepoShare{subject: receiver}),
		others:   repo(secret, member, aclRepoShare{subject: stranger, valid: true}),
		unmailed: repo(secret, stranger, aclRepoShare{subject: receiver, valid: true}),
		deleted:  repo(secret, member, aclRepoShare{subject: receiver, valid: true}),
		general:  repo(protocol.RepoKind_REPO_KIND_GENERAL, member, aclRepoShare{subject: receiver, valid: true}),
		mailbox:  repo(protocol.RepoKind_REPO_KIND_MAILBOX, member),
	}}
	state.repos[deleted].deleted = true
	sources := mailBlockSources(state, receiver, now)
	if len(sources) != 1 || sources[0] != (mailBlockSource{repo: set, mailbox: mailbox, shared: true}) {
		t.Fatalf("the receiver reads %+v, want the set %s for the mailbox %s", sources, set, mailbox)
	}
}

// The log's entries that bring a receiver a set: an applied share naming it, and a base, which can hold one.
func TestMailBlockShareWakesTheReceiverItNames(t *testing.T) {
	receiver := NewId()
	entry := func(signedType bridge.SignedType, body proto.Message) *SidecarAuthorityEntry {
		content, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return &SidecarAuthorityEntry{Applied: true, Kind: bridge.AuthEntryKindStatement, Signed: &bridge.Signed{Type: uint32(signedType), Body: content}}
	}
	share := func(subject Id) *SidecarAuthorityEntry {
		return entry(bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{RepoId: NewId().Bytes(), Subject: subject.Bytes()})
	}
	refused := share(receiver)
	refused.Applied = false
	for name, check := range map[string]struct {
		entry *SidecarAuthorityEntry
		want  bool
	}{
		"its share":       {entry: share(receiver), want: true},
		"a base":          {entry: &SidecarAuthorityEntry{Applied: true, Kind: bridge.AuthEntryKindBase}, want: true},
		"another's share": {entry: share(NewId())},
		"a refused share": {entry: refused},
		"a revoke": {entry: entry(bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{
			RepoId: NewId().Bytes(), Subject: receiver.Bytes(),
		})},
		"no entry": {},
	} {
		if got := mailBlockShared(check.entry, receiver); got != check.want {
			t.Errorf("%s: wakes the receiver %t, want %t", name, got, check.want)
		}
	}
}

// A receiver whose log brings the first share of a set starts its next pass by it, and one of another device's share does
// not. It leased the set, and heard of a block, only at the next look of its own.
func TestMailBlockReceiverHearsOfANewShare(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	_, laptop := net.consentedMember("a member who blocks senders")
	_, other := net.consentedMember("a member with another receiver")
	repoId := testConfigId("the member's block set")
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET,
	})
	world.publish()
	follower := world.client(nil)
	world.caughtUp(follower)
	device := &Sidecar{}
	device.authorities.authority = follower.Authority()
	receiver := &MailClient{sidecar: device, sidecarId: net.owner.sidecarId, changed: make(chan struct{})}
	run := &mailComponentRun{}
	receiver.followMailBlockShares(run)
	defer receiver.stopMailBlockWatches(run)

	for _, share := range []struct {
		subject testConfigDevice
		wakes   bool
	}{{subject: other}, {subject: net.owner, wakes: true}} {
		changed := receiver.changed
		net.mustPost(laptop, bridge.SignedType_SIGNED_EVS_SHARE, &protocol.EvsShare{
			Header: net.header(), RepoId: repoId.Bytes(), Subject: share.subject.sidecarId.Bytes(),
		})
		// the client answers a state once the entry's callbacks have heard of it
		heard := make(chan struct{})
		remove := follower.AddEntryCallback(func(entry *SidecarAuthorityEntry) { close(heard) })
		world.publish()
		follower.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
		select {
		case <-heard:
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatal("the share's entry reached no callback")
		}
		remove()
		woken := false
		select {
		case <-changed:
			woken = true
		default:
		}
		if woken != share.wakes {
			t.Errorf("a share for %s wakes the receiver %s %t", share.subject.sidecarId, net.owner.sidecarId, woken)
		}
	}
}
