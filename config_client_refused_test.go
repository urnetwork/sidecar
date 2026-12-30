package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The client's world with an IT admin whose device forges a base.
type testRefusedBaseWorld struct {
	*testConfigClientWorld
	itAdmin testConfigDevice
	// the forged entry, once it landed
	forged []byte
}

func newTestRefusedBaseWorld(t *testing.T) *testRefusedBaseWorld {
	t.Helper()
	world := &testRefusedBaseWorld{testConfigClientWorld: newTestConfigClientWorld(t)}
	net := world.net
	member, device := net.consentedMember("it admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(),
		Owners: [][]byte{net.owner.memberId.Bytes()}, ItAdmins: [][]byte{member.Bytes()}})
	world.itAdmin = device
	net.fold(net.owner, net.n, 2)
	world.publish()
	return world
}

// api lands a base at the tip in which the IT admin's device names its own person Owner, as an api that compares no
// rows takes it. Answers its position.
func (self *testRefusedBaseWorld) forge() uint64 {
	self.t.Helper()
	net := self.net
	rows := net.log.State().Rows()
	for _, member := range rows.Members {
		if bytes.Equal(member.GetMemberId(), self.itAdmin.memberId.Bytes()) {
			member.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
		}
	}
	base := net.log.State().Base()
	self.forged = net.makeBase(self.itAdmin, rows, net.n, base.GetConfigVersion()+1, base.GetThreshold())
	self.serve(self.forged)
	return net.n + 1
}

// Serves the net's log and entries after it.
func (self *testRefusedBaseWorld) serve(entries ...[]byte) {
	self.publish()
	self.projection.stateLock.Lock()
	self.projection.entries = append(self.projection.entries, entries...)
	self.projection.stateLock.Unlock()
	self.heads.stateLock.Lock()
	self.heads.entries = append(self.heads.entries, entries...)
	self.heads.stateLock.Unlock()
}

// The device each fork alarm so far names, nil for one that names none.
func (self *testRefusedBaseWorld) namedByAlarms() []*Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	named := []*Id{}
	for _, event := range self.events {
		if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == SidecarHeadAlarmFork {
			named = append(named, event.SidecarId)
		}
	}
	return named
}

// Fails unless client stands at held with the roles it verified there, stopped at the forged base after it, and one
// alarm more than before names the device that signed that base.
func (self *testRefusedBaseWorld) expectStopped(label string, client *ConfigClient, held uint64, alarms int) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	fork := &ConfigForkError{}
	if err := client.CatchUp(ctx); !errors.As(err, &fork) || fork.N != held+1 || !fork.RefusedBase ||
		fork.BaseSignerId == nil || *fork.BaseSignerId != self.itAdmin.sidecarId {
		self.t.Fatalf("%s: a follow answers %v", label, err)
	}
	if stop := client.Fork(); stop == nil || stop.N != held+1 {
		self.t.Errorf("%s: the client's stop: %v", label, stop)
	}
	state := client.State()
	if state == nil || state.Pin().GetVersion() != held || state.Member(self.itAdmin.memberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_IT_ADMIN {
		self.t.Fatalf("%s: the state %v", label, state.Pin())
	}
	named := self.namedByAlarms()
	if len(named) != alarms+1 || named[alarms] == nil || *named[alarms] != self.itAdmin.sidecarId {
		self.t.Errorf("%s: the alarms name %v, after %d", label, named, alarms)
	}
	kept, pin := self.store.keptEntries(self.t)
	if kept[held+1] || pin != held {
		self.t.Errorf("%s: the store holds the refused base: %t, its pin %d, not %d", label, kept[held+1], pin, held)
	}
}

// A device that refused a base starts on the base before it, however often it restarts, meets the refused one and
// refuses it again, with an alarm that names who signed it. api serves nothing older than the base before, so a start
// from api alone would begin at the refused one and believe it. Once api's log holds another entry there the device
// follows on, and a phone keeps no more than it did: its newest bases' rows where they fit in what it keeps (D-EVS-76),
// and none where they do not.
func TestARefusedBaseIsRefusedAgainAfterEveryRestart(t *testing.T) {
	for _, keeps := range []struct{ fullTail, rows bool }{{fullTail: false, rows: false}, {fullTail: false, rows: true}, {fullTail: true, rows: true}} {
		fullTail := keeps.fullTail
		world := newTestRefusedBaseWorld(t)
		newestRows := world.net.source.rows[[32]byte(world.net.log.State().Base().GetRowsSha256())]
		if len(newestRows) == 0 {
			t.Fatal("the net has no rows of its newest base")
		}
		settings := func() *ConfigClientSettings {
			settings := DefaultConfigClientSettings()
			settings.RetainFullTail = fullTail
			if !keeps.rows {
				settings.RetainedEntryByteCount = len(newestRows) - 1
			}
			return settings
		}
		client := world.client(settings())
		held := world.caughtUp(client).Pin().GetVersion()
		rowsCount := len(world.store.document(t).Rows)
		if (0 < rowsCount) != keeps.rows {
			t.Fatalf("full tail %t, rows that fit %t: %d rows kept while it follows", fullTail, keeps.rows, rowsCount)
		}
		world.forge()
		world.projection.stateLock.Lock()
		world.projection.retainedFrom = client.State().Base().GetVersion()
		world.projection.stateLock.Unlock()
		world.expectStopped("the device that followed", client, held, 0)
		client.Close()
		for i, label := range []string{"the first restart", "the second restart"} {
			client = world.client(settings())
			if fork := client.Fork(); fork == nil || fork.BaseSignerId == nil || *fork.BaseSignerId != world.itAdmin.sidecarId {
				t.Errorf("full tail %t: %s: before its first read the stop is %v", fullTail, label, fork)
			}
			world.expectStopped(label, client, held, i+1)
			client.Close()
		}

		// the log goes on without that base
		world.net.admitMember(world.net.owner, testConfigId("later"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.publish()
		client = world.client(settings())
		world.caughtUp(client)
		if fork := client.Fork(); fork != nil {
			t.Errorf("full tail %t: with another entry there the stop is %v", fullTail, fork)
		}
		document := world.store.document(t)
		if document.RefusedBase != nil || (0 < len(document.Rows)) != keeps.rows || !fullTail && rowsCount < len(document.Rows) {
			t.Errorf("full tail %t, rows that fit %t: after the stop the store holds the refusal %v and %d rows, before it %d",
				fullTail, keeps.rows, document.RefusedBase, len(document.Rows), rowsCount)
		}
		keptByteCount := 0
		for _, rows := range document.Rows {
			keptByteCount += len(rows)
		}
		if limit := settings().RetainedEntryByteCount; !fullTail && limit < keptByteCount {
			t.Errorf("a phone keeps %d bytes of rows, past %d", keptByteCount, limit)
		}
	}
}

// Where api serves only what follows the refused base, a start could only begin past it, on roles nobody checked: the
// device stops at the refusal it kept, and names the signer.
func TestNoStartBeginsPastARefusedBase(t *testing.T) {
	world := newTestRefusedBaseWorld(t)
	client := world.client(nil)
	held := world.caughtUp(client).Pin().GetVersion()
	refusedAt := world.forge()
	world.expectStopped("the device that followed", client, held, 0)
	client.Close()

	// the same device signs the next base, over the rows it forged
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(world.forged, entry); err != nil {
		t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		t.Fatal(err)
	}
	_, header, err := configParseBase(entry)
	if err != nil {
		t.Fatal(err)
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(world.net.source.rows[[32]byte(header.GetRowsSha256())], rows); err != nil {
		t.Fatal(err)
	}
	net := world.net
	n, tipChain, timeMs := net.n, net.chain, net.timeMs
	net.n, net.chain, net.timeMs = entry.GetN(), chain, entry.GetTimeMs()
	net.verdicts[entry.GetN()] = ConfigVerdict{Kind: bridge.AuthEntryKindBase}
	next := net.makeBase(world.itAdmin, rows, entry.GetN(), header.GetConfigVersion()+1, header.GetThreshold())
	net.n, net.chain, net.timeMs = n, tipChain, timeMs
	world.serve(world.forged, next)
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = refusedAt + 1
	world.projection.stateLock.Unlock()

	// a device that refused nothing finds no such roles in the records of that base's head, and names who signed it
	fresh := world.store
	world.store = newTestConfigClientStore()
	stranger := world.client(nil)
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	err = stranger.CatchUp(ctx)
	if refused := testConfigRefusedStart(err); refused == nil || refused.BaseSignerId == nil || *refused.BaseSignerId != world.itAdmin.sidecarId || stranger.State() != nil {
		t.Fatalf("a new device at the later base: %v", err)
	}
	if named := world.namedByAlarms(); len(named) != 2 || named[1] == nil || *named[1] != world.itAdmin.sidecarId {
		t.Errorf("after the new device the alarms name %v", named)
	}
	stranger.Close()
	world.store = fresh

	for i, label := range []string{"the first restart", "the second restart"} {
		client = world.client(nil)
		world.expectStopped(label, client, held, i+2)
		client.Close()
	}
}

// A stop whose write failed is written by the next follow, so that a restart stops there too.
func TestAFailedWriteOfAStopIsWrittenAgain(t *testing.T) {
	world := newTestRefusedBaseWorld(t)
	client := world.client(nil)
	world.caughtUp(client)
	refusedAt := world.forge()
	world.store.stateLock.Lock()
	world.store.failCommitCount = 1
	world.store.stateLock.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	if err := client.CatchUp(ctx); !errors.Is(err, ErrConfigFork) {
		t.Fatalf("a follow to the forged base: %v", err)
	}
	client.CatchUp(ctx)
	if document := world.store.document(t); document.RefusedBase == nil || document.RefusedBase.N != refusedAt || len(document.Rows) == 0 {
		t.Errorf("the store holds the refusal %v and %d rows", document.RefusedBase, len(document.Rows))
	}
}
