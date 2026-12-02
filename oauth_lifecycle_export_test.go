//go:build !ios_extension && !sidecar_http

// The bridge the tests of Disconnect, Replace and a member's leaving reach one device's connection lifecycle through
// (CONN-M13-09): the lifecycle over a connect world's device (oauth_flow_export_test.go), its notes the device's own, its
// calendar links a store of the same test world, and its verified state the world's (its devices' consent, the positions
// they were admitted at, those Revoke revoked, and the standings the test sets). No loop runs: a test calls Step, which says
// how long the loop would wait.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One device's lifecycle: see the file header. Safe for concurrent use.
type ConnectionLifecycleForTest struct {
	device    *ConnectDeviceForTest
	lifecycle *connectionLifecycle
	// The device's calendar links.
	Links *CalendarLinkStore

	stateLock       sync.Mutex
	memberRemoved   bool
	selfRevoked     bool
	refused         bool
	unverified      bool
	events          []SidecarEvent
	calendarRevoked []*CalendarReplaceArgs
}

// The device's lifecycle, made over its notes the first time.
func (self *ConnectDeviceForTest) Lifecycle() *ConnectionLifecycleForTest {
	if self.lifecycle != nil {
		return self.lifecycle
	}
	links, err := newCalendarLinkStore(&calendarLinkStoreArgs{
		Sealer: self.device.sealer,
		Repos:  &testCalendarLinkRepos{testDeviceSealDevice: self.device, versionless: true},
		Clock:  self.world.world.clock,
	})
	if err != nil {
		self.world.t.Fatal(err)
	}
	self.lifecycle = &ConnectionLifecycleForTest{device: self, Links: links}
	self.lifecycle.Restart()
	func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		self.world.lifecycles = append(self.world.lifecycles, self.lifecycle)
	}()
	return self.lifecycle
}

// A process's restart: a new lifecycle over the same notes, holding nothing in memory, and a new client (the device's
// Restart), which holds no token.
func (self *ConnectionLifecycleForTest) Restart() {
	self.device.Restart()
	lifecycle, err := newConnectionLifecycle(&connectionLifecycleArgs{
		Client:   func() (*ConnectionClient, error) { return self.device.Client, nil },
		Links:    func() (ConnectionCalendarLinks, error) { return self.Links, nil },
		Host:     self,
		Notes:    func() (SidecarStore, error) { return self.device.Notes, nil },
		Settings: self.device.args.Settings,
		Clock:    self.device.world.world.clock,
		Log:      self.device.args.Log,
		Emit: func(event SidecarEvent) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, event)
		},
		CalendarRevoked: func(ctx context.Context, args *CalendarReplaceArgs) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calendarRevoked = append(self.calendarRevoked, args)
			return nil
		},
	})
	if err != nil {
		self.device.world.t.Fatal(err)
	}
	self.lifecycle = lifecycle
}

// The device's acts.
func (self *ConnectionLifecycleForTest) Disconnect() *ConnectionDisconnect {
	return self.lifecycle.disconnect
}

// See Disconnect.
func (self *ConnectionLifecycleForTest) Replace() *ConnectionReplace {
	return self.lifecycle.replace
}

// See Disconnect.
func (self *ConnectionLifecycleForTest) Leave() *ConnectionLeave {
	return self.lifecycle.leave
}

// One step of the loop: how long it would wait for a time, 0 for none.
func (self *ConnectionLifecycleForTest) Step(ctx context.Context) time.Duration {
	return self.lifecycle.step(ctx)
}

// Whether a wake stands, taken.
func (self *ConnectionLifecycleForTest) TakeWake() bool {
	select {
	case <-self.lifecycle.wakes:
		return true
	default:
		return false
	}
}

// The verified state holds the device's member removed from now on.
func (self *ConnectionLifecycleForTest) RemoveMember() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.memberRemoved, self.selfRevoked = true, true
}

// The verified state holds this device alone revoked from now on.
func (self *ConnectionLifecycleForTest) RevokeSelf() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.selfRevoked = true
}

// Whether the device's client stands refused.
func (self *ConnectionLifecycleForTest) SetRefused(refused bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused = refused
}

// Whether the device holds no verified state.
func (self *ConnectionLifecycleForTest) SetUnverified(unverified bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unverified = unverified
}

// The kinds of the events raised so far, each followed by the repo it names where it names one.
func (self *ConnectionLifecycleForTest) Events() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := []string{}
	for _, event := range self.events {
		text := string(event.Kind)
		if event.RepoId != nil {
			text += " " + event.RepoId.String()
		}
		events = append(events, text)
	}
	return events
}

// The calendar listings asked for, in order.
func (self *ConnectionLifecycleForTest) CalendarRevoked() []*CalendarReplaceArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calendarRevoked)
}

// The sidecars whose entries of any credential this device's own copy of repoId's connection holds, sorted; nil for no copy.
func (self *ConnectionLifecycleForTest) CopyHolders(repoId Id) []Id {
	copied := &connectionCopy{}
	found, err := self.lifecycle.notes.read(connectionCopyName(repoId), copied)
	if err != nil {
		self.device.world.t.Fatal(err)
	}
	if !found {
		return nil
	}
	holders := []Id{}
	if copied.Record == nil {
		return holders
	}
	connection, err := copied.connection()
	if err != nil {
		self.device.world.t.Fatal(err)
	}
	for _, secret := range connection.SealedSecrets() {
		for _, holder := range secret.Holders() {
			if !slices.Contains(holders, holder) {
				holders = append(holders, holder)
			}
		}
	}
	slices.SortFunc(holders, Id.Cmp)
	return holders
}

// The names of the device's notes the lifecycle keeps, sorted: every one but a strict refresh's and a kept use's.
func (self *ConnectionLifecycleForTest) NoteNames() []string {
	names, err := self.lifecycle.notes.names("")
	if err != nil {
		self.device.world.t.Fatal(err)
	}
	return slices.DeleteFunc(names, func(name string) bool {
		return strings.HasPrefix(name, connectionStrictNotePrefix) || strings.HasPrefix(name, serviceEffectPrefix)
	})
}

// Syncs every repo of the member by the device's keeper, which hands each record over.
func (self *ConnectionLifecycleForTest) SyncAll(ctx context.Context) {
	if err := self.device.keeper.Sync(ctx); err != nil {
		self.device.world.t.Fatalf("a sync by %s: %v", self.device.Id, err)
	}
}

// See connectionLifecycleHost.
func (self *ConnectionLifecycleForTest) standing() (*connectionStanding, error) {
	me, err := self.device.device.self()
	if err != nil {
		return nil, err
	}
	consented, err := self.device.device.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return nil, err
	}
	admittedAt := func() uint64 {
		self.device.world.stateLock.Lock()
		defer self.device.world.stateLock.Unlock()
		return self.device.world.admittedAt[me.SidecarId]
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unverified {
		return nil, errors.New("no verified state in the test's world")
	}
	return &connectionStanding{
		SidecarId:     me.SidecarId,
		MemberId:      *me.MemberId,
		Platform:      me.Platform,
		AdmittedAt:    admittedAt,
		Consented:     consented && !self.selfRevoked,
		Revoked:       self.selfRevoked,
		MemberRemoved: self.memberRemoved,
		Refused:       self.refused,
	}, nil
}

// See connectionLifecycleHost.
func (self *ConnectionLifecycleForTest) revokedDevices(after uint64) ([]*connectionRevokedDevice, error) {
	self.device.world.stateLock.Lock()
	defer self.device.world.stateLock.Unlock()
	revoked := []*connectionRevokedDevice{}
	for _, device := range self.device.world.revoked {
		if after < device.Position && device.SidecarId != self.device.Id {
			copied := *device
			revoked = append(revoked, &copied)
		}
	}
	return revoked, nil
}

// How a device is revoked.
type ConnectRevokeArgsForTest struct {
	ReadOnly bool
	// An agents' enclave's incarnation.
	Enclave    bool
	Compromise bool
	// The revoked device's entries stay in each record, as before any keeper's next write; else the devices' keepers
	// dropped them already.
	KeepEntries bool
}

// Revokes device at the log's next position: its consent withdrawn, and each lifecycle of the world told of the entry.
func (self *ConnectWorldForTest) Revoke(device *ConnectDeviceForTest, args *ConnectRevokeArgsForTest) {
	if args == nil {
		args = &ConnectRevokeArgsForTest{}
	}
	self.world.withdraw(self.Member, device.Id)
	lifecycles := func() []*ConnectionLifecycleForTest {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.position += 1
		self.revoked = append(slices.DeleteFunc(self.revoked, func(revoked *connectionRevokedDevice) bool { return revoked.SidecarId == device.Id }),
			&connectionRevokedDevice{SidecarId: device.Id, Position: self.position, ReadOnly: args.ReadOnly, Enclave: args.Enclave, Compromise: args.Compromise})
		return slices.Clone(self.lifecycles)
	}()
	if !args.KeepEntries {
		self.dropEntries(device.Id)
	}
	reason := bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST
	if args.Compromise {
		reason = bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE
	}
	body, err := proto.Marshal(&bridge.SidecarRevoke{SidecarId: device.Id.Bytes(), Reason: reason})
	if err != nil {
		self.t.Fatal(err)
	}
	for _, lifecycle := range lifecycles {
		lifecycle.lifecycle.entryApplied(&SidecarAuthorityEntry{
			TimeMs:  self.world.clock.Now().UnixMilli(),
			Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Body: body}},
		})
	}
}

// Takes sidecarId's entries out of every connection, as the keepers' next writes do.
func (self *ConnectWorldForTest) dropEntries(sidecarId Id) {
	repoIds := func() []Id {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		repoIds := []Id{}
		for repoId := range self.world.repos {
			repoIds = append(repoIds, repoId)
		}
		return repoIds
	}()
	for _, repoId := range repoIds {
		connection := self.Connection(repoId)
		if connection == nil {
			continue
		}
		for _, secret := range connection.SealedSecrets() {
			secret.dropEntry(sidecarId)
		}
		content, err := json.Marshal(connection)
		if err != nil {
			self.t.Fatal(err)
		}
		self.world.put(repoId, connectionFileName, content)
	}
}

// Whether the verified state holds repoId deleted.
func (self *ConnectWorldForTest) Deleted(repoId Id) bool {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repo := self.world.repos[repoId]
	return repo != nil && repo.deleted
}

// Deletes repoId, or restores it with the file it held, as another device's push would.
func (self *ConnectWorldForTest) SetDeleted(repoId Id, deleted bool) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.repos[repoId].deleted = deleted
}

// Another member's secret repo, holding a connection.json of the world's member's first connection's form.
func (self *ConnectWorldForTest) OtherRepo() Id {
	return self.world.newRepo(NewId())
}
