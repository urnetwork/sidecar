//go:build !sidecar_http

// The world the rotation's, the deliveries' and the group flows' tests share: a log of fixture states
// (sidecartest.FakeGkmAuthLog), one repo with its group, and devices that each hold an admitted identity key. A test
// changes the world in place, then appends a position.

package sidecar_test

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The clock every test of the world starts at.
var gkmWorldStart = time.UnixMilli(1_800_000_000_000)

// One sidecar of the world.
type gkmWorldDevice struct {
	label  string
	signer *sidecartest.FakeGkmSigner
	id     sidecar.Id
	row    *bridge.SidecarRow
}

type gkmWorld struct {
	t   *testing.T
	log *sidecartest.FakeGkmAuthLog
	now time.Time

	repoId  sidecar.Id
	groupId sidecar.Id
	repo    *protocol.AclRepo
	// every repo row of the state, the world's own among them
	repos []*protocol.AclRepo

	memberId sidecar.Id
	members  []*bridge.MemberRow
	devices  []*gkmWorldDevice
	// what the next state answers
	readers        []sidecar.Id
	writers        []sidecar.Id
	readerExpiries map[sidecar.Id]time.Time
	delegations    []*bridge.DelegationRow
	atomRepos      map[sidecar.Id][]sidecar.Id
	// the stores given over to the log's own, by its merge entries (gkm_dropkey_test.go)
	merges []sidecar.ConfigHostedMerge
	// the readers the audit block makes readers of the repo, once a base compiled it (gkm_audit_test.go)
	auditReaders []sidecar.Id
}

// A world with one general repo and one member, at no state yet.
func newGkmWorld(t *testing.T, kind protocol.RepoKind) *gkmWorld {
	world := &gkmWorld{
		t:              t,
		log:            sidecartest.NewFakeGkmAuthLog(),
		now:            gkmWorldStart,
		repoId:         sidecar.NewId(),
		groupId:        sidecar.NewId(),
		memberId:       sidecar.NewId(),
		readerExpiries: map[sidecar.Id]time.Time{},
		atomRepos:      map[sidecar.Id][]sidecar.Id{},
	}
	world.repo = &protocol.AclRepo{RepoId: world.repoId.Bytes(), Kind: kind}
	world.repos = []*protocol.AclRepo{world.repo}
	world.members = []*bridge.MemberRow{{MemberId: world.memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}}
	return world
}

// Admits a sidecar: a member device of the world's member unless tagIds names tags, with its row and identity key. It
// reads and writes nothing until the test says so.
func (self *gkmWorld) admit(label string, tagIds ...sidecar.Id) *gkmWorldDevice {
	self.t.Helper()
	signer := sidecartest.NewFakeGkmSigner()
	admission := sha256.Sum256([]byte("admission of " + label))
	position := uint64(len(self.devices) + 1)
	row := &bridge.SidecarRow{
		SidecarId:         signer.SidecarId.Bytes(),
		AdmissionSha256:   admission[:],
		AdmittedAt:        position,
		LiveSince:         position,
		IdentityKeySha256: testRowKeyHash(signer.PublicKey()),
		IdentityAlg:       "mldsa65-ed25519",
	}
	if len(tagIds) == 0 {
		row.MemberId = self.memberId.Bytes()
	}
	for _, tagId := range tagIds {
		row.TagIds = append(row.TagIds, tagId.Bytes())
	}
	device := &gkmWorldDevice{label: label, signer: signer, id: signer.SidecarId, row: row}
	self.devices = append(self.devices, device)
	return device
}

// Lets devices read the repo, and write it too with write.
func (self *gkmWorld) grant(write bool, devices ...*gkmWorldDevice) {
	for _, device := range devices {
		if !slices.Contains(self.readers, device.id) {
			self.readers = append(self.readers, device.id)
		}
		if write && !slices.Contains(self.writers, device.id) {
			self.writers = append(self.writers, device.id)
		}
	}
}

// Revokes a device at the next position: its row a tombstone, and no reader or writer.
func (self *gkmWorld) revoke(device *gkmWorldDevice) {
	device.row.RevokedAt = self.nextPosition()
	self.drop(device)
	self.repo.HoldersShrunkAt = self.nextPosition()
}

// Ends a device's reading with no change to its row, as a grant's end does. The repo's holders_shrunk_at is the
// caller's to advance.
func (self *gkmWorld) drop(device *gkmWorldDevice) {
	self.readers = slices.DeleteFunc(self.readers, func(id sidecar.Id) bool { return id == device.id })
	self.writers = slices.DeleteFunc(self.writers, func(id sidecar.Id) bool { return id == device.id })
}

// The position the next state takes.
func (self *gkmWorld) nextPosition() uint64 {
	if tip := self.log.Tip(); tip != nil {
		return tip.Pin().GetVersion() + 1
	}
	return 1
}

// Appends the world as it stands as the log's next position.
func (self *gkmWorld) state() *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	acl, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AclRows{Repos: self.repos})
	if err != nil {
		self.t.Fatal(err)
	}
	rows := &bridge.ProjectionRows{Acl: acl, Members: self.members, Delegations: self.delegations}
	identityKeys := map[sidecar.Id][]byte{}
	for _, device := range self.devices {
		rows.Sidecars = append(rows.Sidecars, device.row)
		identityKeys[device.id] = device.signer.PublicKey()
	}
	fixture := &sidecartest.FakeGkmAuthFixture{
		Rows:               rows,
		IdentityKeys:       identityKeys,
		RepoReaders:        map[sidecar.Id][]sidecar.Id{self.repoId: self.readers},
		RepoWriters:        map[sidecar.Id][]sidecar.Id{self.repoId: self.writers},
		RepoReaderExpiries: map[sidecar.Id]map[sidecar.Id]time.Time{self.repoId: self.readerExpiries},
		AtomRepos:          self.atomRepos,
		AuditReaders:       map[sidecar.Id][]sidecar.Id{self.repoId: self.auditReaders},
		HostedStoreMerges:  self.merges,
	}
	return self.log.Append(fixture)
}

// One generation of the world's repo as its rotator made it and a reader parses it.
type gkmWorldGeneration struct {
	key        *sidecar.EvsRepoKey
	generation *sidecar.GkmGeneration
	rotate     *protocol.GenRotate
	signed     *bridge.Signed
}

// The key holders hash of the repo at a state and time.
func (self *gkmWorld) holdersSha256(view sidecar.GkmAuthView, at time.Time) []byte {
	self.t.Helper()
	holders, err := sidecar.KeyHolders(view, self.repoId, at)
	if err != nil {
		self.t.Fatal(err)
	}
	return holders.Sha256()
}

// Signs rotate as rotator and parses it back under the state's identity keys.
func (self *gkmWorld) signGeneration(view sidecar.GkmAuthView, rotator *gkmWorldDevice, key *sidecar.EvsRepoKey, rotate *protocol.GenRotate) *gkmWorldGeneration {
	self.t.Helper()
	signed, err := sidecar.SignGenRotate(rotate, rotator.signer.Sign)
	if err != nil {
		self.t.Fatal(err)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	generation, err := sidecar.ParseGenRotate(encoded, self.groupId, rotate.GetGeneration(), sidecar.GkmIdentityKeys(view))
	if err != nil {
		self.t.Fatal(err)
	}
	return &gkmWorldGeneration{key: key, generation: generation, rotate: rotate, signed: signed}
}

// Generation 1 by rotator at view and the world's clock, or the next after parent, with edit changing the statement
// before it is signed.
func (self *gkmWorld) generation(view sidecar.GkmAuthView, rotator *gkmWorldDevice, parent *gkmWorldGeneration, cause sidecar.GkmCause, edit func(args *sidecar.GkmGenerationArgs)) *gkmWorldGeneration {
	self.t.Helper()
	args := &sidecar.GkmGenerationArgs{
		Cause:         cause,
		Auth:          view.Pin(),
		Time:          self.now,
		HoldersSha256: self.holdersSha256(view, self.now),
	}
	if edit != nil {
		edit(args)
	}
	var key *sidecar.EvsRepoKey
	var rotate *protocol.GenRotate
	var err error
	if parent == nil {
		key, rotate, err = sidecar.NewGkmFirstGeneration(self.repoId, self.groupId, args)
	} else {
		key, rotate, err = parent.key.NextGeneration(args)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	return self.signGeneration(view, rotator, key, rotate)
}

// A world at its log's first position with generation 1 of its repo made: writers a and b, and readers c, p, which is
// read_only, and x.
type gkmRepoWorld struct {
	*gkmWorld
	a, b, c, p, x *gkmWorldDevice
	first         *sidecartest.FakeGkmAuthView
	gen1          *gkmWorldGeneration
}

// A repo world with its devices admitted and granted, and no generation: what KF1 starts from.
func newGkmBareRepoWorld(t *testing.T, kind protocol.RepoKind) *gkmRepoWorld {
	world := &gkmRepoWorld{gkmWorld: newGkmWorld(t, kind)}
	world.a = world.admit("a")
	world.b = world.admit("b")
	world.c = world.admit("c")
	world.p = world.admit("p")
	world.p.row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.x = world.admit("x")
	world.grant(true, world.a, world.b)
	world.grant(false, world.c, world.p, world.x)
	world.first = world.state()
	return world
}

func newGkmRepoWorld(t *testing.T, kind protocol.RepoKind) *gkmRepoWorld {
	world := newGkmBareRepoWorld(t, kind)
	world.gen1 = world.generation(world.first, world.a, nil, sidecar.GkmCauseRequest, nil)
	return world
}

// The hash a row holds of a key (identity_key_sha256; D-TEAM-44).
func testRowKeyHash(publicKey []byte) []byte {
	keyHash := bridge.SigningKeyHash(publicKey)
	return keyHash[:]
}
