// §7.9's log as fixtures, for gkm's client to read through sidecar.GkmAuthView until TEAM's ConfigState implements
// it (TEAM-M2-02). Each position is a state a test writes: the ProjectionRows it compiles to, whose AclRows give
// Repo and whose member, sidecar and Delegation rows give theirs, and what §8.6's evaluation and the admissions would
// give, which no fixture can compute: identity keys, readers, writers, when a reader stops reading, and the repos a
// Delegation's tags reach. Positions chain as the real log does, each A_n hashing the one before, so At and OnChain
// see a fork the way a reader would; the chain values are this fake's own, not AuthChainDigest's. No fixture voids
// anything by a cascade.
//
// sidecar.KeyHolders needs a row for every reader, so a fixture whose readers have none computes no holders, and the
// gate's expiry half refuses on it (ErrGkmMalformed).
//
// The network's config repo is a fixture's ConfigRepoId, as a Genesis names it: Repo answers the AclRepo the rows hold
// for it, or else the one ACL's state adds where they hold none, of kind config with holders_shrunk_at 0 (QD-719). The
// rows take it from the config's first shrink, as TEAM's do (QD-762).
//
// Safe for concurrent use. A view never changes once appended.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One position's state, as a test writes it.
type FakeGkmAuthFixture struct {
	// The rows it compiles to. Nil: none, so Repo answers nil.
	Rows *bridge.ProjectionRows
	// Each admitted sidecar's identity key.
	IdentityKeys map[sidecar.Id][]byte
	// RepoReaders, by repo.
	RepoReaders map[sidecar.Id][]sidecar.Id
	// The writers, by repo.
	RepoWriters map[sidecar.Id][]sidecar.Id
	// By repo, when a reader stops reading it: RepoReadersAt lists it only before this time. A reader absent here
	// reads at every time.
	RepoReaderExpiries map[sidecar.Id]map[sidecar.Id]time.Time
	// By tag atom, the repos a read or write grant naming it reads, for ReposGrantedToAtoms.
	AtomRepos map[sidecar.Id][]sidecar.Id
	// By repo, the readers the audit block makes readers of it (sidecar.GkmAuditView). They read only where
	// RepoReaders lists them too.
	AuditReaders map[sidecar.Id][]sidecar.Id
	// The Genesis's config repo, whose row Repo adds where the rows hold none. Zero: no config repo.
	ConfigRepoId sidecar.Id
	// The stores given over to the log's own (sidecar.ConfigState.HostedStoreMerges).
	HostedStoreMerges []sidecar.ConfigHostedMerge
}

// A copy that shares nothing the test may change later.
func (self *FakeGkmAuthFixture) clone() *FakeGkmAuthFixture {
	cloned := &FakeGkmAuthFixture{
		IdentityKeys:       map[sidecar.Id][]byte{},
		RepoReaders:        map[sidecar.Id][]sidecar.Id{},
		RepoWriters:        map[sidecar.Id][]sidecar.Id{},
		RepoReaderExpiries: map[sidecar.Id]map[sidecar.Id]time.Time{},
		AtomRepos:          map[sidecar.Id][]sidecar.Id{},
		AuditReaders:       map[sidecar.Id][]sidecar.Id{},
	}
	if self == nil {
		return cloned
	}
	cloned.ConfigRepoId = self.ConfigRepoId
	cloned.HostedStoreMerges = slices.Clone(self.HostedStoreMerges)
	if self.Rows != nil {
		cloned.Rows = proto.Clone(self.Rows).(*bridge.ProjectionRows)
	}
	for sidecarId, identityKey := range self.IdentityKeys {
		cloned.IdentityKeys[sidecarId] = bytes.Clone(identityKey)
	}
	for repoId, readers := range self.RepoReaders {
		cloned.RepoReaders[repoId] = slices.Clone(readers)
	}
	for repoId, writers := range self.RepoWriters {
		cloned.RepoWriters[repoId] = slices.Clone(writers)
	}
	for repoId, readerExpiries := range self.RepoReaderExpiries {
		cloned.RepoReaderExpiries[repoId] = map[sidecar.Id]time.Time{}
		for readerId, expiry := range readerExpiries {
			cloned.RepoReaderExpiries[repoId][readerId] = expiry
		}
	}
	for atom, repoIds := range self.AtomRepos {
		cloned.AtomRepos[atom] = slices.Clone(repoIds)
	}
	for repoId, readers := range self.AuditReaders {
		cloned.AuditReaders[repoId] = slices.Clone(readers)
	}
	return cloned
}

// A chain of fixture states, positions 1 on.
type FakeGkmAuthLog struct {
	stateLock sync.Mutex
	// A_0
	genesisChain []byte
	views        []*FakeGkmAuthView
	// the oldest position a reader retains (§7.9's retain row)
	retainedFrom uint64
}

func NewFakeGkmAuthLog() *FakeGkmAuthLog {
	return NewFakeGkmAuthLogOf("fake gkm auth log genesis")
}

// A log of its own Genesis, told from another by its name.
func NewFakeGkmAuthLogOf(genesis string) *FakeGkmAuthLog {
	chain := sha256.Sum256([]byte(genesis))
	return &FakeGkmAuthLog{genesisChain: chain[:], retainedFrom: 1}
}

// A_0, which the first position hashes.
func (self *FakeGkmAuthLog) GenesisSha256() []byte {
	return bytes.Clone(self.genesisChain)
}

// A_n from A_{n-1}, n and the position's own rows.
func fakeGkmAuthChain(previousChain []byte, version uint64, rowsBytes []byte) []byte {
	hasher := sha256.New()
	hasher.Write(previousChain)
	hasher.Write(binary.BigEndian.AppendUint64(nil, version))
	hasher.Write(rowsBytes)
	return hasher.Sum(nil)
}

// Appends the next position with the fixture's state, and returns its view.
func (self *FakeGkmAuthLog) Append(fixture *FakeGkmAuthFixture) *FakeGkmAuthView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	previousChain := self.genesisChain
	if 0 < len(self.views) {
		previousChain = self.views[len(self.views)-1].pin.GetChain()
	}
	cloned := fixture.clone()
	rowsBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(cloned.Rows)
	if err != nil {
		panic(fmt.Sprintf("fake auth log: rows: %v", err))
	}
	version := uint64(len(self.views)) + 1
	view := &FakeGkmAuthView{
		log:     self,
		pin:     &bridge.AuthPin{Version: version, Chain: fakeGkmAuthChain(previousChain, version, rowsBytes)},
		fixture: cloned,
		acl:     &protocol.AclRows{},
	}
	if cloned.Rows != nil {
		if err := proto.Unmarshal(cloned.Rows.GetAcl(), view.acl); err != nil {
			panic(fmt.Sprintf("fake auth log: AclRows: %v", err))
		}
	}
	self.views = append(self.views, view)
	return view
}

// The newest position, or nil before the first.
func (self *FakeGkmAuthLog) Tip() *FakeGkmAuthView {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.views) == 0 {
		return nil
	}
	return self.views[len(self.views)-1]
}

// Retains positions from version on, as a reader past its retention point does: At refuses an earlier pin as
// ErrGkmAuthNotRetained and OnChain says false for one.
func (self *FakeGkmAuthLog) Retain(version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retainedFrom = version
}

// A pin on no chain of this log, a fork's, at version.
func FakeGkmForkPin(version uint64) *bridge.AuthPin {
	chain := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("fake gkm auth fork"), version))
	return &bridge.AuthPin{Version: version, Chain: chain[:]}
}

// One position of a FakeGkmAuthLog.
type FakeGkmAuthView struct {
	log     *FakeGkmAuthLog
	pin     *bridge.AuthPin
	fixture *FakeGkmAuthFixture
	acl     *protocol.AclRows
}

// A_0 of its log.
func (self *FakeGkmAuthView) GenesisSha256() []byte {
	return self.log.GenesisSha256()
}

// The stores given over to it.
func (self *FakeGkmAuthView) HostedStoreMerges() []sidecar.ConfigHostedMerge {
	return slices.Clone(self.fixture.HostedStoreMerges)
}

// The entry of the store whose Genesis has this hash.
func (self *FakeGkmAuthView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	for _, merge := range self.fixture.HostedStoreMerges {
		if merge.SourceGenesisSha256 == sourceGenesisSha256 {
			return merge, true
		}
	}
	return sidecar.ConfigHostedMerge{}, false
}

func (self *FakeGkmAuthView) Pin() *bridge.AuthPin {
	return proto.Clone(self.pin).(*bridge.AuthPin)
}

// The view at pin, by this view's own chain.
func (self *FakeGkmAuthView) At(pin *bridge.AuthPin) (sidecar.GkmAuthView, error) {
	if pin == nil || pin.GetVersion() == 0 {
		return nil, fmt.Errorf("%w: no pin", sidecar.ErrGkmAuthOffChain)
	}
	if self.pin.GetVersion() < pin.GetVersion() {
		return nil, sidecar.ErrGkmAuthAhead
	}
	self.log.stateLock.Lock()
	defer self.log.stateLock.Unlock()
	if pin.GetVersion() < self.log.retainedFrom {
		return nil, sidecar.ErrGkmAuthNotRetained
	}
	view := self.log.views[pin.GetVersion()-1]
	if !bytes.Equal(view.pin.GetChain(), pin.GetChain()) {
		return nil, sidecar.ErrGkmAuthOffChain
	}
	return view, nil
}

// The oldest view the log retains, this one where it retains none before it, as ConfigState answers.
func (self *FakeGkmAuthView) OldestRetainedView() sidecar.GkmAuthView {
	self.log.stateLock.Lock()
	defer self.log.stateLock.Unlock()
	if oldest := max(self.log.retainedFrom, 1); oldest < self.pin.GetVersion() {
		return self.log.views[oldest-1]
	}
	return self
}

// Whether pin is on this log's chain, its Genesis at version 0 included, as a verified state answers.
func (self *FakeGkmAuthView) OnChain(pin *bridge.AuthPin) bool {
	if pin.GetVersion() == 0 && bytes.Equal(pin.GetChain(), fakeGkmAuthGenesisChain()) {
		return true
	}
	_, err := self.At(pin)
	return err == nil
}

func (self *FakeGkmAuthView) IdentityKey(sidecarId sidecar.Id) []byte {
	return bytes.Clone(self.fixture.IdentityKeys[sidecarId])
}

// The explicit repo-admin roles these synthetic views have been given for a moved history boundary.
func (self *FakeGkmAuthView) EvsAdminAtPin(repoId sidecar.Id, sidecarId sidecar.Id) (bool, error) {
	row := self.SidecarRow(sidecarId)
	return row != nil && row.GetRevokedAt() == 0 && row.GetParkedAt() == 0 &&
		sidecar.EvsRepoAdminIn(self, repoId, sidecarId), nil
}

// The rows' AclRepo, or the config repo's as ACL's state adds it where the rows hold none.
func (self *FakeGkmAuthView) Repo(repoId sidecar.Id) *protocol.AclRepo {
	for _, repo := range self.acl.GetRepos() {
		if bytes.Equal(repo.GetRepoId(), repoId.Bytes()) {
			return proto.Clone(repo).(*protocol.AclRepo)
		}
	}
	if repoId != (sidecar.Id{}) && repoId == self.fixture.ConfigRepoId {
		return &protocol.AclRepo{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_CONFIG}
	}
	return nil
}

func (self *FakeGkmAuthView) RepoReaders(repoId sidecar.Id) []sidecar.Id {
	return slices.Clone(self.fixture.RepoReaders[repoId])
}

func (self *FakeGkmAuthView) RepoWriters(repoId sidecar.Id) []sidecar.Id {
	return slices.Clone(self.fixture.RepoWriters[repoId])
}

// sidecar.GkmAuditView: the fixture's audit readers of the repo less those whose RepoReaderExpiries has passed at at,
// sorted.
func (self *FakeGkmAuthView) AuditReaders(repoId sidecar.Id, at time.Time) []sidecar.Id {
	readers := []sidecar.Id{}
	for _, readerId := range self.fixture.AuditReaders[repoId] {
		if expiry, found := self.fixture.RepoReaderExpiries[repoId][readerId]; found && !at.Before(expiry) {
			continue
		}
		readers = append(readers, readerId)
	}
	slices.SortFunc(readers, sidecar.Id.Cmp)
	return slices.Compact(readers)
}

// The fixture's readers less those whose RepoReaderExpiries has passed at at, sorted.
func (self *FakeGkmAuthView) RepoReadersAt(repoId sidecar.Id, at time.Time) []sidecar.Id {
	readers := []sidecar.Id{}
	for _, readerId := range self.fixture.RepoReaders[repoId] {
		if expiry, found := self.fixture.RepoReaderExpiries[repoId][readerId]; found && !at.Before(expiry) {
			continue
		}
		readers = append(readers, readerId)
	}
	slices.SortFunc(readers, sidecar.Id.Cmp)
	return slices.Compact(readers)
}

func (self *FakeGkmAuthView) SidecarRow(sidecarId sidecar.Id) *bridge.SidecarRow {
	for _, row := range self.fixture.Rows.GetSidecars() {
		if bytes.Equal(row.GetSidecarId(), sidecarId.Bytes()) {
			return proto.Clone(row).(*bridge.SidecarRow)
		}
	}
	return nil
}

func (self *FakeGkmAuthView) Member(memberId sidecar.Id) *bridge.MemberRow {
	for _, row := range self.fixture.Rows.GetMembers() {
		if bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
			return proto.Clone(row).(*bridge.MemberRow)
		}
	}
	return nil
}

func (self *FakeGkmAuthView) Delegations() []*bridge.DelegationRow {
	delegations := []*bridge.DelegationRow{}
	for _, row := range self.fixture.Rows.GetDelegations() {
		delegations = append(delegations, proto.Clone(row).(*bridge.DelegationRow))
	}
	slices.SortFunc(delegations, func(a *bridge.DelegationRow, b *bridge.DelegationRow) int {
		return bytes.Compare(a.GetDelegationId(), b.GetDelegationId())
	})
	return delegations
}

// The fixture's AtomRepos of each atom, merged and sorted. Time does not end a fixture's grant.
func (self *FakeGkmAuthView) ReposGrantedToAtoms(atoms []sidecar.Id, at time.Time) []sidecar.Id {
	repoIds := []sidecar.Id{}
	for _, atom := range atoms {
		repoIds = append(repoIds, self.fixture.AtomRepos[atom]...)
	}
	slices.SortFunc(repoIds, sidecar.Id.Cmp)
	return slices.Compact(repoIds)
}

// No fixture voids anything.
func (self *FakeGkmAuthView) CascadeVoids(signer []byte, at uint64) bool {
	return false
}

// A fixture's rows for repos with these holders_shrunk_at, the one AclRows field gkm's client reads here, and kinds.
func FakeGkmAuthRows(repos ...*protocol.AclRepo) *bridge.ProjectionRows {
	acl, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AclRows{Repos: repos})
	if err != nil {
		panic(fmt.Sprintf("fake auth rows: %v", err))
	}
	return &bridge.ProjectionRows{Acl: acl}
}

// Rows for sidecars admitted as member devices of one member, untagged and not ephemeral, to put in a fixture's
// Rows.Sidecars beside the member's row, so sidecar.KeyHolders names each reader among them as a leaf.
func FakeGkmAuthMemberDevices(memberId sidecar.Id, sidecarIds ...sidecar.Id) ([]*bridge.SidecarRow, *bridge.MemberRow) {
	rows := []*bridge.SidecarRow{}
	for _, sidecarId := range sidecarIds {
		rows = append(rows, &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1})
	}
	return rows, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER}
}
