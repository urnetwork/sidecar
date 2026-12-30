// The merge entry of §7.9's hosted designation (owner decisions 1322 and 1339; decision 1347): IndexerSet.merge, by
// which a device gives its own store over to the hosted store, whose log this is.
//
// A person's second device kept a store, and a log, of its own. Under a hosted designation (config_indexer.go) its repos
// come into this network's hosted store, first as copies that nobody can open, while the device goes on with its own.
// The entry ends that: before it the device's own store alone takes its writes, from it on the hosted one alone. So the
// hosted store opens such a copy only under it, and a device that finds the store it names on a disk never writes there
// again, whatever the disk says.
//
//	entry     the designated device alone signs it, while its designation is the earliest that stands, so in its turn;
//	          an Owner's device by that Owner's own consent. Once for a designation, once for a Genesis, and never for
//	          this log's own. Its header's pin is no older than the designation, so one that lands late never counts for
//	          a later designation of the same device
//	writers   the sidecars that wrote sessions in that store and that this log never admitted, each with its identity
//	          key's hash, which the device vouches for. At most 256. One that this log has a row for is refused, a removed
//	          one too: there this log's own word counts. They verify the sessions of this one move and nothing else, and
//	          no IdentityKey answers them (record_merge.go)
//	repos     what the move brings: per repo the digest of its refs' heads and of the signed form that carries its keys, as
//	          the hidden copy was compared and filed. At most 2,048. A device believes this and nothing else of that store
//	          once the device that kept it is gone, or once the log no longer keeps the pins of the move
//	          (evs_moved_refs.go)
//	end       the designation's retirement names the move, so nobody ends one without knowing of it. EndedBy is who signed
//	          it, never proof that everything arrived: some may stay on the device, and its record alone says what. The
//	          entry stays for the network's life. A designation without one goes and leaves nothing
//	store     the log can't tell whose store a Genesis is, so a store counts as given over only by an entry that names the
//	          device that keeps it (GivesOver)
//
// Its rows are the log's own part of a base (config_base_log_part.go), so none can drop or alter one.
//
// Nothing here creates or unwraps a key. On every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How many writers a merge entry vouches for at most. What others wrote stays on the device, and the page says so.
const ConfigHostedMergeWriterMaxCount = 256

// How many repos a merge entry names at most: with as many writers as it may name, it has 193 KiB, as its row then has in
// every later base, whose rows hold 4 MiB (configRowsMaxByteCount). In base64 it has 257 KiB on a page of
// configProjectionReplyMaxByteCount.
const ConfigHostedMergeRepoMaxCount = 2048

// A sidecar that the device vouches for: this log never admitted it.
type ConfigHostedMergeWriter struct {
	SidecarId         Id
	IdentityKeySha256 [bridge.SigningKeyHashSize]byte
}

// A repo that the move brings, as its hidden copy was filed.
type ConfigHostedMergeRepo struct {
	RepoId Id
	// The root over its refs' moved heads (EvsMovedRefs) and the hash of the Signed GroupForm that carries its keys.
	RefsSha256      [sha256.Size]byte
	GroupFormSha256 [sha256.Size]byte
}

// A store given over to the hosted store.
type ConfigHostedMerge struct {
	// The store, by its Genesis, and the device that kept it.
	SourceGenesisSha256 [sha256.Size]byte
	SidecarId           Id
	MigrationId         Id
	// Its entry.
	At uint64
	// By sidecar_id.
	Writers []ConfigHostedMergeWriter
	// By repo_id.
	Repos []ConfigHostedMergeRepo
	// The entry that ended the device's designation and who signed it; both zero while it stands.
	EndedAt uint64
	EndedBy Id
}

// Whether it is the word of the device that keeps the store (the file header's store row). By another device's the store
// at home takes no writes either, and nothing of it is freed, set aside or deleted.
func (self ConfigHostedMerge) GivesOver(sidecarId Id) bool {
	return self.SidecarId == sidecarId
}

// How often a hidden copy of the store may be made anew, one repo's after the other's.
const HostedMergeCopyMaxCount = 3

// The id that a repo's hidden copy arrives under after the one that arrived under arrivalId was given up. The first one
// arrives under the move's own. Each is another, so that nothing late of a copy given up can meet the next one, and each
// follows from the last, so that the entry, which names the move alone, covers them all.
func NextHostedMergeArrivalId(arrivalId Id) Id {
	digest := sha256.Sum256(append([]byte("urnetwork/hosted-merge-arrival/v1\x00"), arrivalId.Bytes()...))
	return Id(digest[:len(Id{})])
}

// Whether what arrived under arrivalId came by the entry's move: the first copy of a repo, or one made anew.
func (self ConfigHostedMerge) Brings(arrivalId Id) bool {
	ofMove := self.MigrationId
	for range HostedMergeCopyMaxCount {
		if ofMove == arrivalId {
			return true
		}
		ofMove = NextHostedMergeArrivalId(ofMove)
	}
	return ofMove == arrivalId
}

// The identity key's hash the device vouched for, false for a sidecar it didn't name.
func (self ConfigHostedMerge) Writer(sidecarId Id) ([bridge.SigningKeyHashSize]byte, bool) {
	i, found := slices.BinarySearchFunc(self.Writers, sidecarId, func(writer ConfigHostedMergeWriter, sidecarId Id) int {
		return writer.SidecarId.Cmp(sidecarId)
	})
	if !found {
		return [bridge.SigningKeyHashSize]byte{}, false
	}
	return self.Writers[i].IdentityKeySha256, true
}

// What the move brings into the repo, false for a repo that the entry doesn't name.
func (self ConfigHostedMerge) Repo(repoId Id) (ConfigHostedMergeRepo, bool) {
	i, found := slices.BinarySearchFunc(self.Repos, repoId, func(repo ConfigHostedMergeRepo, repoId Id) int { return repo.RepoId.Cmp(repoId) })
	if !found {
		return ConfigHostedMergeRepo{}, false
	}
	return self.Repos[i], true
}

// The merge entry of the store with this Genesis (SHA-256 of its Signed Genesis), false for none: whether a store found
// on a disk was given over, and what a merged stream is read by.
func (self *ConfigState) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (ConfigHostedMerge, bool) {
	row := self.hostedMerges[sourceGenesisSha256]
	if row == nil {
		return ConfigHostedMerge{}, false
	}
	return configHostedMerge(row), true
}

// The merge entry on the device's standing hosted designation, false while it has filed none.
func (self *ConfigState) HostedStoreMerge(sidecarId Id) (ConfigHostedMerge, bool) {
	row := self.standingHostedMerge(sidecarId)
	if row == nil {
		return ConfigHostedMerge{}, false
	}
	return configHostedMerge(row), true
}

// Every merge entry, ended ones too, the oldest first.
func (self *ConfigState) HostedStoreMerges() []ConfigHostedMerge {
	merges := []ConfigHostedMerge{}
	for _, row := range self.hostedMerges {
		merges = append(merges, configHostedMerge(row))
	}
	slices.SortFunc(merges, func(a ConfigHostedMerge, b ConfigHostedMerge) int { return cmp.Compare(a.At, b.At) })
	return merges
}

// row's entry, in copies.
func configHostedMerge(row *bridge.HostedMergeRow) ConfigHostedMerge {
	merge := ConfigHostedMerge{
		SourceGenesisSha256: [sha256.Size]byte(row.GetSourceGenesisSha256()),
		SidecarId:           configIdOrZero(row.GetSidecarId()),
		MigrationId:         configIdOrZero(row.GetMigrationId()),
		At:                  row.GetAt(),
		EndedAt:             row.GetEndedAt(),
		EndedBy:             configIdOrZero(row.GetEndedBy()),
	}
	for _, writer := range row.GetWriters() {
		merge.Writers = append(merge.Writers, ConfigHostedMergeWriter{
			SidecarId:         configIdOrZero(writer.GetSidecarId()),
			IdentityKeySha256: [bridge.SigningKeyHashSize]byte(writer.GetIdentityKeySha256()),
		})
	}
	for _, repo := range row.GetRepos() {
		merge.Repos = append(merge.Repos, ConfigHostedMergeRepo{
			RepoId:          configIdOrZero(repo.GetRepoId()),
			RefsSha256:      [sha256.Size]byte(repo.GetRefsSha256()),
			GroupFormSha256: [sha256.Size]byte(repo.GetGroupFormSha256()),
		})
	}
	return merge
}

// The row of the merge entry on the device's standing designation, nil for none.
func (self *ConfigState) standingHostedMerge(sidecarId Id) *bridge.HostedMergeRow {
	for _, row := range self.hostedMerges {
		if row.GetEndedAt() == 0 && configIdOrZero(row.GetSidecarId()) == sidecarId {
			return row
		}
	}
	return nil
}

// Whether a device of this row may have kept a store of its own that comes into the network's: a lasting device of the
// network's own, which a paired one, a read-only one, an enclave and one for a while are not.
func configRowKeepsStore(row *bridge.SidecarRow) bool {
	_, isEnclave := ConfigRowEnclaveAdmission(row)
	return !row.GetEphemeral() && !configRowReadOnly(row) && !configRowPaired(row) && !configRowEnclave(row) && !isEnclave
}

// Whether the device may bring what its own store holds into this log's store while a device holds that one (owner decision
// 1593). No entry says so there: the device joins with all it has, or brings an export back, by its person's yes on it.
func (self *ConfigState) BringsOwnStore(sidecarId Id, at time.Time) bool {
	row, standing := self.standingSidecar(sidecarId, max(self.timeMs, at.UnixMilli()))
	if !standing || !configRowKeepsStore(row) || self.suspendNames(sidecarId) {
		return false
	}
	memberId, held := configRowMember(row)
	return !held || !self.suspendNames(memberId)
}

// Whether the sidecar is an Owner's device at that time, by that Owner's own consent.
func (self *ConfigState) OwnersOwnDevice(sidecarId Id, at time.Time) bool {
	return self.ownersOwnDevice(sidecarId, max(self.timeMs, at.UnixMilli()))
}

// Whether the sidecar is an Owner's device by that Owner's own consent (§8.5): one that Admins let in under an Owner's
// name counts only once the Owner confirmed it, or Admins could give themselves an Owner's word.
func (self *ConfigState) ownersOwnDevice(sidecarId Id, timeMs int64) bool {
	row, standing := self.standingSidecar(sidecarId, timeMs)
	if !standing || !configRowSigner(row) {
		return false
	}
	memberId, _ := configRowMember(row)
	if self.members[memberId].GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER || self.suspendNames(sidecarId) || self.suspendNames(memberId) {
		return false
	}
	acl, err := self.aclOf([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}})
	return err == nil && acl.ConsentedFor(sidecarId, memberId)
}

// A merge entry's verdicts (the file header), checkHostedIndexerSet having held it to one device's signature.
func (self *ConfigState) checkHostedMerge(statement *configStatement, subjectId Id) error {
	designation := statement.body.(*protocol.IndexerSet)
	merge := designation.GetMerge()
	source, moving := self.HostedStorageSource()
	switch {
	case !moving || source.SidecarId != subjectId:
		return fmt.Errorf("%w: a store is given over in its device's turn alone", ErrConfigRule)
	case statement.signers[0].SidecarId != subjectId || !self.ownersOwnDevice(subjectId, statement.timeMs):
		return fmt.Errorf("%w: a store is given over by its own device alone, an Owner's", ErrConfigAuthority)
	case designation.GetHeader().GetAt().GetVersion() < source.At:
		return fmt.Errorf("%w: a store given over before its device's designation", ErrConfigRule)
	case self.standingHostedMerge(subjectId) != nil:
		return fmt.Errorf("%w: that device's store is given over", ErrConfigRule)
	}
	if err := configCheckHostedMerge(merge.GetSourceGenesisSha256(), merge.GetMigrationId(), len(merge.GetWriters()), func(i int) ([]byte, []byte) {
		return merge.GetWriters()[i].GetSidecarId(), merge.GetWriters()[i].GetIdentityKeySha256()
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if err := configCheckHostedMergeRepos(len(merge.GetRepos()), func(i int) hostedMergeRepoFields { return merge.GetRepos()[i] }); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	sourceGenesisSha256 := [sha256.Size]byte(merge.GetSourceGenesisSha256())
	if sourceGenesisSha256 == self.genesisChain || self.hostedMerges[sourceGenesisSha256] != nil {
		return fmt.Errorf("%w: this log's own store, or one given over before", ErrConfigRule)
	}
	for _, row := range self.hostedMerges {
		if bytes.Equal(row.GetMigrationId(), merge.GetMigrationId()) {
			return fmt.Errorf("%w: another store's move", ErrConfigRule)
		}
	}
	for _, writer := range merge.GetWriters() {
		if self.sidecars[Id(writer.GetSidecarId())] != nil {
			return fmt.Errorf("%w: this log knows a writer that the entry vouches for", ErrConfigRule)
		}
	}
	return nil
}

// The form of a merge entry and of its row: a Genesis's hash, a move, and at most 256 writers by their ids, none twice.
func configCheckHostedMerge(sourceGenesisSha256 []byte, migrationId []byte, writerCount int, writer func(i int) ([]byte, []byte)) error {
	if move, err := IdFromBytes(migrationId); err != nil || move == (Id{}) || len(sourceGenesisSha256) != sha256.Size {
		return fmt.Errorf("a merge names a Genesis and a move")
	}
	if ConfigHostedMergeWriterMaxCount < writerCount {
		return fmt.Errorf("a merge of %d writers", writerCount)
	}
	previousId := Id{}
	for i := range writerCount {
		sidecarBytes, keySha256 := writer(i)
		sidecarId, err := IdFromBytes(sidecarBytes)
		if err != nil || len(keySha256) != bridge.SigningKeyHashSize || sidecarId.Cmp(previousId) <= 0 {
			return fmt.Errorf("a merge's writers[%d]", i)
		}
		previousId = sidecarId
	}
	return nil
}

// A repo as the entry or its row holds it.
type hostedMergeRepoFields interface {
	GetRepoId() []byte
	GetRefsSha256() []byte
	GetGroupFormSha256() []byte
}

// The form of the repos in a merge entry and in its row: at most 2,048 by their ids, none twice, each with both digests.
func configCheckHostedMergeRepos(repoCount int, repo func(i int) hostedMergeRepoFields) error {
	if ConfigHostedMergeRepoMaxCount < repoCount {
		return fmt.Errorf("a merge of %d repos", repoCount)
	}
	previousId := Id{}
	for i := range repoCount {
		fields := repo(i)
		repoId, err := IdFromBytes(fields.GetRepoId())
		if err != nil || len(fields.GetRefsSha256()) != sha256.Size || len(fields.GetGroupFormSha256()) != sha256.Size || repoId.Cmp(previousId) <= 0 {
			return fmt.Errorf("a merge's repos[%d]", i)
		}
		previousId = repoId
	}
	return nil
}

// A retirement names the merge entry on its designation by its move alone, and nothing where there is none: whoever ends
// one knows what stays on the device.
func (self *ConfigState) checkHostedMergeEnd(designation *protocol.IndexerSet, subjectId Id) error {
	row := self.standingHostedMerge(subjectId)
	if row == nil && designation.GetMerge() == nil {
		return nil
	}
	if row == nil || !proto.Equal(designation.GetMerge(), &protocol.HostedMerge{MigrationId: row.GetMigrationId()}) {
		return fmt.Errorf("%w: a retirement names the move of a store that was given over", ErrConfigRule)
	}
	return nil
}

// Keeps the merge entry, or ends the one on the designation that a retirement ends.
func configApplyHostedMerge(next *configStateBuilder, statement *configStatement, subjectId Id) {
	designation := statement.body.(*protocol.IndexerSet)
	merge := designation.GetMerge()
	if designation.GetRetire() {
		if row := next.state.standingHostedMerge(subjectId); row != nil {
			row = proto.Clone(row).(*bridge.HostedMergeRow)
			row.EndedAt, row.EndedBy = statement.n, statement.signers[0].SidecarId.Bytes()
			next.putHostedMerge(row)
		}
		return
	}
	row := &bridge.HostedMergeRow{
		SourceGenesisSha256: bytes.Clone(merge.GetSourceGenesisSha256()),
		SidecarId:           subjectId.Bytes(),
		MigrationId:         bytes.Clone(merge.GetMigrationId()),
		At:                  statement.n,
	}
	for _, writer := range merge.GetWriters() {
		row.Writers = append(row.Writers, &bridge.HostedMergeWriterRow{
			SidecarId: bytes.Clone(writer.GetSidecarId()), IdentityKeySha256: bytes.Clone(writer.GetIdentityKeySha256()),
		})
	}
	for _, repo := range merge.GetRepos() {
		row.Repos = append(row.Repos, &bridge.HostedMergeRepoRow{
			RepoId: bytes.Clone(repo.GetRepoId()), RefsSha256: bytes.Clone(repo.GetRefsSha256()), GroupFormSha256: bytes.Clone(repo.GetGroupFormSha256()),
		})
	}
	next.putHostedMerge(row)
}

// Sets a merge entry's row, whole. The row is new or a copy, since earlier states hold the one before. The map is copied
// at each write: a network has a few of them in its life.
func (self *configStateBuilder) putHostedMerge(row *bridge.HostedMergeRow) {
	self.state.hostedMerges = configCloneMap(self.state.hostedMerges)
	self.state.hostedMerges[[sha256.Size]byte(row.GetSourceGenesisSha256())] = row
}

// Whether the state holds what the statement at n did: its merge entry, or the end of one.
func (self *ConfigState) hostedMergeTook(designation *protocol.IndexerSet, n uint64) bool {
	for _, row := range self.hostedMerges {
		if bytes.Equal(row.GetMigrationId(), designation.GetMerge().GetMigrationId()) {
			return !designation.GetRetire() && row.GetAt() == n || designation.GetRetire() && row.GetEndedAt() == n
		}
	}
	return false
}

// The rows as a base carries them: copies, by Genesis.
func (self *ConfigState) hostedMergeRows() []*bridge.HostedMergeRow {
	var rows []*bridge.HostedMergeRow
	for _, row := range self.hostedMerges {
		rows = append(rows, proto.Clone(row).(*bridge.HostedMergeRow))
	}
	slices.SortFunc(rows, func(a *bridge.HostedMergeRow, b *bridge.HostedMergeRow) int {
		return bytes.Compare(a.GetSourceGenesisSha256(), b.GetSourceGenesisSha256())
	})
	return rows
}

// Indexes a base's rows, its designations before them: one that hasn't ended has its device's standing.
func configLoadHostedMerges(state *ConfigState, rows []*bridge.HostedMergeRow) error {
	state.hostedMerges = nil
	if len(rows) == 0 {
		return nil
	}
	state.hostedMerges = make(map[[sha256.Size]byte]*bridge.HostedMergeRow, len(rows))
	for i, row := range rows {
		if err := configCheckHostedMerge(row.GetSourceGenesisSha256(), row.GetMigrationId(), len(row.GetWriters()), func(j int) ([]byte, []byte) {
			return row.GetWriters()[j].GetSidecarId(), row.GetWriters()[j].GetIdentityKeySha256()
		}); err != nil {
			return fmt.Errorf("rows: hosted_merges[%d]: %w", i, err)
		}
		if err := configCheckHostedMergeRepos(len(row.GetRepos()), func(j int) hostedMergeRepoFields { return row.GetRepos()[j] }); err != nil {
			return fmt.Errorf("rows: hosted_merges[%d]: %w", i, err)
		}
		sidecarId, err := IdFromBytes(row.GetSidecarId())
		if err != nil || row.GetAt() == 0 {
			return fmt.Errorf("rows: hosted_merges[%d] names no device or no entry", i)
		}
		if row.GetEndedAt() == 0 {
			designation, standing := state.hostedStorageSourceOf(sidecarId)
			if !standing || row.GetAt() <= designation.At || len(row.GetEndedBy()) != 0 || state.standingHostedMerge(sidecarId) != nil {
				return fmt.Errorf("rows: hosted_merges[%d] has no designation of its own", i)
			}
		} else if _, err := IdFromBytes(row.GetEndedBy()); err != nil || row.GetEndedAt() <= row.GetAt() {
			return fmt.Errorf("rows: hosted_merges[%d] ended out of form", i)
		}
		key := [sha256.Size]byte(row.GetSourceGenesisSha256())
		if key == state.genesisChain || state.hostedMerges[key] != nil {
			return fmt.Errorf("rows: hosted_merges[%d] repeats a store", i)
		}
		for _, other := range state.hostedMerges {
			if bytes.Equal(other.GetMigrationId(), row.GetMigrationId()) {
				return fmt.Errorf("rows: hosted_merges[%d] repeats a move", i)
			}
		}
		state.hostedMerges[key] = row
	}
	return nil
}
