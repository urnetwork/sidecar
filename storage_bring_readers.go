//go:build !ios_extension && !sidecar_http

// Who may read what a merge brings (owner decision 1593): a repo that enters another log comes under that log's rules,
// which can let somebody read it whom this device's own log kept out. Nobody gets to by the move itself:
//
//	judged   before the destination's log names the repo, and so before any key or byte of it goes: the destination's
//	         newest verified state with the repo's row put in as the merge would file it, its grants among it, asked for
//	         every standing device but those of this device's own person
//	into     a repo that goes into one that is there already is judged the same way, before its source is cut and again before
//	         the first write: whoever reads that one there, and can't read this one here. Settings are not asked about: the
//	         page names them, and only names of devices are signed
//	asked    where one of them could read it there and can't here, the repo waits as a clash of its own (readers), whole
//	         in the source, and the other repos go on. The person's yes is kept with the repo and names those devices: a
//	         later one, by a rule that changed since, asks again. A no leaves the repo in the source
//	again    a resume judges again at the same step, with the row the log holds by then
//	refused  a log that can't name the repo beside what it names already, as a second listeners repo, answers as it would
//	         answer the repo's creation (errStorageMergeRepoDiffers): the run asks about the one that the log names, where
//	         a network has one of the kind (meetSingleton), and tries nothing again that no wait changes

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Somebody could read a repo in the destination whom no yes of the person's names.
var errStorageBringReaders = errors.New("storage: somebody could read this there who can't here")

// errStorageBringReaders with those devices, and the names a person reads.
type storageBringReadersError struct {
	ids   []Id
	names []string
}

// Names nobody: the message goes to logs.
func (self *storageBringReadersError) Error() string {
	return fmt.Sprintf("%s: %d devices", errStorageBringReaders, len(self.ids))
}

// Makes the error match the one that says a merge is refused over who may read what it brings.
func (self *storageBringReadersError) Unwrap() error {
	return errStorageBringReaders
}

// The merge authority's CreateRepo: the readers judged, then the RepoCreate.
func (self *Sidecar) storageBringCreateRepo(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id) error {
	if err := self.judgeStorageBringReaders(ctx, source, destination, migrationId, repoId, func(from *ConfigState, to *ConfigState, sidecarId Id) ([]Id, error) {
		return storageBringReaders(from, to, sidecarId, repoId, self.clock.Now())
	}); err != nil {
		return err
	}
	return self.storageMergeCreateRepo(ctx, source, destination, migrationId, repoId)
}

// The merge authority's CheckReaders: the readers of the destination's targetId judged, which repoId is merged into.
func (self *Sidecar) storageBringCheckReaders(ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id, targetId Id) error {
	return self.judgeStorageBringReaders(ctx, source, destination, migrationId, repoId, func(from *ConfigState, to *ConfigState, sidecarId Id) ([]Id, error) {
		return storageBringReadersInto(from, to, sidecarId, repoId, targetId, self.clock.Now())
	})
}

// Asks readers of both logs' newest states, and answers a storageBringReadersError unless the person let each of them read
// repoId.
func (self *Sidecar) judgeStorageBringReaders(
	ctx context.Context, source *StorageMigrationStoreClients, destination *StorageMigrationStoreClients, migrationId Id, repoId Id,
	readers func(from *ConfigState, to *ConfigState, sidecarId Id) ([]Id, error),
) error {
	from, err := source.Refresh(ctx)
	if err != nil {
		return err
	}
	to, err := destination.Refresh(ctx)
	if err != nil {
		return err
	}
	identity := destination.driver.identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	readerIds, err := readers(from, to, identity.SidecarId)
	if err != nil || len(readerIds) == 0 {
		return err
	}
	allowed := []Id{}
	if engine := self.StorageMigrations(); engine != nil {
		if migration, err := engine.Get(migrationId); err == nil {
			if repo := migration.repo(repoId); repo != nil {
				allowed = repo.ReaderIds
			}
		}
	}
	if slices.ContainsFunc(readerIds, func(readerId Id) bool { return !slices.Contains(allowed, readerId) }) {
		return &storageBringReadersError{ids: readerIds, names: storageBringReaderNames(ctx, destination, to, readerIds)}
	}
	return nil
}

// The devices that the destination's log lets read repoId once this device's merge filed it there, and the source's log
// doesn't, in id order: none of this device's own person's, who reads what they bring.
func storageBringReaders(from *ConfigState, to *ConfigState, sidecarId Id, repoId Id, now time.Time) ([]Id, error) {
	row := from.Repo(repoId)
	if row == nil {
		return nil, fmt.Errorf("%w: the source's log names no such repo", errStorageMergeRepoDiffers)
	}
	if aclRepoRowOwnerBound(row) {
		// its owner's devices alone read it, in either log, and the merge files it for this device's own person only
		return nil, nil
	}
	toAcl, err := storageBringAclWith(from, to, sidecarId, repoId, now)
	if errors.Is(err, ErrAclRowsInvalid) {
		// any device that uses the network makes its one listeners repo, also after the move looked for one
		return nil, fmt.Errorf("%w: %w", errStorageMergeRepoDiffers, err)
	}
	if err != nil {
		return nil, err
	}
	return storageBringReadersOf(from, to, toAcl, sidecarId, repoId, repoId, now)
}

// The devices that read the destination's targetId, which repoId is merged into, and that the source's log doesn't let read
// repoId, as storageBringReaders.
func storageBringReadersInto(from *ConfigState, to *ConfigState, sidecarId Id, repoId Id, targetId Id, now time.Time) ([]Id, error) {
	row, target := from.Repo(repoId), to.Repo(targetId)
	if row == nil || target == nil {
		return nil, fmt.Errorf("%w: a log names no such repo", errStorageMergeRepoDiffers)
	}
	if aclRepoRowOwnerBound(row) && aclRepoRowOwnerBound(target) && bytes.Equal(row.GetOwnerMemberId(), target.GetOwnerMemberId()) {
		// one person's, in either log
		return nil, nil
	}
	toAcl, err := to.Acl()
	if err != nil {
		return nil, err
	}
	return storageBringReadersOf(from, to, toAcl, sidecarId, repoId, targetId, now)
}

// The standing devices, none of sidecarId's own person's, that toAcl lets read targetId and from doesn't let read repoId, in
// id order.
func storageBringReadersOf(from *ConfigState, to *ConfigState, toAcl *AclState, sidecarId Id, repoId Id, targetId Id, now time.Time) ([]Id, error) {
	fromAcl, err := from.Acl()
	if err != nil {
		return nil, err
	}
	ownMemberId, ownMember := configRowMember(to.SidecarRow(sidecarId))
	reads := func(acl *AclState, readerId Id, repoId Id) bool {
		return acl.EvsAccess(AclSidecarSubject(readerId), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead)
	}
	readerIds := []Id{}
	for _, readerId := range to.SidecarIds() {
		device, standing := to.standingSidecar(readerId, max(to.timeMs, now.UnixMilli()))
		if memberId, member := configRowMember(device); !standing || readerId == sidecarId || ownMember && member && memberId == ownMemberId {
			continue
		}
		if reads(toAcl, readerId, targetId) && !reads(fromAcl, readerId, repoId) {
			readerIds = append(readerIds, readerId)
		}
	}
	slices.SortFunc(readerIds, Id.Cmp)
	return readerIds, nil
}

// The destination's access rules with repoId's row as the merge files it, where that log doesn't name the repo already.
func storageBringAclWith(from *ConfigState, to *ConfigState, sidecarId Id, repoId Id, now time.Time) (*AclState, error) {
	rows := &protocol.AclRows{}
	if to.aclRows != nil {
		rows = proto.Clone(to.aclRows).(*protocol.AclRows)
	}
	at := to.Pin().GetVersion()
	index := slices.IndexFunc(rows.GetRepos(), func(row *protocol.AclRepo) bool { return string(row.GetRepoId()) == string(repoId.Bytes()) })
	if index < 0 {
		row := from.Repo(repoId)
		rows.Repos = append(rows.Repos, &protocol.AclRepo{
			RepoId: repoId.Bytes(), Kind: row.GetKind(), Inbox: row.GetInbox(), LabelMac: row.GetLabelMac(),
			Admins:          []*protocol.AclRepoAdminRow{{SidecarId: sidecarId.Bytes(), Signer: sidecarId.Bytes(), At: at}},
			HoldersShrunkAt: 0,
		})
		index = len(rows.Repos) - 1
	}
	for _, statement := range storageMergeGrants(from, to, repoId, now.UnixMilli()) {
		switch grant := statement.(type) {
		case *protocol.RepoGrant:
			rows.Repos[index].Grants = append(rows.Repos[index].Grants, &protocol.AclRepoGrantRow{
				Subject: grant.GetSubject(), Role: grant.GetRole(), Expires: grant.GetExpires(), Signer: sidecarId.Bytes(), At: at,
			})
		case *protocol.EvsShare:
			rows.Repos[index].Shares = append(rows.Repos[index].Shares, &protocol.AclRepoShareRow{
				Subject: grant.GetSubject(), Expires: grant.GetExpires(), Signer: sidecarId.Bytes(), At: at,
			})
		}
	}
	return NewAclState(rows, to)
}

// The names a person reads for readerIds: each device's as the destination's settings give it, once each.
func storageBringReaderNames(ctx context.Context, destination *StorageMigrationStoreClients, to *ConfigState, readerIds []Id) []string {
	names := []string{}
	for _, readerId := range readerIds {
		name := destination.deviceName(ctx, readerId)
		if name == "" {
			// as an unnamed device is called everywhere
			name = readerId.String()[:8]
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
