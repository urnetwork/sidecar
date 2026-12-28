//go:build !sidecar_http && !ios_extension

// What a build before storage format 2 wrote of a repo's item, for the tests of the entries it left behind: a reader
// reads both carriers until the last entry expires, and the erasure runner erases and expires entries until then
// (§16.11's M6 carrier row and format 2 block). A client of this build puts every item on its file, so none of its own
// calls leave such an entry.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Writes a repo's item as an announce entry of this device's own stream, as AnnounceRepo did before format 2.
func (self *DirectoryClient) AnnounceRepoOnEntryForTest(ctx context.Context, args *DirectoryRepoAnnounceArgs) (*DirectoryRepoWrite, error) {
	auth := self.auth()
	repo, ok := auth.Repo(args.RepoId)
	if !ok || !repo.Live {
		return nil, ErrDirectoryRepoRight
	}
	if err := self.holdsRepoRight(auth, args.RepoId); err != nil {
		return nil, err
	}
	item, err := self.repoItemFor(auth, repo, args)
	if err != nil {
		return nil, err
	}
	refs, err := self.writer.Append(&RecordDraft{Kind: RecordKindAnnounce, Source: RecordSourceApprover, NoSession: true, Body: item})
	if err != nil {
		return nil, err
	}
	self.noteRepoWrittenForTest(args.RepoId, item.GetVersion())
	write := &DirectoryRepoWrite{Item: item}
	for _, ref := range refs {
		if directoryId, ok := self.DirectoryId(); ok && ref.LogId == directoryId {
			write.Entry = ref
		}
	}
	return write, nil
}

// Revokes a repo's item as RevokeRepo did before format 2: the private marker and the erasure_request, both entries of
// this device's own stream, leave in one push. The journal and its answers are RevokeRepo's.
func (self *DirectoryClient) RevokeRepoOnEntriesForTest(ctx context.Context, args *DirectoryRevokeArgs) (*DirectoryRevocation, error) {
	auth := self.auth()
	repo, ok := auth.Repo(args.RepoId)
	if !ok || !repo.Live {
		return nil, ErrDirectoryRepoRight
	}
	if err := self.holdsRepoRight(auth, args.RepoId); err != nil {
		return nil, err
	}
	writer, ok := self.writer.(*recordWriter)
	if !ok {
		return nil, errors.New("the entries of one push need the record's own writer")
	}
	part := self.revocations()
	part.revokeLock.Lock()
	defer part.revokeLock.Unlock()
	nowMillis := self.clock.Now().UnixMilli()
	journal, err := self.readRevoke(args.RepoId)
	if err != nil {
		return nil, err
	}
	standing := self.standingRepoItem(auth, args.RepoId, nowMillis)
	if journal != nil && !self.revokeLapsed(auth, journal, standing, nowMillis) && !self.revokeSuperseded(journal, standing) {
		return self.revocationOf(auth, journal, standing, nowMillis), nil
	}
	version, startedMillis := self.repoVersionAbove(auth, args.RepoId, nowMillis)
	requests := DirectoryRequestsOpen
	if standing != nil && standing.Announcement.GetWhat().GetRequests() != 0 {
		requests = DirectoryRequests(standing.Announcement.GetWhat().GetRequests())
	}
	journal = &directoryRevokeDocument{
		Version: directoryRevokeJournalVersion, RepoId: args.RepoId, RequestId: NewId(), MarkerVersion: version,
		StartedMillis: startedMillis, Requests: uint32(requests), TimeMillis: nowMillis, Filed: true,
	}
	marker, err := self.revokeMarker(auth, repo, journal)
	if err != nil {
		return nil, err
	}
	request := &protocol.DirectoryErasureRequest{RequestId: journal.RequestId.Bytes(), RepoId: args.RepoId.Bytes(), MarkerVersion: journal.MarkerVersion}
	if err := DirectoryCheckErasureRequest(request); err != nil {
		return nil, err
	}
	directoryId, _ := self.DirectoryId()
	entryIds := []*Id{}
	err = func() error {
		// no push leaves between the two
		writer.pumpLock.Lock()
		defer writer.pumpLock.Unlock()
		for _, draft := range []*RecordDraft{
			{Kind: RecordKindAnnounce, Source: RecordSourceApprover, NoSession: true, Body: marker},
			{Kind: RecordKindErasureRequest, Source: RecordSourceApprover, NoSession: true, Body: request},
		} {
			refs, err := writer.Append(draft)
			if err != nil {
				return err
			}
			index := slices.IndexFunc(refs, func(ref *RecordEntryRef) bool { return !ref.Spooled && ref.LogId == directoryId })
			if index < 0 {
				return errors.New("an entry of the revocation was not sealed for the directory")
			}
			entryId := refs[index].EntryId
			entryIds = append(entryIds, &entryId)
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}
	journal.MarkerEntryId, journal.RequestEntryId = entryIds[0], entryIds[1]
	if err := self.store.writeDocument(directoryRevokeJournalName(args.RepoId), journal); err != nil {
		return nil, err
	}
	self.noteRepoWrittenForTest(args.RepoId, journal.MarkerVersion)
	return self.revocationOf(auth, journal, standing, nowMillis), nil
}

// Notes a version this client wrote and has not read back yet, as every write of a repo's item does.
func (self *DirectoryClient) noteRepoWrittenForTest(repoId Id, version uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoWrittenVersions[repoId] = max(self.repoWrittenVersions[repoId], version)
}
