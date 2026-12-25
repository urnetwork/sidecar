// The older history an import brings, on the holder's side (§11.13.1's older row; evs_imported.go in the package
// sidecar): while a repo arrives by a merge, its driver files one Signed EvsReseed over the whole repo with the refs it
// covers, which evs keeps whole at reseed-import/<repo>/_ and gives, beside a head, to a reader that asks. What a reader
// does with it is the reader's: evs holds the statement to its shape, its signer and its migration, and to no head.
//
//	who      the arrival's own driver, a repo admin of the newest state that is the request's signer. Nobody files one
//	         for a repo that has arrived, so no admin lowers a pin of an active repo by it
//	carried  while a repo arrives whole, with the log of the store it leaves, its driver files the statement that store
//	         kept, whoever signed it: a repo admin, as a reader has it stand, at its own pin in that log or now
//	         (EvsImportedStatement.Verify), of the import it names
//	again    one signed again, at a newer pin, stands in place of the one before while the repo arrives
//	ahead    one pinned above what evs holds of the log yet is judged once evs holds it: 503, and never a refusal, which
//	         a whole move would take for the store's last word and leave the import behind
//	ends     with the repo's shred, as reseed/ does

package evsservice

import (
	"bytes"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// reseed-import/<repo>/_: the import a repo arrived by (evs-29). On the repo's metadata cluster.
const reseedImportKeyPrefix = "reseed-import/"

// reseed-import/<repo>/_.
func ReseedImportKey(repoId sidecar.Id) string {
	return reseedImportKeyPrefix + sidecar.EvsKeyId(repoId) + "/_"
}

// A migrate call's import: see the file header. 200 once it is kept.
func (self *EvsEngine) serveImported(request *EvsRequest, repo *protocol.EvsRepoObject, imported *protocol.EvsImported) {
	statement, err := sidecar.ParseEvsImported(imported, self.settings.ReseedImportMaxByteCount)
	if err != nil {
		request.Refuse(EvsCheckRefusalOfCodec(err).Reply(sidecar.Id{}))
		return
	}
	whole := sidecar.EvsRepoWholeArrival(repo.GetState())
	if statement.RepoId != request.RepoId || !whole && (!bytes.Equal(statement.MigrationId.Bytes(), repo.GetMigrationId()) ||
		!bytes.Equal(statement.SourceGenesisSha256, repo.GetMigrationSourceGenesis())) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if self.deps.GateViews == nil {
		request.Unavailable(nil)
		return
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		request.Unavailable(nil)
		return
	}
	if !whole && statement.SignerSidecarId != request.SidecarId || !sidecar.EvsRepoAdminIn(view, request.RepoId, request.SidecarId) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return
	}
	if err := statement.Verify(view); errors.Is(err, sidecar.ErrGkmAuthAhead) {
		// evs's own log is behind the signer's: the same bytes again shortly
		request.Unavailable(nil)
		return
	} else if err != nil {
		request.Refuse(newEvsCheckRefusal(EvsCheckReasonSignature, "an import's reseed").Reply(sidecar.Id{}))
		return
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(imported)
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	request.Note("migrate_imported")
	grant, ok := self.admitOne(request, WriteOperationOverwrite, int64(len(data)))
	if !ok {
		return
	}
	defer grant.Close()
	// the repo is hidden while it arrives, so nobody reads the one before
	key := ReseedImportKey(request.RepoId)
	for attempt := 0; attempt <= self.settings.ReseedStatementRetryCount; attempt += 1 {
		var unknown *sidecar.BlobUnknownError
		_, err := request.Cluster.PutIfNoneMatch(grant.Context(), key, data, nil)
		if errors.Is(err, sidecar.ErrBlobPrecondition) || errors.As(err, &unknown) {
			held, etag, readErr := self.readImported(request, key)
			switch {
			case errors.Is(readErr, sidecar.ErrBlobNotFound):
				continue
			case readErr != nil:
				request.Unavailable(nil)
				return
			case bytes.Equal(held, data):
				err = nil
			default:
				_, err = request.Cluster.PutIfMatch(grant.Context(), key, etag, data, nil)
			}
		}
		switch {
		case err == nil:
			request.Reply(&protocol.EvsPushReply{})
			return
		case errors.Is(err, sidecar.ErrBlobPrecondition), errors.As(err, &unknown), errors.Is(err, sidecar.ErrBlobNotFound):
		default:
			request.Unavailable(nil)
			return
		}
	}
	request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
}

// What stands at key, with its ETag.
func (self *EvsEngine) readImported(request *EvsRequest, key string) ([]byte, string, error) {
	object, err := request.Cluster.Get(request.Ctx, key)
	if err != nil {
		return nil, "", err
	}
	defer object.Body.Close()
	data, err := readAllLimited(object, self.settings.ReseedImportMaxByteCount)
	return data, object.Etag, err
}
