// GET /evs/v1/repos/<id>/objects?after=<key> (§11.12's Migration, its list row; §11.13.1's verify row; storage-wire's
// EvsObjectsReply, QD-1558): a page of a repo's objects, by logical key in the sealed mirror layout's names
// (evs_mirror_layout.go), ascending, at most EvsSettings.ObjectListPageCount (1,000), each with its size and the
// SHA-256 of its bytes as served, which the migration engine compares across stores. Admin, on a placed repo in any
// state that holds a migration's objects: at the source active or moving, the cut-over's last versions listed too; at
// the destination arriving, a merge's or a whole move's arrival included, so the engine verifies the copy before it
// activates the repo. repo/ is read from the cluster, never the cache, so a source that has gone moved answers 409
// MOVED naming the destination's mode, as every route of a moved repo does (§11.12's Migration): the engine verifies
// before the completion, and a moved source's objects are the frees' (shred.go). Keying, deleted and past answer
// their refusal (a deleted repo moves deleted by the engine's own reads, never this list).
//
// The families listed, in their logical keys' byte order:
//
//	pmap/<ref>/<epoch>/<map>/<part>   pmap/<repo>/<ref>/<p>/<map>/<part>/_ on the repo's cluster
//	reseed/<ref>                      reseed/<repo>/<ref> on the repo's cluster
//	seg/<segment>                     seg/<repo>/<segment_id> on the segment cluster
//	slot/<slot>                       slot/<repo>/<slot_id> on the repo's cluster
//	stmt/<ref>/<version>              every ref's statement at each version from 1 to its head's, refs by head/<repo>/'s
//	                                  keys: the Signed EvsPush the log route serves (log.go), from the record at its
//	                                  window entry's place, or below the window from its log page or the pack pidx/
//	                                  names, held to the entry's push id and hash
//
// Not listed: rec/<push>/<part>, a push's batch record, which QD-1558's answer names too. A re-seed or a migration's
// take writes each push's record anew at the destination's own place, an EVS_BATCH_RESEED record where the source
// holds an EVS_BATCH_PUSH, and a part's with no receipts (reseed.go), so a record's bytes as served differ across
// stores however faithful the copy, and a verify comparing them could never pass. What a record carries that a verify
// compares is its statement, which stmt/ lists, and its payload's objects, which seg/ and slot/ list. Incomplete: a
// record listed by a form both stores' records share needs the design to name that form.
//
// Each stored object is hashed as it streams, through one EvsSettings.ObjectStreamChunkByteCount buffer, and each
// statement, at most 1 KiB, whole and one at a time, inside §11.15's working set; a page is ordered by its logical
// keys, families in byte order, so ?after= names the last key served.

package evsservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route's template.
const evsObjectsListRouteTemplate = "GET /evs/v1/repos/{repo_id}/objects"

// One listed family: its logical name, the stored prefix a repo's keys sit under, and its cluster.
type evsListFamily struct {
	name     string
	segments bool
	// the stored key's suffix the logical key drops: pmap's "/_"
	suffix string
	// stmt/: no stored family, but each ref's statements by version, read as the log route reads them
	statements bool
}

// The families in their logical keys' byte order.
var evsListFamilies = []evsListFamily{
	{name: "pmap", suffix: leafKeySuffix},
	{name: "reseed"},
	{name: "seg", segments: true},
	{name: "slot"},
	{name: string(sidecar.EvsMirrorStatements), statements: true},
}

// The stored prefix of family for repoId: <family>/<repo>/.
func (self evsListFamily) storedPrefix(repoId sidecar.Id) string {
	return self.name + "/" + sidecar.EvsKeyId(repoId) + "/"
}

// The logical key of a stored key of the family, false for one outside it.
func (self evsListFamily) logical(repoId sidecar.Id, storedKey string) (string, bool) {
	rest, ok := strings.CutPrefix(storedKey, self.storedPrefix(repoId))
	if !ok || rest == "" {
		return "", false
	}
	if self.suffix != "" {
		if rest, ok = strings.CutSuffix(rest, self.suffix); !ok || rest == "" {
			return "", false
		}
	}
	return self.name + "/" + rest, true
}

// The stored key of a logical key's rest in the family.
func (self evsListFamily) stored(repoId sidecar.Id, rest string) string {
	return self.storedPrefix(repoId) + rest + self.suffix
}

// The list route.
func (self *EvsEngine) objectsListRoutes() []*EvsRoute {
	return []*EvsRoute{
		{
			Method:  http.MethodGet,
			Pattern: evsRoutePrefix + "repos/{" + evsRepoIdPathValue + "}/objects",
			Name:    evsObjectsListRouteTemplate,
			Rights:  sidecar.AclEvsAdmin,
			Placed:  true,
			Serve:   self.serveObjectsList,
		},
	}
}

// See the file header.
func (self *EvsEngine) serveObjectsList(request *EvsRequest) {
	read, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return
	}
	switch read.Object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_MOVING,
		protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
	default:
		request.RefuseRepo(repoStateRefusal(read.Object))
		return
	}
	after := request.Http.URL.Query().Get("after")
	familyIndex, afterRest, ok := parseObjectsAfter(after)
	if !ok {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	reply, err := self.listRepoObjects(request.Ctx, request.Cluster, request.RepoId, familyIndex, afterRest)
	if err != nil {
		if errors.Is(err, ErrEvsStatementMismatch) || errors.Is(err, sidecar.ErrEvsPushInvalid) {
			// a statement its entry does not name, or a record at a version's place that is not its push's: a fault
			self.log.Errorf("[evs] alarm objects: repo %s: %v", sidecar.EvsKeyId(request.RepoId), err)
			self.metrics.alarms.Add(1, "objects")
		}
		request.Unavailable(nil)
		return
	}
	request.Reply(reply)
}

// ?after='s family index and the rest of its logical key: an empty after starts at the first family. false for a key
// of no listed family, or a statement key out of its form.
func parseObjectsAfter(after string) (familyIndex int, rest string, ok bool) {
	if after == "" {
		return 0, "", true
	}
	name, rest, found := strings.Cut(after, "/")
	if !found || rest == "" {
		return 0, "", false
	}
	for i, family := range evsListFamilies {
		if family.name != name {
			continue
		}
		if family.statements {
			if key, err := sidecar.ParseEvsMirrorName(after); err != nil || key.Family != sidecar.EvsMirrorStatements {
				return 0, "", false
			}
		}
		return i, rest, true
	}
	return 0, "", false
}

// One page from familyIndex on, after rest in that family.
func (self *EvsEngine) listRepoObjects(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, familyIndex int, afterRest string) (*protocol.EvsObjectsReply, error) {
	pageCount := min(self.settings.ObjectListPageCount, self.settings.ObjectListMaxCount)
	buffer := make([]byte, self.settings.ObjectStreamChunkByteCount)
	reply := &protocol.EvsObjectsReply{}
	for i := familyIndex; i < len(evsListFamilies); i += 1 {
		if pageCount <= len(reply.Objects) {
			// full: the next page starts after the last key served
			reply.After = reply.Objects[len(reply.Objects)-1].GetKey()
			return reply, nil
		}
		family := evsListFamilies[i]
		familyAfter := ""
		if i == familyIndex {
			familyAfter = afterRest
		}
		var full bool
		var err error
		if family.statements {
			full, err = self.listStatements(ctx, cluster, repoId, familyAfter, pageCount, reply)
		} else {
			full, err = self.listStoredObjects(ctx, cluster, repoId, family, familyAfter, pageCount, buffer, reply)
		}
		if err != nil {
			return nil, err
		}
		if full {
			reply.After = reply.Objects[len(reply.Objects)-1].GetKey()
			return reply, nil
		}
	}
	return reply, nil
}

// family's stored objects of repoId after afterRest, appended to reply until it holds pageCount or read its bytes: true once it stopped
// full with the family's keys perhaps left, false once the family was done.
func (self *EvsEngine) listStoredObjects(
	ctx context.Context,
	cluster sidecar.BlobCluster,
	repoId sidecar.Id,
	family evsListFamily,
	afterRest string,
	pageCount int,
	buffer []byte,
	reply *protocol.EvsObjectsReply,
) (bool, error) {
	familyCluster := cluster
	if family.segments {
		segmentCluster, err := self.blobs.SegmentCluster()
		if err != nil {
			return false, err
		}
		familyCluster = segmentCluster
	}
	startAfter := ""
	if afterRest != "" {
		startAfter = family.stored(repoId, afterRest)
	}
	hashedByteCount := int64(0)
	for _, object := range reply.Objects {
		hashedByteCount += int64(object.GetByteCount())
	}
	for {
		remaining := pageCount - len(reply.Objects)
		if remaining <= 0 {
			return true, nil
		}
		infos, more, err := familyCluster.List(ctx, family.storedPrefix(repoId), startAfter, remaining)
		if err != nil {
			return false, err
		}
		for _, info := range infos {
			logical, ok := family.logical(repoId, info.Key)
			if !ok {
				// a key of the prefix the family does not name, such as a pmap part's sibling: not an object
				continue
			}
			digest, byteCount, err := hashBlobObject(ctx, familyCluster, info.Key, buffer)
			if errors.Is(err, sidecar.ErrBlobNotFound) {
				// freed or replaced since the LIST: not served
				continue
			}
			if err != nil {
				return false, err
			}
			reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: logical, ByteCount: uint64(byteCount), Sha256: digest})
			hashedByteCount += byteCount
			if self.settings.ObjectListHashByteCount <= hashedByteCount {
				return true, nil
			}
		}
		if !more || len(infos) == 0 {
			return false, nil
		}
		startAfter = infos[len(infos)-1].Key
	}
}

// repoId's statements after afterRest, a stmt/ key's <ref>/<version>, appended to reply until it holds pageCount, refs
// in head/<repo>/'s key order and each ref's versions ascending: true once it stopped full with statements perhaps
// left, false once every ref was done.
func (self *EvsEngine) listStatements(
	ctx context.Context,
	cluster sidecar.BlobCluster,
	repoId sidecar.Id,
	afterRest string,
	pageCount int,
	reply *protocol.EvsObjectsReply,
) (bool, error) {
	prefix := HeadRepoPrefix(repoId)
	startAfter := ""
	if afterRest != "" {
		after, err := sidecar.ParseEvsMirrorName(string(sidecar.EvsMirrorStatements) + "/" + afterRest)
		if err != nil || after.Family != sidecar.EvsMirrorStatements {
			return false, fmt.Errorf("%w: a statement key out of its form", sidecar.ErrEvsMirrorObjectInvalid)
		}
		if after.Number < math.MaxUint64 {
			full, err := self.listRefStatements(ctx, cluster, repoId, after.RefId, after.Number+1, pageCount, reply)
			if err != nil || full {
				return full, err
			}
		}
		startAfter = HeadKey(repoId, after.RefId)
	}
	for {
		remaining := pageCount - len(reply.Objects)
		if remaining <= 0 {
			return true, nil
		}
		infos, more, err := cluster.List(ctx, prefix, startAfter, remaining)
		if err != nil {
			return false, err
		}
		for _, info := range infos {
			refId, err := parseEvsHexId(strings.TrimPrefix(info.Key, prefix))
			if err != nil {
				// a key of the prefix that names no ref's head
				continue
			}
			full, err := self.listRefStatements(ctx, cluster, repoId, refId, 1, pageCount, reply)
			if err != nil || full {
				return full, err
			}
		}
		if !more || len(infos) == 0 {
			return false, nil
		}
		startAfter = infos[len(infos)-1].Key
	}
}

// refId's statements from version from to its head's, appended to reply until it holds pageCount: true once it stopped
// full with versions perhaps left. A head gone since the LIST lists nothing, as a freed object does.
func (self *EvsEngine) listRefStatements(
	ctx context.Context,
	cluster sidecar.BlobCluster,
	repoId sidecar.Id,
	refId sidecar.Id,
	from uint64,
	pageCount int,
	reply *protocol.EvsObjectsReply,
) (bool, error) {
	if pageCount <= len(reply.Objects) {
		return true, nil
	}
	stored, err := self.heads.ReadCluster(ctx, cluster, repoId, refId)
	if err != nil {
		return false, err
	}
	if stored.Absent() || !evsHeadExists(stored.Head) || stored.Version() < from {
		return false, nil
	}
	head := stored.Head
	window, err := EvsHeadWindow(head)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrEvsStatementMismatch, err)
	}
	windowFirst := EvsHeadWindowFirstVersion(head)
	for version := from; version <= head.GetVersion(); version += 1 {
		if pageCount <= len(reply.Objects) {
			return true, nil
		}
		var entry *sidecar.EvsWindowEntry
		if windowFirst <= version {
			if uint64(len(window)) <= version-windowFirst {
				return false, fmt.Errorf("%w: a window that lacks version %d", ErrEvsStatementMismatch, version)
			}
			entry = window[version-windowFirst]
		}
		statement, err := self.listedStatement(ctx, cluster, repoId, refId, version, entry)
		if err != nil {
			return false, err
		}
		key, err := sidecar.EvsMirrorStatementKey(refId, version).Name()
		if err != nil {
			return false, err
		}
		reply.Objects = append(reply.Objects, &protocol.EvsListedObject{
			Key:       key,
			ByteCount: uint64(len(statement.Bytes)),
			Sha256:    statement.Sha256[:],
		})
	}
	return false, nil
}

// refId's statement at version as the log route serves it (read_proof.go's readPushes.at): with the window's entry,
// from the record at the entry's place; with none, from the version's log page. Held to the entry's push id and hash,
// and kept no longer than the call, so a page holds one statement at a time.
func (self *EvsEngine) listedStatement(
	ctx context.Context,
	cluster sidecar.BlobCluster,
	repoId sidecar.Id,
	refId sidecar.Id,
	version uint64,
	entry *sidecar.EvsWindowEntry,
) (*sidecar.EvsStatement, error) {
	var statementBytes []byte
	if entry != nil {
		record, err := self.readRecordAt(ctx, cluster, repoId, refId, entry.Place)
		if err != nil {
			return nil, err
		}
		if record.PushId != entry.PushId || record.RepoId != repoId || record.RefId != refId {
			return nil, fmt.Errorf("%w: another push's record at version %d's place", ErrEvsStatementMismatch, version)
		}
		switch record.Type {
		case protocol.EvsBatchRecordType_EVS_BATCH_PUSH, protocol.EvsBatchRecordType_EVS_BATCH_RESEED, protocol.EvsBatchRecordType_EVS_BATCH_SEAL:
		default:
			return nil, fmt.Errorf("%w: a record of type %d at version %d's place", ErrEvsStatementMismatch, record.Type, version)
		}
		statementBytes, err = recordStatementBytes(record)
		if err != nil {
			return nil, err
		}
	} else {
		page, err := self.readLogPage(ctx, cluster, repoId, refId, EvsLogPageOf(version))
		if err != nil {
			return nil, err
		}
		var ok bool
		entry, statementBytes, ok = page.At(version)
		if !ok {
			return nil, fmt.Errorf("%w: log page %d lacks version %d", ErrEvsStatementMismatch, page.Page, version)
		}
	}
	statement, err := sidecar.ParseEvsStatementFormat2(statementBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEvsStatementMismatch, err)
	}
	if !entry.Names(sidecar.Id(statement.Push.GetPushId()), statement.Sha256) {
		return nil, fmt.Errorf("%w: a statement version %d's entry does not name", ErrEvsStatementMismatch, version)
	}
	return statement, nil
}

// The SHA-256 and size of key's bytes as served, streamed through buffer.
func hashBlobObject(ctx context.Context, cluster sidecar.BlobCluster, key string, buffer []byte) ([]byte, int64, error) {
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return nil, 0, err
	}
	defer object.Body.Close()
	hash := sha256.New()
	byteCount, err := io.CopyBuffer(hash, object.Body, buffer)
	if err != nil {
		return nil, 0, err
	}
	return hash.Sum(nil), byteCount, nil
}
