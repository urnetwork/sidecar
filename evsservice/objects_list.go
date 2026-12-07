// GET /evs/v1/repos/<id>/objects?after=<key> (§11.12's Migration, its list row; §11.13.1's verify row; storage-wire's
// EvsObjectsReply, QD-1558): the source's page of a repo's objects, by logical key in the sealed mirror layout's names
// (evs_mirror_layout.go), ascending, at most EvsSettings.ObjectListPageCount (1,000), each with its size and the
// SHA-256 of its bytes as served, which the migration engine compares across stores. Admin, on a placed repo in any
// state that still holds its objects: active, moving (the cut-over's last versions are listed too), and moved until
// its frees (shred.go), so a verify after the completion reads what is left; keying, arriving, deleted and past
// answer their refusal (a deleted repo moves deleted by the engine's own reads, never this list).
//
// The families listed, each a server object of its own whose logical key a store's layout does not change:
//
//	pmap/<ref>/<epoch>/<map>/<part>   pmap/<repo>/<ref>/<p>/<map>/<part>/_ on the repo's cluster
//	reseed/<ref>                      reseed/<repo>/<ref> on the repo's cluster
//	seg/<segment>                     seg/<repo>/<segment_id> on the segment cluster
//	slot/<slot>                       slot/<repo>/<slot_id> on the repo's cluster
//
// Incomplete (storage-plan-migration-object-list's other half): stmt/<ref>/<version> and rec/<push>/<part>, whose
// bytes live in log pages, batches, packs and parcels that evacuation moves (§11.13), are not listed: the list needs
// the read path's history walk (export_history.go's) under the plan's answer, which .stack holds and this track could
// not read. A verify comparing these pages compares the four families above alone.
//
// Each object is hashed as it streams, through one EvsSettings.ObjectStreamChunkByteCount buffer, inside §11.15's
// working set; a page is ordered by its logical keys, families in byte order, so ?after= names the last key served.

package evsservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The route's template.
const evsObjectsListRouteTemplate = "GET /evs/v1/repos/{repo_id}/objects"

// The design's bound on one page of a list route (§11.12's list and store rows).
const evsObjectListMaxCount = 1000

// One listed family: its logical name, the stored prefix a repo's keys sit under, and its cluster.
type evsListFamily struct {
	name     string
	segments bool
	// the stored key's suffix the logical key drops: pmap's "/_"
	suffix string
}

// The families in their logical keys' byte order.
var evsListFamilies = []evsListFamily{
	{name: "pmap", suffix: leafKeySuffix},
	{name: "reseed"},
	{name: "seg", segments: true},
	{name: "slot"},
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
	read, err := self.repos.Read(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return
	}
	switch read.Object.GetState() {
	case protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_MOVED:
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
		request.Unavailable(nil)
		return
	}
	request.Reply(reply)
}

// ?after='s family index and the rest of its logical key: an empty after starts at the first family. false for a key
// of no listed family.
func parseObjectsAfter(after string) (familyIndex int, rest string, ok bool) {
	if after == "" {
		return 0, "", true
	}
	name, rest, found := strings.Cut(after, "/")
	if !found || rest == "" {
		return 0, "", false
	}
	for i, family := range evsListFamilies {
		if family.name == name {
			return i, rest, true
		}
	}
	return 0, "", false
}

// One page from familyIndex on, after rest in that family.
func (self *EvsEngine) listRepoObjects(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, familyIndex int, afterRest string) (*protocol.EvsObjectsReply, error) {
	pageCount := min(self.settings.ObjectListPageCount, evsObjectListMaxCount)
	buffer := make([]byte, self.settings.ObjectStreamChunkByteCount)
	reply := &protocol.EvsObjectsReply{}
	for i := familyIndex; i < len(evsListFamilies); i += 1 {
		family := evsListFamilies[i]
		familyCluster := cluster
		if family.segments {
			segmentCluster, err := self.blobs.SegmentCluster()
			if err != nil {
				return nil, err
			}
			familyCluster = segmentCluster
		}
		startAfter := ""
		if i == familyIndex && afterRest != "" {
			startAfter = family.stored(repoId, afterRest)
		}
		for {
			remaining := pageCount - len(reply.Objects)
			if remaining <= 0 {
				// full: the next page starts after the last key served
				reply.After = reply.Objects[len(reply.Objects)-1].GetKey()
				return reply, nil
			}
			infos, more, err := familyCluster.List(ctx, family.storedPrefix(repoId), startAfter, remaining)
			if err != nil {
				return nil, err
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
					return nil, err
				}
				reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: logical, ByteCount: uint64(byteCount), Sha256: digest})
			}
			if !more || len(infos) == 0 {
				break
			}
			startAfter = infos[len(infos)-1].Key
		}
	}
	return reply, nil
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
