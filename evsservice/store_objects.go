// The store routes a device whose store another holds exports it by (§11.12's Migration, its store row; §11.13.1's
// export; storage-wire's EvsStoreObjectsReply):
//
//	GET /evs/v1/store/objects?after=<key>   a page of the store's objects by key as stored, ascending, at most
//	                                        EvsSettings.ObjectListPageCount (1,000), each with its size and SHA-256
//	GET /evs/v1/store/object/<key>          one object's bytes as stored
//
// On a local store only (EvsSettings.LocalStoreRoutes, which a holder's storage service sets): the hosted store answers
// both 404 NOT_FOUND, as routes it does not take. Each is for an Owner's consented device alone, which
// EvsEngineDeps.StoreReader decides from the store's own config log (NewStoreReader); with none supplied, both answer
// 403 SCOPE, failing closed. The store's bytes are ciphertext and sealed names as their writers made them, so the routes
// hand over nothing a holder could read (I-1).
//
// With ?snapshot=, both answer from one snapshot of the store, which an export needs (store_snapshot.go); without it,
// from the store as it changes.
//
// A local store's clusters are one directory (§11.13.1's layout row); where the first and segment clusters differ
// both are listed, merged by key. Hashes and bodies stream through one EvsSettings.ObjectStreamChunkByteCount buffer.

package evsservice

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The routes' templates and the path value a key rides in.
const (
	evsStoreObjectsRouteTemplate = "GET /evs/v1/store/objects"
	evsStoreObjectRouteTemplate  = "GET /evs/v1/store/object/{key...}"
	evsStoreObjectKeyPathValue   = "key"
)

// The store routes.
func (self *EvsEngine) storeObjectRoutes() []*EvsRoute {
	return []*EvsRoute{
		{Method: http.MethodGet, Pattern: evsRoutePrefix + "store/objects", Name: evsStoreObjectsRouteTemplate, Serve: self.serveStoreObjects},
		{Method: http.MethodGet, Pattern: evsRoutePrefix + "store/object/{" + evsStoreObjectKeyPathValue + "...}", Name: evsStoreObjectRouteTemplate, Serve: self.serveStoreObject},
	}
}

// EvsEngineDeps.StoreReader over a store's own verified state, source's of networkId (the store's gate cache): an
// Owner's consented device alone (sidecar.ConfigState.OwnersConsentedDevice), and nobody while no state is loaded.
func NewStoreReader(source sidecar.AclContractStateSource, networkId sidecar.Id, clock sidecar.Clock) func(principal *sidecar.Principal) EvsAuthAnswer {
	return func(principal *sidecar.Principal) EvsAuthAnswer {
		if principal == nil || principal.SidecarId == nil || sidecar.Id(principal.NetworkId) != networkId {
			return EvsAuthDenied
		}
		snapshot := sidecar.RequestAclGateSnapshot(source, networkId)
		if snapshot == nil || snapshot.Config == nil {
			return EvsAuthUnknown
		}
		if !snapshot.Config.OwnersConsentedDevice(sidecar.Id(*principal.SidecarId), clock.Now()) {
			return EvsAuthDenied
		}
		return EvsAuthAllowed
	}
}

// The store's clusters, each once.
func (self *EvsEngine) storeClusters() ([]sidecar.BlobCluster, error) {
	first, err := self.blobs.FirstCluster()
	if err != nil {
		return nil, err
	}
	segments, err := self.blobs.SegmentCluster()
	if err != nil {
		return nil, err
	}
	if segments.ClusterId() == first.ClusterId() {
		return []sidecar.BlobCluster{first}, nil
	}
	return []sidecar.BlobCluster{first, segments}, nil
}

// Both routes' gate: a local store's, for an Owner's consented device. false once it has answered.
func (self *EvsEngine) storeReaderAdmits(request *EvsRequest) bool {
	if !self.settings.LocalStoreRoutes {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return false
	}
	if self.deps.StoreReader == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
		return false
	}
	switch self.deps.StoreReader(request.Principal) {
	case EvsAuthAllowed:
		return true
	case EvsAuthDenied:
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	default:
		request.Unavailable(nil)
	}
	return false
}

// A stored key a route may name: non-empty, at most maxByteCount (EvsSettings.StoreObjectKeyMaxByteCount, the backends'
// key rule), no empty, dot or dot-dot segment and no leading slash.
func evsStoreObjectKeyValid(key string, maxByteCount int) bool {
	if key == "" || maxByteCount < len(key) {
		return false
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// GET /evs/v1/store/objects: see the file header.
func (self *EvsEngine) serveStoreObjects(request *EvsRequest) {
	if !self.storeReaderAdmits(request) {
		return
	}
	after := request.Http.URL.Query().Get("after")
	if after != "" && !evsStoreObjectKeyValid(after, self.settings.StoreObjectKeyMaxByteCount) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if self.serveStoreSnapshotObjects(request, after) {
		return
	}
	clusters, err := self.storeClusters()
	if err != nil {
		request.Unavailable(nil)
		return
	}
	reply, err := self.listStoreObjects(request.Ctx, clusters, after)
	if err != nil {
		request.Unavailable(nil)
		return
	}
	request.Reply(reply)
}

// One page of the store's keys after after, merged across clusters by key.
func (self *EvsEngine) listStoreObjects(ctx context.Context, clusters []sidecar.BlobCluster, after string) (*protocol.EvsStoreObjectsReply, error) {
	pageCount := min(self.settings.ObjectListPageCount, self.settings.ObjectListMaxCount)
	type listed struct {
		info    *sidecar.BlobInfo
		cluster sidecar.BlobCluster
	}
	candidates := []listed{}
	more := false
	for _, cluster := range clusters {
		infos, clusterMore, err := listExportableStoreObjects(ctx, cluster, after, pageCount)
		if err != nil {
			return nil, err
		}
		more = more || clusterMore
		for _, info := range infos {
			candidates = append(candidates, listed{info: info, cluster: cluster})
		}
	}
	slices.SortFunc(candidates, func(a listed, b listed) int { return strings.Compare(a.info.Key, b.info.Key) })
	if pageCount < len(candidates) {
		candidates = candidates[:pageCount]
		more = true
	}
	buffer := make([]byte, self.settings.ObjectStreamChunkByteCount)
	reply := &protocol.EvsStoreObjectsReply{}
	hashedByteCount := int64(0)
	for i, candidate := range candidates {
		if self.settings.ObjectListHashByteCount <= hashedByteCount {
			candidates, more = candidates[:i], true
			break
		}
		digest, byteCount, err := hashBlobObject(ctx, candidate.cluster, candidate.info.Key, buffer)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: candidate.info.Key, ByteCount: uint64(byteCount), Sha256: digest})
		hashedByteCount += byteCount
	}
	if more && 0 < len(candidates) {
		reply.After = candidates[len(candidates)-1].info.Key
	}
	return reply, nil
}

// A continuation advances over private migration staging internally. Only exported keys may become page cursors.
func listExportableStoreObjects(ctx context.Context, cluster sidecar.BlobCluster, after string, count int) ([]*sidecar.BlobInfo, bool, error) {
	visible := []*sidecar.BlobInfo{}
	for len(visible) < count {
		infos, more, err := cluster.List(ctx, "", after, count-len(visible))
		if err != nil {
			return nil, false, err
		}
		for _, info := range infos {
			if info.Key <= after {
				return nil, false, ErrEvsRepoBusy
			}
			after = info.Key
			if sidecar.EvsStoreObjectExportable(info.Key) {
				visible = append(visible, info)
			}
		}
		if !more || len(infos) == 0 {
			return visible, false, nil
		}
	}
	return visible, true, nil
}

// GET /evs/v1/store/object/<key>: see the file header.
func (self *EvsEngine) serveStoreObject(request *EvsRequest) {
	if !self.storeReaderAdmits(request) {
		return
	}
	key := request.Http.PathValue(evsStoreObjectKeyPathValue)
	if !sidecar.EvsStoreObjectExportable(key) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		return
	}
	if !evsStoreObjectKeyValid(key, self.settings.StoreObjectKeyMaxByteCount) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if self.serveStoreSnapshotObject(request, key) {
		return
	}
	clusters, err := self.storeClusters()
	if err != nil {
		request.Unavailable(nil)
		return
	}
	for _, cluster := range clusters {
		object, err := cluster.Get(request.Ctx, key)
		switch {
		case errors.Is(err, sidecar.ErrBlobNotFound):
			continue
		case err != nil:
			request.Unavailable(nil)
			return
		}
		defer object.Body.Close()
		request.ReplyStream(object.ByteCount, object.Body, make([]byte, self.settings.ObjectStreamChunkByteCount))
		return
	}
	request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}
