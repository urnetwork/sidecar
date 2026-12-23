// GET /gkm/repos/<id>/migrate?migration=<id> (§11.12's Migration; §11.13.1's copy row; D-EVS-80; owner decision 816):
// the source's side of a whole move's key copy, for a source the mover does not hold, the hosted store of a downgrade.
// The destination's side is migrate.go's POST. Admin on the repo, only while repo/ is moving under the migration named,
// read past the cache, and with rev/ read, since an admin's token otherwise shows it no other reader's wrap. A write
// admitted under the cached active state may land until MigrateSourceSettleTimeout after the cut, so until then the
// route answers 503 with the time left: what it serves no longer changes.
//
//	(neither)          the stopped repo as the mover holds it to: its id, state, migration and moved GKM floor, an
//	                   EvsRepoObject of those fields alone
//	prefix=, after=    a page of the objects under one of the repo's own prefixes, ascending, each with its size and the
//	                   SHA-256 of its bytes: the repo's forms (gkm/repo/<repo>/), a group's objects (gkm/<group>/) or a
//	                   member's recovery wraps of a group (gkm/recovery/<member>/<group>/). A page holds no key another
//	                   repo's migration carries, and its after names the next page, empty on the last
//	key=               one such object's bytes as stored
//
// A group is the repo's as POST has it: one of the repo's forms names it and its owner marker names the repo. Every
// body is ciphertext or a signed object, so gkm stays keyless (I-1), and it is what the store's own export gives the
// device that holds a store. No KeyPackage, ReaderKey or Welcome is served (QD-1547).

package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The group a listing's prefix names, the zero id for the repo's forms; false for any other prefix.
func parseGkmMigratePrefix(repoId sidecar.Id, prefix string) (sidecar.Id, bool) {
	if prefix == GkmFormPrefix(repoId) {
		return sidecar.Id{}, true
	}
	if !strings.HasSuffix(prefix, "/") {
		return sidecar.Id{}, false
	}
	// a key under the prefix, which parses as an object's of the group where the prefix is a whole one of its own
	named, ok := parseGkmMigrateKey(repoId, prefix+"0")
	if !ok || named.formSeq != 0 {
		return sidecar.Id{}, false
	}
	group := GkmGroupPrefix(named.groupId)
	if prefix == group {
		return named.groupId, true
	}
	member, ok := strings.CutPrefix(prefix, gkmRecoveryKeyPrefix)
	if !ok || strings.Count(member, "/") != 2 {
		return sidecar.Id{}, false
	}
	return named.groupId, true
}

// See the file header.
func (self *GkmEngine) serveMigrateSource(request *GkmRequest) {
	// URL.Query can drop a malformed field and answer another question than the one asked
	query, err := url.ParseQuery(request.Http.URL.RawQuery)
	if err != nil {
		request.BadRequest()
		return
	}
	for _, values := range query {
		if len(values) != 1 {
			request.BadRequest()
			return
		}
	}
	migrationId, err := parseGkmHexId(query.Get("migration"))
	if err != nil || migrationId == (sidecar.Id{}) || query.Has("key") && query.Has("prefix") || query.Has("after") && !query.Has("prefix") {
		request.BadRequest()
		return
	}
	if !request.checkRevocation() {
		return
	}
	repo, err := self.repos.readFresh(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || !bytes.Equal(repo.GetMigrationId(), migrationId.Bytes()) {
		request.Forbidden()
		return
	}
	if settled := time.UnixMilli(repo.GetStateMs()).Add(self.settings.MigrateSourceSettleTimeout); request.Now().Before(settled) {
		request.retryAfter = settled.Sub(request.Now())
		request.Unavailable()
		return
	}
	switch {
	case query.Has("key"):
		self.serveMigrateSourceObject(request, query.Get("key"))
	case query.Has("prefix"):
		self.serveMigrateSourcePage(request, query.Get("prefix"), query.Get("after"))
	default:
		request.Reply(&protocol.EvsRepoObject{
			Format: repo.GetFormat(), RepoId: request.RepoId.Bytes(), State: repo.GetState(),
			MigrationId: repo.GetMigrationId(), MovedGkmFloor: repo.GetMovedGkmFloor(),
		})
	}
}

// One object's bytes, 404 for none.
func (self *GkmEngine) serveMigrateSourceObject(request *GkmRequest, key string) {
	named, ok := parseGkmMigrateKey(request.RepoId, key)
	if !ok {
		request.BadRequest()
		return
	}
	if named.formSeq == 0 && !self.migrateSourceTied(request, named.groupId) {
		return
	}
	body, _, err := readGkmObject(request.Ctx, request.Cluster, key, self.settings.ObjectMaxByteCount)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		request.NotFound()
	case err != nil:
		self.answerStoreError(request, err)
	default:
		request.ReplyBytes(http.StatusOK, body)
	}
}

// One page under prefix, each object hashed as stored.
func (self *GkmEngine) serveMigrateSourcePage(request *GkmRequest, prefix string, after string) {
	groupId, ok := parseGkmMigratePrefix(request.RepoId, prefix)
	if !ok || after != "" && !strings.HasPrefix(after, prefix) {
		request.BadRequest()
		return
	}
	if groupId != (sidecar.Id{}) && !self.migrateSourceTied(request, groupId) {
		return
	}
	count := self.settings.MigratePageCount
	infos, err := listGkmKeysAfter(request.Ctx, request.Cluster, prefix, after, min(count+1, self.settings.ListPageCount), count+1, true)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	reply := &protocol.EvsObjectsReply{}
	if count < len(infos) {
		infos = infos[:count]
		reply.After = infos[count-1].Key
	}
	for _, info := range infos {
		if _, ok := parseGkmMigrateKey(request.RepoId, info.Key); !ok {
			// a key out of form, which gkm never writes: the copy would leave it behind unsaid
			self.answerStoreError(request, errGkmStoreFault)
			return
		}
		body, _, err := readGkmObject(request.Ctx, request.Cluster, info.Key, self.settings.ObjectMaxByteCount)
		if err != nil {
			self.answerStoreError(request, err)
			return
		}
		digest := sha256.Sum256(body)
		reply.Objects = append(reply.Objects, &protocol.EvsListedObject{Key: info.Key, ByteCount: uint64(len(body)), Sha256: digest[:]})
	}
	request.Reply(reply)
}

// Whether groupId is the repo's, by a form and by the group's own marker. false once it has answered.
func (self *GkmEngine) migrateSourceTied(request *GkmRequest, groupId sidecar.Id) bool {
	return self.migrateGroupTied(request, &gkmMigrateKey{groupId: groupId}, nil, true)
}
