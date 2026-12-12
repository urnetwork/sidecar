// POST /gkm/repos/<id>/migrate?key=<key> (§11.12's Migration; owner decision 816; question
// storage-plan-gkm-migrate-route): a migration's copy of one of the repo's gkm objects into the destination, one
// object a call, its body the object's bytes as the source stores them, never re-signed or re-sealed. Admin, only
// while repo/ is arriving (the route's row, gkmRepoStateArriving), and create-once: an object the key already holds
// with the same bytes answers 200 as the first call did, one holding other bytes 409 with them, which the migration
// engine reports as a mismatch, the destination's copy untouched.
// A snapshot copy uses migration, stream_key and sha256, with the object's exact Content-Length. An older server refuses
// the missing key before reading the body. A streamed retry compares the stored hash without loading the object.
//
// The keys it takes, each the repo's own (§10.6's object families), so no call writes another repo's objects:
//
//	gkm/repo/<repo>/<seq>                       one of the repo's GroupForms
//	gkm/<group>/owner                           a group's owner marker, of a group one of the repo's forms names,
//	                                            whose body names this repo
//	gkm/<group>/<rest>                          any other object of such a group, once its marker names this repo
//	gkm/recovery/<member>/<group>/<rest>        a member's recovery wrap of such a group
//
// What the copy order is (forms, then each group's marker, then the rest) is the migration engine's
// (storage-migrate-engine); this route refuses 403 an object whose group the repo's forms and marker do not yet tie
// to it, so a call sent early is sent again. gkm stays keyless: every body is ciphertext or a signed object it
// already serves byte for byte (I-1).
//
// QD-1547 (storage-plan-gkm-migrate-route's answer, option 1) fixes the route, one object a call, create-once while
// the repo is arriving, and leaves the per-sidecar KeyPackages, ReaderKeys and welcomes to each device's upkeep, which
// re-publishes them, so no call takes them. It does not fix the body's shape: the object's raw bytes with its key in
// the query, which needs no protocol message, is this track's, kept as built at landing.

package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a migrate call's key names.
type gkmMigrateKey struct {
	// the positive sequence of a form of the repo, or zero for another object
	formSeq uint64
	// otherwise the group the object belongs to
	groupId sidecar.Id
	// the group's owner marker
	owner bool
}

// The key's place among the repo's objects, false for a key no migration of repoId writes.
func parseGkmMigrateKey(repoId sidecar.Id, key string) (*gkmMigrateKey, bool) {
	if key == "" || 1024 < len(key) || strings.Contains(key, "//") || strings.HasSuffix(key, "/") {
		return nil, false
	}
	for _, segment := range strings.Split(key, "/") {
		if segment == "." || segment == ".." {
			return nil, false
		}
	}
	if rest, ok := strings.CutPrefix(key, GkmFormPrefix(repoId)); ok {
		seq, ok := parseGkmKeyNumber(rest)
		return &gkmMigrateKey{formSeq: seq}, ok && 0 < seq
	}
	groupPart := ""
	switch {
	case strings.HasPrefix(key, gkmRecoveryKeyPrefix):
		// gkm/recovery/<member>/<group>/<rest>
		parts := strings.SplitN(strings.TrimPrefix(key, gkmRecoveryKeyPrefix), "/", 3)
		if len(parts) != 3 || parts[2] == "" {
			return nil, false
		}
		if _, err := parseGkmHexId(parts[0]); err != nil {
			return nil, false
		}
		groupPart = parts[1]
	case strings.HasPrefix(key, gkmFormKeyPrefix), strings.HasPrefix(key, gkmKeyPackageKeyPrefix),
		strings.HasPrefix(key, gkmReaderKeyKeyPrefix), strings.HasPrefix(key, gkmDelegationKeyKeyPrefix):
		// another repo's forms, and per-sidecar or network objects no repo's migration carries
		return nil, false
	case strings.HasPrefix(key, gkmKeyPrefix):
		// gkm/<group>/<rest>
		parts := strings.SplitN(strings.TrimPrefix(key, gkmKeyPrefix), "/", 2)
		if len(parts) != 2 || parts[1] == "" {
			return nil, false
		}
		groupPart = parts[0]
	default:
		return nil, false
	}
	groupId, err := parseGkmHexId(groupPart)
	if err != nil || groupId == (sidecar.Id{}) {
		return nil, false
	}
	return &gkmMigrateKey{groupId: groupId, owner: key == GkmGroupOwnerKey(groupId)}, true
}

// See the file header.
func (self *GkmEngine) serveMigrate(request *GkmRequest) {
	query := request.Http.URL.Query()
	key := query.Get("key")
	streamed := query.Has("stream_key")
	var digest []byte
	var migrationId sidecar.Id
	if streamed {
		var err, idErr error
		digest, err = hex.DecodeString(query.Get("sha256"))
		migrationId, idErr = parseGkmHexId(query.Get("migration"))
		byteCount := request.Http.ContentLength
		if query.Has("key") || idErr != nil || migrationId == (sidecar.Id{}) ||
			err != nil || len(digest) != sha256.Size || byteCount < 0 ||
			min(self.settings.ObjectMaxByteCount, self.settings.RequestBodyMaxByteCount) < byteCount {
			request.BadRequest()
			return
		}
		key = query.Get("stream_key")
	}
	named, ok := parseGkmMigrateKey(request.RepoId, key)
	if !ok {
		request.BadRequest()
		return
	}
	repo, err := self.repos.readFresh(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	if !gkmMigrationOpen(repo) {
		request.Forbidden()
		return
	}
	whole := repo.GetState() == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING
	if streamed && !bytes.Equal(repo.GetMigrationId(), migrationId.Bytes()) {
		request.Forbidden()
		return
	}
	if whole && (!streamed || named.formSeq > sidecar.GkmWholeFormsCount(repo.GetMigrationGroupForms())) {
		request.Forbidden()
		return
	}
	if streamed && named.formSeq == 0 && !named.owner {
		self.serveMigrateStream(request, repo, named, key, digest)
		return
	}
	bodyLimit := self.settings.RequestBodyMaxByteCount
	if streamed {
		bodyLimit = min(bodyLimit, self.settings.StatementMaxByteCount, request.Http.ContentLength)
	}
	body, ok := request.ReadBody(bodyLimit)
	if !ok {
		return
	}
	if len(body) == 0 {
		request.BadRequest()
		return
	}
	if streamed {
		bodySha := sha256.Sum256(body)
		if int64(len(body)) != request.Http.ContentLength || !bytes.Equal(digest, bodySha[:]) {
			request.BadRequest()
			return
		}
		if named.formSeq != 0 {
			if _, err := parseGkmForm(request.RepoId, named.formSeq, body); err != nil {
				request.BadRequest()
				return
			}
		}
	}
	if named.formSeq == 0 && !self.migrateGroupTied(request, named, body, streamed) {
		return
	}
	// the write's own recheck of repo/, as every gkm write's (§10.6's checks row)
	if !self.recheckGkmMigrateArrival(request, repo) {
		return
	}
	writeCtx, ok := request.SpendWrites(request.Cluster, "", self.settings.Prices.create(len(body)))
	if !ok {
		return
	}
	winner, err := createGkmObject(writeCtx, request.Cluster, key, body, int64(len(body)))
	switch {
	case err != nil:
		self.answerStoreError(request, err)
	case winner != nil:
		// create-once: other bytes stand there, which the migration's verify reports
		request.Conflict(winner)
	default:
		if named.formSeq != 0 {
			self.forms.forget(request.RepoId)
		}
		request.Reply(nil)
	}
}

// Whether this repo admits raw migration writes.
func gkmMigrationOpen(repo *protocol.EvsRepoObject) bool {
	state := repo.GetState()
	return state == protocol.EvsRepoState_EVS_REPO_ARRIVING ||
		state == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING && sidecar.EvsRepoWholeSourceBound(repo)
}

// The fresh final check keeps in-flight writes bound to the arrival that admitted them.
func (self *GkmEngine) recheckGkmMigrateArrival(request *GkmRequest, admitted *protocol.EvsRepoObject) bool {
	repo, err := self.repos.readFresh(request.Ctx, request.Cluster, request.RepoId)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if !gkmMigrationOpen(repo) || repo.GetState() != admitted.GetState() ||
		!bytes.Equal(repo.GetMigrationId(), admitted.GetMigrationId()) {
		request.Forbidden()
		return false
	}
	return true
}

// Streams a repo's large GKM object into its existing group and checks an existing object without buffering it.
func (self *GkmEngine) serveMigrateStream(request *GkmRequest, repo *protocol.EvsRepoObject, named *gkmMigrateKey, key string, digest []byte) {
	if !self.migrateGroupTied(request, named, nil, true) || !self.recheckGkmMigrateArrival(request, repo) {
		return
	}
	byteCount := request.Http.ContentLength
	writeCtx, ok := request.SpendWrites(request.Cluster, "", self.settings.Prices.create(int(byteCount)))
	if !ok {
		return
	}
	body := io.LimitReader(request.Http.Body, byteCount+1)
	_, err := request.Cluster.PutStream(writeCtx, key, body, byteCount, digest)
	var unknown *sidecar.BlobUnknownError
	switch {
	case err == nil:
		request.requestByteCount += byteCount
		request.Reply(nil)
		return
	case errors.Is(err, sidecar.ErrBlobChecksum):
		request.BadRequest()
		return
	case !errors.Is(err, sidecar.ErrBlobPrecondition) && !errors.As(err, &unknown):
		self.answerStoreError(request, err)
		return
	}
	held, err := request.Cluster.Get(request.Ctx, key)
	if err != nil {
		request.Unavailable()
		return
	}
	defer held.Body.Close()
	if held.ByteCount != byteCount {
		request.Conflict(nil)
		return
	}
	hash := sha256.New()
	read, err := io.Copy(hash, io.LimitReader(held.Body, byteCount+1))
	switch {
	case err != nil:
		request.Unavailable()
	case read != byteCount || !bytes.Equal(hash.Sum(nil), digest):
		request.Conflict(nil)
	default:
		request.Reply(nil)
	}
}

// Whether the object's group is the repo's: one of its forms names the group, and the group's owner marker names the
// repo, the marker's own call by its body. false once it has answered: 403 for a group not yet tied, 400 for a
// marker that does not parse.
func (self *GkmEngine) migrateGroupTied(request *GkmRequest, named *gkmMigrateKey, body []byte, streamed bool) bool {
	form, err := readGkmFormForGroup(request.Ctx, request.Cluster, request.RepoId, named.groupId, self.settings)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if form == nil {
		request.Forbidden()
		return false
	}
	if named.owner {
		owner := &protocol.GkmGroupOwner{}
		if err := proto.Unmarshal(body, owner); err != nil {
			request.BadRequest()
			return false
		}
		ownerRepoId, err := sidecar.IdFromBytes(owner.GetRepoId())
		if err != nil || ownerRepoId != request.RepoId ||
			streamed && !bytes.Equal(owner.GetNetworkId(), sidecar.Id(request.Principal.NetworkId).Bytes()) {
			request.Forbidden()
			return false
		}
		return true
	}
	// A prior arrival can have warmed the process cache before a shred removed its marker.
	owner, err := readGkmGroupOwner(request.Ctx, request.Cluster, named.groupId, self.settings.ObjectMaxByteCount)
	if err != nil {
		self.answerStoreError(request, err)
		return false
	}
	if owner == nil || owner.repoId != request.RepoId || streamed && !bytes.Equal(owner.networkId, sidecar.Id(request.Principal.NetworkId).Bytes()) {
		request.Forbidden()
		return false
	}
	return true
}
