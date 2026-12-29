package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An arrival's path maps and prior witnesses are staged here. A map's ready record names the exact source
// statement that committed its hash. Ordinary reads and exports never use or list these staging objects.
const migrationPathMapPrefix = sidecar.EvsMigrationPathMapKeyPrefix

var errMigrationPathMapInvalid = errors.New("evs: migration path map does not match its signed commitment")

func migrationPathMapRoot(repoId sidecar.Id, arrival *protocol.EvsRepoObject) string {
	return migrationPathMapPrefix + sidecar.EvsKeyId(repoId) + "/" + hex.EncodeToString(arrival.GetMigrationId()) + "/"
}

func migrationPathMapSuffix(statement *sidecar.EvsStatement, stage sidecar.Id) string {
	return hex.EncodeToString(statement.Push.GetRefId()) + "/" + hex.EncodeToString(statement.Sha256[:]) + "/" + sidecar.EvsKeyId(stage)
}

func migrationPathMapPartKey(root string, statement *sidecar.EvsStatement, stage sidecar.Id, part uint32) string {
	return root + "parts/" + migrationPathMapSuffix(statement, stage) + "/" + strconv.FormatUint(uint64(part), 10)
}

func migrationPathMapStage(query url.Values) (sidecar.Id, bool) {
	if values := query["map_stage"]; len(values) == 1 {
		stage, err := parseEvsHexId(values[0])
		return stage, err == nil && stage != (sidecar.Id{})
	}
	return sidecar.Id{}, false
}

func parseMigrationPathEpoch(raw []byte, repoId sidecar.Id) (*sidecar.EvsStatement, error) {
	statement, err := sidecar.ParseEvsStatementFormat2(raw)
	if err != nil {
		return nil, err
	}
	push := statement.Push
	if !bytes.Equal(push.GetRepoId(), repoId.Bytes()) || push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 ||
		len(push.GetPathMapSha256()) != sha256.Size {
		return nil, errMigrationPathMapInvalid
	}
	return statement, nil
}

// The typed raw-body variant of POST .../migrate. The existing route guard supplies repo-admin, revocation,
// placement and a sure clock. This variant additionally requires the exact open arrival and its migration ID.
func (self *EvsEngine) stageMigrationPathMapPart(request *EvsRequest) {
	query := request.Http.URL.Query()
	stage, ok := migrationPathMapStage(query)
	part, partErr := strconv.ParseUint(query.Get("map_part"), 10, 32)
	checksum, checksumErr := hex.DecodeString(query.Get("part_sha256"))
	format := sidecar.DefaultEvsFormatSettings()
	limit := min(int64(format.PathMapMaxByteCount), self.settings.RequestBodyMaxByteCount)
	byteCount := request.Http.ContentLength
	encoded := query.Get("statement")
	if !ok || partErr != nil || len(query["map_part"]) != 1 || part == 0 || uint64(format.PathMapMaxPartCount) < part ||
		checksumErr != nil || len(query["part_sha256"]) != 1 || len(checksum) != sha256.Size ||
		len(query["statement"]) != 1 || len(encoded) > base64.RawURLEncoding.EncodedLen(format.StatementMaxByteCount) ||
		byteCount <= 0 || limit < byteCount {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	statement, err := parseMigrationPathEpoch(raw, request.RepoId)
	if err != nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	arrival := self.migrateArriving(request)
	if arrival == nil {
		return
	}
	migrationId, err := sidecar.IdFromBytes(arrival.GetMigrationId())
	if err != nil || len(query["migration"]) != 1 || query.Get("migration") != sidecar.EvsKeyId(migrationId) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		return
	}
	if !sidecar.EvsRepoOpenArrival(arrival) {
		request.RefuseRepo(repoStateRefusal(arrival))
		return
	}
	request.Note("migrate_map_part")
	request.NoteRefIds(sidecar.Id(statement.Push.GetRefId()))
	if self.deps.GateViews == nil || self.deps.Uploads == nil || self.deps.Uploads.Quota == nil {
		request.Unavailable(nil)
		return
	}
	view, answer := self.deps.GateViews.View(networkIdOf(request.Principal))
	if answer != EvsAuthAllowed || view == nil {
		request.Unavailable(nil)
		return
	}
	witness, version, ok := self.priorMigrationReplay(request, view, arrival, sidecar.Id(statement.Push.GetRefId()))
	if !ok {
		return
	}
	pin, refusal := (&reseedAttempt{arrival: arrival, priorWitness: witness, priorVersion: version}).pin(view, statement.Push)
	if refusal == nil {
		refusal = checkReseedSignature(&PushView{RepoId: request.RepoId, Statement: statement}, pin)
	}
	if refusal != nil {
		reply := refusal.Reply(sidecar.Id(statement.Push.GetPushId()))
		if reply.GetCode() == protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE {
			request.Unavailable(reply)
		} else {
			request.Refuse(reply)
		}
		return
	}
	facts, answer := self.deps.AuthState.Repo(request.Principal, request.RepoId)
	if answer != EvsAuthAllowed || facts == nil {
		request.Unavailable(nil)
		return
	}
	deps := self.deps.Uploads
	if refusal := deps.Quota.CheckUpload(connect.Id(networkIdOf(request.Principal)), false, QuotaMailRepo(facts.Kind, facts.Inbox)); refusal != nil {
		request.Refuse(evsQuotaRefusalReply(refusal))
		return
	}
	if deps.ClusterLimit.Full(request.Cluster.ClusterId()) {
		request.Refuse(deps.ClusterLimit.UploadRefusal())
		return
	}
	grant, ok := self.admitOne(request, WriteOperationCreate, byteCount)
	if !ok {
		return
	}
	defer grant.Close()
	// The path is private even if the arrival closes after this check and an in-flight body reaches the cluster.
	held, err := self.repos.ReadFresh(request.Ctx, request.Cluster, request.RepoId)
	if !self.answerTransition(request, err) {
		return
	}
	if !sameOpenArrival(held.Object, arrival) {
		request.RefuseRepo(repoStateRefusal(held.Object))
		return
	}
	if arrival.GetState() == protocol.EvsRepoState_EVS_REPO_ARRIVING {
		closed, err := migrationPathMapClosed(request.Ctx, request.Cluster, request.RepoId, arrival)
		if err != nil {
			request.Unavailable(nil)
			return
		}
		if closed {
			request.RefuseRepo(repoStateRefusal(arrival))
			return
		}
	}
	key := migrationPathMapPartKey(migrationPathMapRoot(request.RepoId, arrival), statement, stage, uint32(part))
	err = putMigrationPathMapStream(grant.Context(), request.Cluster, key, io.LimitReader(request.Http.Body, byteCount+1), byteCount, [sha256.Size]byte(checksum))
	switch {
	case err == nil:
		request.Reply(nil)
	case errors.Is(err, sidecar.ErrBlobChecksum):
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	case errors.Is(err, sidecar.ErrBlobImmutableMismatch):
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_MAP_SOURCE)
	default:
		request.Unavailable(nil)
	}
}

// A 412, including a retry after a lost answer, succeeds only if the stored immutable bytes have the same
// length and digest. A failed body never stands under its staging key.
func putMigrationPathMapStream(ctx context.Context, cluster sidecar.BlobCluster, key string, body io.Reader, byteCount int64, digest [sha256.Size]byte) error {
	_, err := cluster.PutStream(ctx, key, body, byteCount, digest[:])
	var unknown *sidecar.BlobUnknownError
	if !errors.Is(err, sidecar.ErrBlobPrecondition) && !errors.As(err, &unknown) {
		return err
	}
	object, readErr := cluster.Get(ctx, key)
	if readErr != nil {
		return readErr
	}
	defer object.Body.Close()
	hasher := sha256.New()
	count, readErr := io.Copy(hasher, io.LimitReader(object.Body, byteCount+1))
	if readErr != nil {
		return readErr
	}
	if count != byteCount || !bytes.Equal(hasher.Sum(nil), digest[:]) {
		return sidecar.ErrBlobImmutableMismatch
	}
	return nil
}

type verifiedMigrationPathMap struct {
	statement *sidecar.EvsStatement
	root      string
	stage     sidecar.Id
	parts     []verifiedMigrationPathMapPart
}

type verifiedMigrationPathMapPart struct {
	byteCount  int64
	digest     [sha256.Size]byte
	transcript [sha256.Size]byte
}

// Checks the complete map before publishing any part. An arrival can receive the parts in any order, but the
// numbers, source head, increasing token order and SHA-256 must agree with the original signed PATH_EPOCH. Each part is
// read from a spool of its own in spools (pathMapReadScratch).
func readMigrationPathMap(ctx context.Context, spools spoolPlace, cluster sidecar.BlobCluster, root string, statement *sidecar.EvsStatement, stage sidecar.Id, view sidecar.GkmAuthView, moved bool) (*verifiedMigrationPathMap, error) {
	push := statement.Push
	result := &verifiedMigrationPathMap{statement: statement, root: root, stage: stage}
	hasher := sidecar.NewEvsPathMapHasher()
	var previous sidecar.EvsTokenPath
	ordered := false
	partCount := uint32(1)
	for number := uint32(1); number <= partCount; number++ {
		key := migrationPathMapPartKey(root, statement, stage, number)
		part, claimed, err := readMigrationPathMapPart(ctx, spools, cluster, key, hasher, view, push, moved, partCount, func(move *sidecar.EvsScannedPathMove) error {
			if ordered && move.Path.Compare(previous) <= 0 {
				return errMigrationPathMapInvalid
			}
			previous, ordered = move.Path, true
			return nil
		})
		if errors.Is(err, sidecar.ErrEvsPushInvalid) || errors.Is(err, sidecar.ErrEvsTokenInvalid) {
			return nil, errMigrationPathMapInvalid
		}
		if err != nil {
			return nil, err
		}
		if number == 1 {
			partCount = part.GetParts()
			// Walk checked the format's part limit. Keep fixed-size proofs, deriving keys on demand.
			result.parts = make([]verifiedMigrationPathMapPart, 0, partCount)
		}
		result.parts = append(result.parts, claimed)
	}
	return result, nil
}

func readMigrationPathMapPart(ctx context.Context, spools spoolPlace, cluster sidecar.BlobCluster, key string, hasher *sidecar.EvsPathMapHasher, view sidecar.GkmAuthView, push *protocol.EvsPush, moved bool, partCount uint32, next func(*sidecar.EvsScannedPathMove) error) (*protocol.EvsPathMap, verifiedMigrationPathMapPart, error) {
	var claimed verifiedMigrationPathMapPart
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return nil, claimed, err
	}
	scratch, digest, err := spoolPathMapPart(spools, object, hasher)
	object.Body.Close()
	if err != nil {
		return nil, claimed, err
	}
	defer scratch.close()
	scan, err := sidecar.ScanEvsPathMapEnvelope(scratch)
	if err != nil {
		return nil, claimed, err
	}
	// Refuse bad framing, moves, ordering, source or final commitment before allocating a
	// known mapper's contiguous signature input. The visitor only tracks ordering locally.
	part, err := scan.Walk(next)
	if err != nil {
		return nil, claimed, err
	}
	number := uint32(hasher.PartCount())
	if part.GetPart() != number || (number != 1 && part.GetParts() != partCount) ||
		part.GetPathEpoch() != push.GetPathEpoch() || !bytes.Equal(part.GetRepoId(), push.GetRepoId()) ||
		!bytes.Equal(part.GetRefId(), push.GetRefId()) || part.GetSourceVersion() != push.GetMapSourceVersion() ||
		!bytes.Equal(part.GetSourceChain(), push.GetMapSourceChain()) ||
		(number == part.GetParts() && !bytes.Equal(hasher.Sum(), push.GetPathMapSha256())) {
		return nil, claimed, errMigrationPathMapInvalid
	}
	transcript, err := verifyMigrationPathMapSigner(scan, view, push, moved)
	if err != nil {
		return nil, claimed, err
	}
	return part, verifiedMigrationPathMapPart{byteCount: scratch.Size(), digest: digest, transcript: transcript}, nil
}

func verifyMigrationPathMapSigner(scan *sidecar.EvsScannedPathMap, view sidecar.GkmAuthView, push *protocol.EvsPush, moved bool) ([sha256.Size]byte, error) {
	signerId, err := scan.IdentitySigner()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	identityKey := view.IdentityKey(signerId)
	if !moved {
		// A retained historical mapper key is sufficient. Across a different log, only an EvsMoved that
		// authorizes the hidden replay can vouch for an unknown source identity.
		atPin, err := view.At(push.GetAuth())
		switch {
		case err == nil && atPin != nil:
			identityKey = atPin.IdentityKey(signerId)
		case errors.Is(err, sidecar.ErrGkmAuthNotRetained):
			identityKey, err = sidecar.EvsUnjudgedSignerKey(view, signerId, push.GetAuth())
		default:
			return [sha256.Size]byte{}, errMigrationPathMapInvalid
		}
		if err != nil || len(identityKey) == 0 {
			return [sha256.Size]byte{}, errMigrationPathMapInvalid
		}
	}
	if len(identityKey) == 0 {
		return scan.SignedDigest()
	}
	return scan.VerifyIdentity(identityKey)
}

// Prepares the map before step 4, outside the head CAS's read window. A missing or invalid map stops the replay
// without recording a refusal against the original signed push, which can be sent again when its map is whole.
func (self *EvsEngine) prepareMigrationPathMap(attempt *pushAttempt, stage sidecar.Id, view sidecar.GkmAuthView) bool {
	request, reseed := attempt.request, attempt.reseed
	if stage == (sidecar.Id{}) {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS)
		return false
	}
	root := migrationPathMapRoot(attempt.repoId, reseed.arrival)
	moved := reseed.movedAuthorization()
	checked, err := readMigrationPathMap(request.Ctx, hostSpoolPlace(self.host), attempt.cluster, root, attempt.statement, stage, view, moved)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound), errors.Is(err, errMigrationPathMapInvalid):
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS)
		return false
	case err != nil:
		request.Unavailable(nil)
		return false
	}
	// Before any head CAS, save enough to recover a committed map if promotion or the reply is interrupted.
	// Both activation fences verify that these candidates committed before using any of them.
	if err := self.recordMigrationMapTranscripts(request, attempt.cluster, checked); err != nil {
		return migrationPathMapWriteFailed(request, err)
	}
	key := root + "ready/" + migrationPathMapSuffix(attempt.statement, stage)
	err = self.recordVerifiedMigrationPathMap(request, attempt.cluster, key, attempt.statement.Bytes)
	if err != nil {
		return migrationPathMapWriteFailed(request, err)
	}
	reseed.pathMap = checked
	return true
}

// One SHA-256 per part in order, at most 32 KiB, under the arrival, ref, full statement hash and stage.
// Keep the ready object's old format. Rechecking after a restart compares the immutable transcript or
// creates it for an older arrival, always after checking the complete map again under the current view.
func (self *EvsEngine) recordMigrationMapTranscripts(request *EvsRequest, cluster sidecar.BlobCluster, checked *verifiedMigrationPathMap) error {
	key := checked.root + "transcripts/" + migrationPathMapSuffix(checked.statement, checked.stage)
	raw := make([]byte, 0, sha256.Size*len(checked.parts))
	for _, part := range checked.parts {
		raw = append(raw, part.transcript[:]...)
	}
	return self.recordVerifiedMigrationPathMap(request, cluster, key, raw)
}

func (self *EvsEngine) recordVerifiedMigrationPathMap(request *EvsRequest, cluster sidecar.BlobCluster, key string, raw []byte) error {
	grant, ok := self.admitOne(request, WriteOperationCreate, int64(len(raw)))
	if !ok {
		return errMigrationPathMapAdmission
	}
	defer grant.Close()
	_, err := sidecar.PutImmutable(grant.Context(), cluster, key, raw, nil)
	return err
}

var errMigrationPathMapAdmission = errors.New("evs: migration path map write was refused")

func migrationPathMapWriteFailed(request *EvsRequest, err error) bool {
	if !errors.Is(err, errMigrationPathMapAdmission) {
		request.Unavailable(nil)
	}
	return false
}

// A checked map's raw ciphertext is promoted a part at a time, verifying the same digest on every retry. Full map
// validation came first. A cross-log caller also proves the exact committing statement before reaching here.
func (self *EvsEngine) promoteMigrationPathMap(request *EvsRequest, cluster sidecar.BlobCluster, checked *verifiedMigrationPathMap) error {
	push := checked.statement.Push
	refId := sidecar.Id(push.GetRefId())
	for i, part := range checked.parts {
		source := migrationPathMapPartKey(checked.root, checked.statement, checked.stage, uint32(i+1))
		key := PathMapKey(request.RepoId, refId, push.GetPathEpoch(), push.GetPathMapSha256(), uint32(i+1))
		if err := self.promoteMigrationPathMapPart(request, cluster, source, key, part); err != nil {
			return err
		}
	}
	return nil
}

func (self *EvsEngine) promoteMigrationPathMapPart(request *EvsRequest, cluster sidecar.BlobCluster, source string, key string, part verifiedMigrationPathMapPart) error {
	object, err := cluster.Get(request.Ctx, source)
	if err != nil {
		return err
	}
	defer object.Body.Close()
	grant, ok := self.admitOne(request, WriteOperationCreate, part.byteCount)
	if !ok {
		return errMigrationPathMapAdmission
	}
	defer grant.Close()
	return putMigrationPathMapStream(grant.Context(), cluster, key, object.Body, part.byteCount, part.digest)
}

// A lost response can leave a committed head with its map still in staging. Retrying the exact committed
// statement restores the canonical parts before reporting success; the activation fence can also finish this work.
func (self *EvsEngine) completeCommittedMigrationPathMap(attempt *pushAttempt, outcome *pushOutcome) bool {
	request := attempt.request
	checked := attempt.reseed.pathMap
	if checked == nil {
		request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS)
		return false
	}
	if outcome.ownCommit == nil {
		exact, err := self.committedMigrationMapStatement(request.Ctx, attempt.cluster, request.RepoId, attempt.refId, outcome.committedPlace, checked.statement)
		if err != nil {
			request.Unavailable(nil)
			return false
		}
		if !exact {
			request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED)
			return false
		}
	}
	if err := self.promoteMigrationPathMap(request, attempt.cluster, checked); err != nil {
		return migrationPathMapWriteFailed(request, err)
	}
	// step 8 queued the copy before its map stood, and only for the attempt that committed; later versions wait for it
	self.queueEpochCopy(request.Ctx, request.RepoId, attempt.refId, checked.statement.Push.GetPathEpoch(), 0)
	return true
}

// EvsPushStandingIn identifies a candidate using a prefix of its statement hash. A promotion also compares the
// full signed bytes of the committed batch record, including on retries and during activation.
func (self *EvsEngine) committedMigrationMapStatement(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refId sidecar.Id, place *protocol.EvsPlace, wanted *sidecar.EvsStatement) (bool, error) {
	if place == nil {
		return false, nil
	}
	record, err := self.readRecordAt(ctx, cluster, repoId, refId, place)
	if err != nil {
		return false, err
	}
	statement, err := EvsBatchRecordStatement(record)
	if err != nil {
		return false, err
	}
	return bytes.Equal(statement.Bytes, wanted.Bytes), nil
}

// Runs only after the arrival's ref was fenced. For a cross-log arrival its EvsMoved was also verified against
// that exact head. It promotes maps whose source statements actually committed on the fenced history.
func (self *EvsEngine) completeFencedMigrationPathMaps(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id, head *EvsStoredHead) bool {
	root := migrationPathMapRoot(request.RepoId, arrival)
	prefix := root + "ready/" + sidecar.EvsKeyId(refId) + "/"
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ObjectListPageCount)
		if err != nil || (more && len(infos) == 0) {
			request.Unavailable(nil)
			return false
		}
		for _, info := range infos {
			if !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				request.Unavailable(nil)
				return false
			}
			after = info.Key
			if err := self.completeFencedMigrationPathMap(request, view, arrival, refId, head, root, info.Key); err != nil {
				return migrationPathMapWriteFailed(request, err)
			}
		}
		if !more {
			return true
		}
	}
}

func (self *EvsEngine) completeFencedMigrationPathMap(request *EvsRequest, view sidecar.GkmAuthView, arrival *protocol.EvsRepoObject, refId sidecar.Id, head *EvsStoredHead, root string, key string) error {
	ctx, cluster := request.Ctx, request.Cluster
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return err
	}
	raw, err := readAllLimited(object, int64(sidecar.DefaultEvsFormatSettings().StatementMaxByteCount))
	object.Body.Close()
	if err != nil {
		return err
	}
	statement, err := parseMigrationPathEpoch(raw, request.RepoId)
	if err != nil {
		return err
	}
	_, stageText, ok := strings.Cut(strings.TrimPrefix(key, root+"ready/"+sidecar.EvsKeyId(refId)+"/"), "/")
	stage, stageErr := parseEvsHexId(stageText)
	if !ok || stageErr != nil || key != root+"ready/"+migrationPathMapSuffix(statement, stage) {
		return errMigrationPathMapInvalid
	}
	push := statement.Push
	gitMode := protocol.EvsRefMode(push.GetRefMode()) == protocol.EvsRefMode_EVS_REF_GIT
	standing, err := EvsPushStandingIn(ctx, head.Head, sidecar.Id(push.GetPushId()), statement.Sha256, push.GetBaseVersion(), gitMode,
		func(ctx context.Context, page uint64) (*LogPage, error) {
			return self.readLogPage(ctx, cluster, request.RepoId, refId, page)
		})
	if err != nil || !standing.Committed {
		return err
	}
	exact, err := self.committedMigrationMapStatement(ctx, cluster, request.RepoId, refId, standing.Place, statement)
	if err != nil {
		return err
	}
	if !exact {
		return errMigrationPathMapInvalid
	}
	if view == nil {
		if self.deps.GateViews == nil {
			return errMigrationPathMapInvalid
		}
		var answer EvsAuthAnswer
		view, answer = self.deps.GateViews.View(networkIdOf(request.Principal))
		if answer != EvsAuthAllowed || view == nil {
			return errMigrationPathMapInvalid
		}
	}
	moved := sidecar.EvsRepoMergeArrival(arrival.GetState())
	if sidecar.EvsRepoWholeArrival(arrival.GetState()) {
		prior, err := self.readPriorMigrationWitness(request, view, arrival, refId)
		if err != nil {
			return err
		}
		moved = prior != nil && prior.moved && standing.Version <= prior.version
	}
	checked, err := readMigrationPathMap(ctx, hostSpoolPlace(self.host), cluster, root, statement, stage, view, moved)
	if err != nil {
		return err
	}
	if err := self.recordMigrationMapTranscripts(request, cluster, checked); err != nil {
		return err
	}
	if err := self.promoteMigrationPathMap(request, cluster, checked); err != nil {
		return err
	}
	if EvsHeadCurrentEpoch(head.Head) == push.GetPathEpoch() && len(head.Head.GetPathEpoch().GetSources()) != 0 {
		self.queueEpochCopy(ctx, request.RepoId, refId, push.GetPathEpoch(), 0)
	}
	return nil
}

func migrationPathMapClosedKey(repoId sidecar.Id, arrival *protocol.EvsRepoObject) string {
	return migrationPathMapRoot(repoId, arrival) + "closed"
}

func migrationPathMapClosed(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, arrival *protocol.EvsRepoObject) (bool, error) {
	_, err := cluster.Head(ctx, migrationPathMapClosedKey(repoId, arrival))
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Whole moves preserve older witnesses and close their witnessed and map replay before activation. Writers handling
// either register their refs before checking the close in step 5. Fencing settles their in-flight head CASes.
func (self *EvsEngine) completeOrdinaryArrivalReplay(request *EvsRequest, arrival *protocol.EvsRepoObject) bool {
	whole := arrival.GetState() == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED
	key := migrationPathMapClosedKey(request.RepoId, arrival)
	if err := self.recordVerifiedMigrationPathMap(request, request.Cluster, key, []byte{1}); err != nil {
		return migrationPathMapWriteFailed(request, err)
	}
	if whole && !self.checkPriorMigrationWitnesses(request, arrival, true) {
		return false
	}
	prefix := HeadRepoPrefix(request.RepoId)
	for after := ""; ; {
		infos, more, err := request.Cluster.List(request.Ctx, prefix, after, self.settings.ObjectListPageCount)
		if err != nil || (more && len(infos) == 0) {
			request.Unavailable(nil)
			return false
		}
		for _, info := range infos {
			refId, err := parseEvsHexId(strings.TrimPrefix(info.Key, prefix))
			if err != nil || !strings.HasPrefix(info.Key, prefix) || info.Key <= after {
				request.Unavailable(nil)
				return false
			}
			after = info.Key
			// A ref with no candidate registered before the close has no map CAS to settle. This bounds the
			// extra writes to refs that actually staged a verified PATH_EPOCH.
			ready := migrationPathMapRoot(request.RepoId, arrival) + "ready/" + sidecar.EvsKeyId(refId) + "/"
			candidates, _, err := request.Cluster.List(request.Ctx, ready, "", 1)
			if err != nil {
				request.Unavailable(nil)
				return false
			}
			if len(candidates) == 0 && !whole {
				continue
			}
			head, ok := self.mergeBoundaryHead(request, refId, true)
			if !ok {
				return false
			}
			if len(candidates) != 0 && head.Version() != 0 && !self.completeFencedMigrationPathMaps(request, nil, arrival, refId, head) {
				return false
			}
		}
		if !more {
			return true
		}
	}
}
