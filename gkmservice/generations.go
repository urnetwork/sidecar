// gen/<g>, where alone a generation is created (D-KEYS-15): every gen/ read and write gkm makes goes through this
// file's accessor, so §10.16's gen packs, a Later item, add their fallback in one place (KEYS.md's reading 8).
//
// gen/ is create-only for the repo's life (gkm-7), so what a process reads of one generation never goes stale: its
// commitment, auth pin and time are cached, bounded, and an evicted entry costs one GET.

package gkmservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/url"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What gkm's checks read of one stored generation. A ladder's re-formed generations name their old group (QD-074),
// so these are read from the body as stored and never held to the path's group.
type gkmGenerationFacts struct {
	generation uint64
	repoId     []byte
	commitment []byte
	auth       *bridge.AuthPin
	timeMs     int64
	signerId   []byte
	// Present for a kind that takes deposits (D-KEYS-17).
	dropNotAfterMs int64
	hasDropKey     bool
}

// A stored gen/<g>'s facts: errGkmStoreFault for bytes that are no Signed GenRotate.
func parseGkmGenerationFacts(objectBytes []byte) (*gkmGenerationFacts, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(objectBytes, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_GEN_ROTATE) {
		return nil, errors.Join(errGkmStoreFault, errors.New("a gen object that is no Signed GenRotate"))
	}
	rotate := &protocol.GenRotate{}
	if err := proto.Unmarshal(signed.GetBody(), rotate); err != nil || len(rotate.GetCommitment()) != 32 {
		return nil, errors.Join(errGkmStoreFault, errors.New("a gen object's GenRotate"))
	}
	return &gkmGenerationFacts{
		generation:     rotate.GetGeneration(),
		repoId:         rotate.GetRepoId(),
		commitment:     rotate.GetCommitment(),
		auth:           rotate.GetAuth(),
		timeMs:         rotate.GetTimeMs(),
		signerId:       signed.GetSignerId(),
		dropNotAfterMs: rotate.GetDropNotAfterMs(),
		hasDropKey:     0 < len(rotate.GetDropPublicKey()),
	}, nil
}

// The key of one cached generation.
type gkmGenerationCacheKey struct {
	groupId    sidecar.Id
	generation uint64
}

// Facts of generations this process has read. Safe for concurrent use.
type gkmGenerationCache struct {
	maxCount int

	stateLock sync.Mutex
	keyFacts  map[gkmGenerationCacheKey]*gkmGenerationFacts
}

// An empty cache of at most maxCount generations.
func newGkmGenerationCache(maxCount int) *gkmGenerationCache {
	return &gkmGenerationCache{maxCount: maxCount, keyFacts: map[gkmGenerationCacheKey]*gkmGenerationFacts{}}
}

func (self *gkmGenerationCache) get(groupId sidecar.Id, generation uint64) (*gkmGenerationFacts, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	facts, ok := self.keyFacts[gkmGenerationCacheKey{groupId: groupId, generation: generation}]
	return facts, ok
}

func (self *gkmGenerationCache) put(groupId sidecar.Id, generation uint64, facts *gkmGenerationFacts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.maxCount <= 0 {
		return
	}
	key := gkmGenerationCacheKey{groupId: groupId, generation: generation}
	if _, ok := self.keyFacts[key]; !ok && self.maxCount <= len(self.keyFacts) {
		for evicted := range self.keyFacts {
			delete(self.keyFacts, evicted)
			break
		}
	}
	self.keyFacts[key] = facts
}

// Forgets a group's generations: a shred's.
func (self *gkmGenerationCache) forgetGroup(groupId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key := range self.keyFacts {
		if key.groupId == groupId {
			delete(self.keyFacts, key)
		}
	}
}

// gen/<g>'s bytes as stored, at most maxByteCount (GkmServiceSettings.StatementMaxByteCount): sidecar.ErrBlobNotFound
// for none. The one read of gen/ the engine and the reconciler make, where a gen pack's fallback goes (§10.16).
func readGkmGeneration(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generation uint64, maxByteCount int64) ([]byte, error) {
	objectBytes, _, err := readGkmObject(ctx, cluster, GkmGenerationKey(groupId, generation), maxByteCount)
	return objectBytes, err
}

// The generations a group holds after since, ascending, at most maxCount (GkmServiceSettings.GenerationListMaxCount)
// before it alarms: the one listing of gen/, where a gen pack's fallback lists its packs too (§10.16).
func listGkmGenerations(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, since uint64, pageCount int, maxCount int) ([]uint64, error) {
	return listGkmGenerationKeys(ctx, cluster, groupId, since, pageCount, maxCount, false)
}

// Lists the first maxCount generations strictly after since, or a complete inventory from its cursor.
func listGkmGenerationKeys(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, since uint64, pageCount int, maxCount int, firstOnly bool) ([]uint64, error) {
	prefix := GkmGenerationPrefix(groupId)
	startAfter := ""
	// An inventory starting at zero inspects the whole prefix. A public page's since is always exclusive.
	if firstOnly || 0 < since {
		startAfter = GkmGenerationKey(groupId, since)
	}
	infos, err := listGkmKeysAfter(ctx, cluster, prefix, startAfter, pageCount, maxCount, firstOnly)
	if err != nil {
		return nil, err
	}
	generations := make([]uint64, 0, len(infos))
	for _, info := range infos {
		generation, ok := parseGkmKeyNumber(strings.TrimPrefix(info.Key, prefix))
		if !ok {
			return nil, errors.Join(errGkmStoreFault, errors.New("a gen key out of form"))
		}
		generations = append(generations, generation)
	}
	return generations, nil
}

// gen/<g>'s bytes as stored, through the accessor.
func (self *GkmEngine) readGeneration(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generation uint64) ([]byte, error) {
	return readGkmGeneration(ctx, cluster, groupId, generation, self.settings.StatementMaxByteCount)
}

// gen/<g>'s facts, from this process's cache or one GET: sidecar.ErrBlobNotFound for none.
func (self *GkmEngine) generationFacts(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generation uint64) (*gkmGenerationFacts, error) {
	if facts, ok := self.generations.get(groupId, generation); ok {
		return facts, nil
	}
	objectBytes, err := self.readGeneration(ctx, cluster, groupId, generation)
	if err != nil {
		return nil, err
	}
	facts, err := parseGkmGenerationFacts(objectBytes)
	if err != nil {
		return nil, err
	}
	self.generations.put(groupId, generation, facts)
	return facts, nil
}

// Whether gen/<g> exists: the cache, else one HEAD.
func (self *GkmEngine) generationExists(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generation uint64) (bool, error) {
	if _, ok := self.generations.get(groupId, generation); ok {
		return true, nil
	}
	_, err := cluster.Head(ctx, GkmGenerationKey(groupId, generation))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sidecar.ErrBlobNotFound):
		return false, nil
	}
	return false, err
}

// Creates gen/<g> If-None-Match, as createGkmObject does: winner nil when objectBytes stand there.
func (self *GkmEngine) createGeneration(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generation uint64, objectBytes []byte) ([]byte, error) {
	winner, err := createGkmObject(ctx, cluster, GkmGenerationKey(groupId, generation), objectBytes, self.settings.StatementMaxByteCount)
	if err != nil {
		return nil, err
	}
	held := objectBytes
	if winner != nil {
		held = winner
	}
	if facts, err := parseGkmGenerationFacts(held); err == nil {
		self.generations.put(groupId, generation, facts)
	}
	return winner, nil
}

// The generations a group serves after since, ascending, through the accessor: what gen/ lists, past which a group a
// re-form closed serves nothing beyond its closing form's generation (reform_fence.go). Used by the
// drop-key route, which needs the newest visible generations.
func (self *GkmEngine) generationNumbers(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, since uint64) ([]uint64, error) {
	generations, err := listGkmGenerations(ctx, cluster, groupId, since, self.settings.ListPageCount, self.settings.GenerationListMaxCount)
	if err != nil {
		return nil, err
	}
	return self.servedGenerations(ctx, cluster, groupId, generations)
}

// The Signed GenRotates of generations, in order, each read through the accessor. One deleted since its LIST, which
// only a shred does, ends the list there.
func (self *GkmEngine) readGenerations(ctx context.Context, cluster sidecar.BlobCluster, groupId sidecar.Id, generations []uint64) ([]*bridge.Signed, error) {
	signeds := make([]*bridge.Signed, 0, len(generations))
	for _, generation := range generations {
		objectBytes, err := self.readGeneration(ctx, cluster, groupId, generation)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			break
		}
		if err != nil {
			return nil, err
		}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(objectBytes, signed); err != nil {
			return nil, errors.Join(errGkmStoreFault, err)
		}
		signeds = append(signeds, signed)
	}
	return signeds, nil
}

// GET /gkm/groups/<id>/gen?since=<g>: a GkmGenerationsReply, the GenRotates after g in order, up to
// GenerationsReplyMaxCount; the client asks again after its last (QD-526 row 7). pinned=1 has it answered over a repo
// held whole alone (pinned_read.go).
func (self *GkmEngine) serveGenerationsRead(request *GkmRequest) {
	// URL.Query can drop a malformed cursor or limit and start a full page at the first generation.
	query, err := url.ParseQuery(request.Http.URL.RawQuery)
	if err != nil || len(query["since"]) > 1 || len(query["limit"]) > 1 {
		request.BadRequest()
		return
	}
	var since uint64
	if query.Has("since") {
		since, err = parseGkmNumber(query.Get("since"))
		if err != nil {
			request.BadRequest()
			return
		}
	}
	count := self.settings.GenerationsReplyMaxCount
	if query.Has("limit") {
		limit, err := parseGkmNumber(query.Get("limit"))
		if err != nil || limit == 0 {
			request.BadRequest()
			return
		}
		if limit < uint64(count) {
			count = int(limit)
		}
	}
	pinned, ok := request.pinnedRead(query)
	if !ok || pinned && !request.checkRepoWhole() {
		return
	}
	groupId := *request.GroupId
	if arriving, err := self.wholeArriving(request); err != nil || arriving {
		self.answerStoreError(request, err)
		return
	}
	count = min(count, self.settings.GenerationListMaxCount)
	generations, err := listGkmGenerationKeys(request.Ctx, request.Cluster, groupId, since, self.settings.ListPageCount, count, true)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	// A closing form excludes a suffix. Reading its fence after the bounded listing preserves the
	// first count visible generations and catches a marker that landed while the keys were listed.
	generations, err = self.servedGenerations(request.Ctx, request.Cluster, groupId, generations)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	signeds, err := self.readGenerations(request.Ctx, request.Cluster, groupId, generations)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	if pinned && !request.checkRepoWhole() {
		return
	}
	request.Reply(&protocol.GkmGenerationsReply{Generations: signeds})
}

// Whether a whole move (§11.13.1) still copies the repo here. Its forms arrive before its generations, so until the repo
// is active a listing can end below the generation a device pinned, which that device takes for a fork and seals no
// more on. The state is read before the listing, and read again past the cache unless it is active: the store may have
// given the same repo away moments before.
func (self *GkmEngine) wholeArriving(request *GkmRequest) (bool, error) {
	repo, err := self.repos.read(request.Ctx, request.Cluster, request.RepoId)
	if err == nil && repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		repo, err = self.repos.readFresh(request.Ctx, request.Cluster, request.RepoId)
	}
	if errors.Is(err, errGkmRepoNotFound) {
		return false, nil
	}
	return err == nil && sidecar.EvsRepoWholeArrival(repo.GetState()), err
}

// POST /gkm/groups/<id>/gen/<g>: a Signed GenRotate, the claim of generation g, where alone it is created (D-KEYS-15),
// under §10.6's claim checks:
//
//	scope   rw (the guard), and the group the repo's newest form names
//	chain   generation = g; gen/<g-1> exists and parent_commitment is its commitment; in a re-formed group no g at or
//	        below the form's generation, which the ladder carries (QD-074(5))
//	auth    auth.version >= gen/<g-1>'s, at or past the previous base and matching proj/ there (CheckPin)
//	time    time_ms within 10 minutes of gkm's clock
//	signer  admitted, not read_only, and not revoked, parked or suspended in gkm's newest state
//	leaf    a leaf wrap's epoch exists
//	rate    60 an hour per uploader per group
//	fence   no closing marker of a re-form stands in the group, read before the create and after it (QD-1186;
//	        reform_fence.go)
//
// The first claim wins: a 412 carries the winner, which the rotator judges (§10.5's Rotate, step 4), and the same
// bytes again answer 201, so a lost answer's retry succeeds once. A claim in a group a re-form closed answers 409 with
// the closing marker, the re-form's GroupForm, naming the new group, whatever its create left: the forms check above
// reads the forms and then the create comes, which nothing conditions on a form landing between, so the marker, read
// after the create, is what decides, and the rotator follows the form. The read before the create only spares a claim
// that starts once the marker stands its write. A success hints commit on gkm:<group_id> at the newest epoch and g,
// so a rotation with no commit is seen (D-KEYS-19).
func (self *GkmEngine) serveGenerationClaim(request *GkmRequest) {
	groupId := *request.GroupId
	generation, err := parseGkmNumber(request.Http.PathValue(gkmPathValueGeneration))
	if err != nil || generation < 2 {
		// gen/1 comes with epoch 0, and a re-form's generations by the ladder
		request.BadRequest()
		return
	}
	body, ok := request.ReadBody(self.settings.StatementMaxByteCount)
	if !ok {
		return
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(body, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_GEN_ROTATE) {
		request.BadRequest()
		return
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		request.BadRequest()
		return
	}
	lookup := self.newSignerLookup(request.Principal)
	parsed, err := sidecar.ParseGenRotate(raw, groupId, generation, lookup.identityKey)
	switch {
	case err == nil:
	case lookup.answer != GkmAuthAllowed:
		answerGkmAuth(request, lookup.answer)
		return
	case errors.Is(err, sidecar.ErrGkmAuthentication):
		request.Forbidden()
		return
	default:
		request.BadRequest()
		return
	}
	if answer := lookup.signerStanding(); answer != GkmAuthAllowed {
		answerGkmAuth(request, answer)
		return
	}
	rotate := parsed.Rotate
	if !bytes.Equal(rotate.GetRepoId(), request.RepoId.Bytes()) {
		request.BadRequest()
		return
	}
	if !self.settings.DraftMls && rotate.GetLeafWrap() != nil {
		// An installed client's response could have been lost across the upgrade. Only its already
		// committed signed bytes can succeed on this path. A new generation must use KeyDelivery.
		winner, err := readGkmGeneration(request.Ctx, request.Cluster, groupId, generation, self.settings.StatementMaxByteCount)
		switch {
		case err == nil && bytes.Equal(winner, raw):
			if self.checkGroupOpen(request, groupId) {
				request.Created()
			}
		case err == nil || errors.Is(err, sidecar.ErrBlobNotFound):
			request.BadRequest()
		default:
			self.answerStoreError(request, err)
		}
		return
	}
	form, ok := self.currentGroupForm(request, groupId)
	if !ok {
		return
	}
	if len(form.Body.GetPreviousGroupId()) != 0 && generation <= form.Body.GetGeneration() {
		request.Forbidden()
		return
	}
	var carriedForm *protocol.GroupForm
	var carry *sidecar.GkmMovedLadder
	if generation-1 == form.Body.GetGeneration() {
		carry, err = sidecar.ParseGkmMovedLadder(form.Body)
		if err != nil {
			request.Unavailable()
			return
		}
		carriedForm = form.Body
	}
	now := request.Now()
	rateKey := "claim:" + sidecar.EvsKeyId(request.SidecarId) + ":" + sidecar.EvsKeyId(groupId)
	if !self.rates.Allow(self.settings.ClaimRate, rateKey, now) {
		request.TooManyRequests(self.settings.ClaimRate.Interval / gkmRateRetryDivisor(self.settings.ClaimRate))
		return
	}
	if !self.checkStatementTime(request, rotate.GetTimeMs()) {
		return
	}
	parent, err := self.generationFacts(request.Ctx, request.Cluster, groupId, generation-1)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		request.Forbidden()
		return
	}
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	floor := parent.auth
	if carry != nil {
		if !self.checkActiveMovedGroup(request, generation-1) {
			return
		}
		floor = carriedForm.GetAuth()
		cause := sidecar.GkmCause(rotate.GetCause())
		if cause != sidecar.GkmCauseRemove && (carry.Cause == sidecar.GkmCauseRemove || cause != sidecar.GkmCauseRequest) {
			request.Forbidden()
			return
		}
	}
	if !bytes.Equal(rotate.GetParentCommitment(), parent.commitment) || rotate.GetAuth().GetVersion() < floor.GetVersion() {
		request.Forbidden()
		return
	}
	if !self.checkPin(request, rotate.GetAuth()) {
		return
	}
	if leafWrap := rotate.GetLeafWrap(); leafWrap != nil {
		_, err := request.Cluster.Head(request.Ctx, GkmEpochKey(groupId, leafWrap.GetEpoch()))
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			request.Forbidden()
			return
		}
		if err != nil {
			request.Unavailable()
			return
		}
	}
	// a REMOVE rotation's claim, which the write budget never refuses, only while gkm's newest state shows a drop since
	// gen/<g-1>'s pin and time, whatever cause the claim states (§10.6's checks row, budget.go)
	writeCtx, ok := request.SpendWrites(request.Cluster, self.rotationWriteKind(request, parent), self.settings.Prices.create(len(raw)))
	if !ok || !request.CheckRepoWritable() {
		return
	}
	// the fence's read before the create: a claim that starts once a re-form's marker stands writes nothing, so it
	// leaves no generation past the closing form's that the re-form, settling its closing, would have to count as one
	// a member may hold; the read after the create decides for a claim that started before the marker
	if !self.checkGroupOpen(request, groupId) {
		return
	}
	barrierKey := gkmBarrierNumberKey(groupId, generation)
	testHookBarrier(BarrierGenClaimBefore, barrierKey)
	if !self.checkClaimRecoveryWraps(request, groupId, generation, rotate.GetCommitment(), raw) {
		return
	}
	winner, err := self.createGeneration(writeCtx, request.Cluster, groupId, generation, raw)
	testHookBarrier(BarrierGenClaimAfter, barrierKey)
	if err != nil {
		self.answerStoreError(request, err)
		return
	}
	// the fence: a group a re-form closed takes no claim, whatever this one's create left, and no winner of one
	// is judged, since the winner may be a claim the fence refused before this one
	if !self.checkGroupOpen(request, groupId) {
		return
	}
	if winner != nil {
		request.PreconditionFailed(winner)
		return
	}
	if !self.settings.DraftMls {
		self.hintGroupCommit(request, groupId, 0, generation)
	} else if epoch, found, err := self.newestEpoch(request.Ctx, request.Cluster, groupId); err == nil && found {
		self.hintGroupCommit(request, groupId, epoch, generation)
	}
	request.Created()
	if !self.settings.DraftMls {
		self.metrics.commitSeconds.Observe(self.clock.Now().Sub(request.started).Seconds())
	}
}

// SHA-256 of b.
func sha256Of(b []byte) []byte {
	digest := sha256.Sum256(b)
	return digest[:]
}
