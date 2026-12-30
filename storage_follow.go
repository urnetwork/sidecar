//go:build !sidecar_http && !ios_extension

// A device that took the hosted store in the middle of its move (§11.13.1's upgrade rows; D-EVS-80; DESIGN-UI ST1, ST12).
// The store another device held moves up one repo at a time, and a pause, a clash or a store that takes no more can leave
// it half moved for days. A device goes over at the holder's first moved answer, so until the holder says that the move is
// done it has two stores behind the one handle:
//
//	kept     storage.state names the store left (StoreFollowed), from the switch until the move is over
//	joined   a device that joined the network in the middle of the move never used that store. The log names its holder, the
//	         store indexer, for as long as nobody designates another: at the first call on a repo of the log that the
//	         hosted store does not hold, 404 or arriving there, it follows that store as one that went over does, unless its
//	         move is known to be over. The holder judges by its own log, which stopped as the move began, so it refuses a
//	         device admitted since, its evs with 401: such a call, one on a repo's keys too, says that the repo is still
//	         moving, and not that it does not exist, nor that this device's token or right is refused. A repo that the log
//	         shows made after this device's admission never was in a store whose log has no such admission, so what the
//	         hosted store says of it stands, as while the device that makes it has yet to place it there
//	arrives  a log that names no store indexer came up from an island, which no other device can ask. A repo is placed at
//	         the hosted store only as its own turn comes, which may be days after the log, as while a payment is awaited.
//	         Until then the log itself says that it is still to come: the hosted designation of the device it comes from
//	         stands until nothing is left there (storage_follow_island.go). From then on the hosted evs says that it is
//	         arriving. Either way a call on it here, a lease in it or one on its keys says that the repo is still moving.
//	         The hosted gkm refuses such a repo as any it does not serve, so evs is asked, once for each repo that it
//	         serves or refuses
//	reads    a call on a repo or a key group that the hosted store does not hold yet, 404, arriving, or moved there since an
//	         earlier move down, goes to the old holder with no token on it, over evs/store as before the switch. The holder
//	         judges it by its own log and answers what it still holds, and takes a write until the repo's cut. A repo that
//	         answers MOVED there is asked of the hosted store again, whose processes each keep for some seconds an answer that
//	         it is not there or is arriving: a repo of the log is said to be still moving until they say otherwise, and so is
//	         one that they serve while one of them still calls it arriving, right after the move's end too. While the
//	         holder is away such a call says so (EVS_HOLDER_OFFLINE), and not that the repo does not exist. The hosted
//	         store's word comes first in every call, that of a repo the holder answered for last too: a holder that came
//	         back from an older copy of its store still takes writes to a repo that left it
//	deletes  the DELETE of a repo itself (§11.12) goes out once the log took its deletion, and goes the same way, though the
//	         log names no such repo any more: a hosted store that never had it says nothing of what the holder still holds
//	restores a restore (§11.12) that evs is asked for before the log is, whose repo the log has as deleted, goes that way
//	         too: the holder keeps a deleted repo until nobody can restore it any more (storage_upgrade_clean.go). Where no
//	         holder answers this device, the repo is still moving, and not beyond restoring
//	keys     a key group's call goes where its repo is, which the hosted evs says before each one until it serves the repo:
//	         gkm's own answers do not tell. The hosted gkm refuses a group whose repo is not there as it refuses one of no
//	         right (403), answers an arriving repo from the keys that came so far, and the holder's gkm names no move
//	hints    a push to a repo still at the holder is hinted by the holder alone. Its hints stream stays open from here
//	         until the move is over (evs_holder_hints.go), and a lease that the hosted store refuses for a repo to come goes
//	         to the holder as well, at each of its tries up to SubscribeRetryMaxWait apart. The holder refuses it once the
//	         repo moved, and the hosted store takes it soon after
//	asks     the holder's migrations go on being listed and driven from here (storage_migrate_jobs.go), and the storage join's
//	         pass asks for them on its own, HolderRetryInterval apart and doubling to HolderRetryMaxInterval while the holder
//	         is away, so the bar follows the move and shows its end with no act of the person's
//	over     once the holder says that the move is done, or answers at all under the mark moved, as it does to a device it
//	         refuses, no Owner's. One whose holder does not answer reads it from the hosted store: it is over once each repo
//	         of the log that this device reads stands there, but for those that the holder's last list left behind or never
//	         held. A holder not heard for MovedAnswerTime is asked no more, since one whose move ended tells of it no longer:
//	         the repos that never came were never placed, or left behind, or it is off for good. A call on one of them looks
//	         for it anew, as the joined row's, and so does one on a repo that this device was let read only after its own
//	         stood in the hosted store, which says nothing of the others, and the deletion of a repo no older than
//	         MovedAnswerTime, which a holder that is away may not have been told of
//	own      a device that never used that store placed each repo it made in the hosted one. What the hosted store says of
//	         such a repo stands, and no holder is asked for it: a creation that was cut off is told from a repo that is
//	         still to move, and goes on. Once that store says that such a repo moved, or that the move of a whole store
//	         brings it, the network's store was at home since and brought it down there, and its holder is asked for this
//	         device's own as for any. Its gkm names no move, so evs is asked where it refuses such a repo's keys, and before
//	         the move is taken for over
//	answers  the holder's own half: once its clients left the store it keeps that store open for its jobs alone, and for
//	         Migrate.MovedAnswerTime it listens on evs/store under the mark moved, which no listing takes for a store to
//	         join. It answers the Owner's devices how the move of that store ended there, and nothing else. Where its clock
//	         turns out to have been ahead as the move ended, the time runs from the log's newest entry then
//
// Nothing here logs a name, an id or a digest (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"weak"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the hosted handle of a device that followed a move the store it left.
func init() {
	storageFollowedHandle = followedStoreHandle
	storageStoreLeft = func(sidecar *Sidecar) { sidecar.storageJoin().signal(false) }
}

// The holder answers under the mark moved, so the whole move of its store up is over, and it does not say to this device how
// it ended.
var errStorageStoreMovedUp = errors.New("storage: the store moved up whole")

// Why no store answers for a repo yet: its move up has yet to reach it, and its holder does not know this device.
var errStorageStillMoving = errors.New("storage: the repo is still to move to the hosted store")

// What this process knows of the move it followed.
type storageFollow struct {
	stateLock sync.Mutex
	// the repos the old holder answered for last, which the hosted store is asked for ahead of each call, and those whose
	// keys the hosted store was last said not to hold
	behind map[string]bool
	// the repos the hosted store was seen to hold, and those it was seen to hold by the end of a move that is over, of which
	// one of its processes may still keep an earlier answer
	landed map[Id]bool
	came   map[Id]bool
	// the repos whose keys the hosted store refused while this device follows no move, and that its evs serves or refuses:
	// what it says of their keys is of no move
	stands map[Id]bool
	// the store whose move the rest is of
	store StorageStoreRef
	// the holder's migrations as it last listed them, with its error since
	held []*SidecarMigration
	// the move as the holder said that it ended, which the wizard shows until the app closes
	done     *SidecarMigration
	holderId Id
	// the wait before the holder is asked again
	retry time.Duration
	// since when it has given no answer, zero after one
	silentSince time.Time
	// closed and dropped as this device begins or ends to follow a move, made at the first ask; nil while nothing waits
	changed chan struct{}
	// whether the hosted evs serves this device a repo, where the move's end is read from the hosted store, and whether it
	// says that the repo moved away or comes back
	serves func(sidecar *Sidecar, ctx context.Context, repoId Id) (bool, error)
	moved  func(sidecar *Sidecar, ctx context.Context, repoId Id) (bool, error)
}

// This Sidecar's, made at first use.
func (self *Sidecar) storageFollow() *storageFollow {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	follow, ok := tracker.follow.(*storageFollow)
	if !ok {
		follow = &storageFollow{
			behind: map[string]bool{}, landed: map[Id]bool{}, stands: map[Id]bool{}, serves: (*Sidecar).hostedRepoServed,
			moved: (*Sidecar).hostedRepoMoved,
		}
		tracker.follow = follow
	}
	return follow
}

// The network store this device left for the hosted one while it moves up, false for none.
func (self *Sidecar) storeFollowed() (StorageStoreRef, bool) {
	record, err := self.storageStateRecord()
	if err != nil || record.StoreFollowed == nil {
		return StorageStoreRef{}, false
	}
	return StorageStoreRef(*record.StoreFollowed).clone(), true
}

// Puts the store left, where one is or a later answer shows one, behind a hosted handle's evs and gkm routes.
func followedStoreHandle(sidecar *Sidecar, handle *StorageStoreHandle) {
	if handle.Err() != nil {
		return
	}
	for _, endpoint := range []*StorageEndpoint{&handle.evs, &handle.gkm} {
		endpoint.Transport = &storageFollowTransport{
			hosted: wrapSidecarApiTransport(endpoint.Transport), sidecar: weak.Make(sidecar), serves: (*Sidecar).hostedRepoServedNow,
			moved: (*Sidecar).hostedRepoMoved, arrives: (*Sidecar).hostedRepoArrivesNow,
			refusalMaxByteCount: sidecar.settings.Evs.ReplyMaxByteCount,
		}
	}
}

// The hosted store's routes with the store left behind them (the file header's reads row).
type storageFollowTransport struct {
	hosted  http.RoundTripper
	sidecar weak.Pointer[Sidecar]
	// whether the hosted evs serves this device a repo, and whether it says that the repo moved away or comes back, each
	// asked once
	serves func(sidecar *Sidecar, ctx context.Context, repoId Id) (bool, error)
	moved  func(sidecar *Sidecar, ctx context.Context, repoId Id) (bool, error)
	// whether the hosted evs says that a whole move is to bring a repo there, asked once, and whether what it says of the
	// repo is not of a move: it serves the repo, or refuses it to this device
	arrives func(sidecar *Sidecar, ctx context.Context, repoId Id) (arrives bool, stands bool)
	// the largest refusal read to tell what it says
	refusalMaxByteCount int64
}

var _ storageFollowingTransport = (*storageFollowTransport)(nil)

// See storageFollowingTransport.
func (self *storageFollowTransport) followsStore() bool {
	sidecar := self.sidecar.Value()
	if sidecar == nil {
		return false
	}
	_, followed := sidecar.storeFollowed()
	return followed
}

// See storageFollowingTransport.
func (self *storageFollowTransport) leftHints() (StorageHintSource, <-chan struct{}) {
	sidecar := self.sidecar.Value()
	if sidecar == nil {
		return nil, nil
	}
	// taken before the record is read, so an end between the two is not missed
	changed := sidecar.storageFollow().changes()
	store, followed := sidecar.storeFollowed()
	if !followed {
		return nil, changed
	}
	handle := sidecar.StoreHandle(store)
	if handle.Err() != nil {
		return nil, changed
	}
	source, _ := handle.Evs().Transport.(StorageHintSource)
	return source, changed
}

// What an evs route on a repo begins with, and a key of storageFollow's behind for a repo's keys.
const (
	storageFollowedRepoPath = "/evs/v1/repos/"
	storageFollowedKeysPath = "/gkm/repos/"
)

// The evs route of a client's leases, whose body names the repo.
const storageFollowedLeasesPath = "/evs/v1/subscriptions"

// The repo an evs call is on, as its path names it, "" for a call that is the hosted store's alone: one on none, and one
// that places a repo there.
func storageFollowedCall(method string, path string) string {
	at := strings.Index(path, storageFollowedRepoPath)
	if at < 0 {
		return ""
	}
	id, rest, _ := strings.Cut(path[at+len(storageFollowedRepoPath):], "/")
	if id == "" || method == http.MethodPut && rest == "" {
		// a repo made since is placed in the store in use
		return ""
	}
	return storageFollowedRepoPath + id
}

// The code of a refusal, whose body can still be read whole after the call.
func (self *storageFollowTransport) refusal(response *http.Response) (code protocol.EvsRefusalCode, err error) {
	reply, err := self.refusalReply(response)
	return reply.GetCode(), err
}

// What a refusal says, whose body can still be read whole after the call; empty for a body that is none.
func (self *storageFollowTransport) refusalReply(response *http.Response) (*protocol.EvsRefusalReply, error) {
	body, err := io.ReadAll(io.LimitReader(response.Body, self.refusalMaxByteCount+1))
	response.Body.Close()
	response.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	reply := &protocol.EvsRefusalReply{}
	if proto.Unmarshal(body, reply) != nil {
		return nil, nil
	}
	return reply, nil
}

// Whether the hosted evs's answer says that it does not hold the repo yet. planned is whether the network's plan names the
// hosted store: a repo that moved there then left it at an earlier move down and is to come back. With another store
// named, moved is where the repo went since, which its client follows.
func (self *storageFollowTransport) absent(response *http.Response, planned bool) (bool, error) {
	switch response.StatusCode {
	case http.StatusNotFound:
		return true, nil
	case http.StatusConflict:
		code, err := self.refusal(response)
		return code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING || planned && code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, err
	}
	return false, nil
}

// Whether the hosted evs's answer says that the repo is arriving, or in the making.
func (self *storageFollowTransport) arriving(response *http.Response) (bool, error) {
	if response.StatusCode != http.StatusConflict {
		return false, nil
	}
	code, err := self.refusal(response)
	return code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, err
}

// Whether the old holder's evs says that it no longer holds the repo: moved, never there, or refused to this device. A store
// at its cap or its disk's reserve holds the repo, and its 403 is what the person has to read. Its 401 is of this device,
// which its log does not admit, and not of the hosted store's token, which it was never sent.
func (self *storageFollowTransport) gone(response *http.Response) (bool, error) {
	switch response.StatusCode {
	case http.StatusNotFound, http.StatusUnauthorized:
		return true, nil
	case http.StatusForbidden:
		code, err := self.refusal(response)
		return code != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, err
	case http.StatusConflict:
		code, err := self.refusal(response)
		return code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, err
	}
	return false, nil
}

// Whether the hosted store serves this device the repo, asked once ahead of a call. The call goes again itself after a
// refusal for now, with an ask of its own each time, and an ask that waited too would use up the time of its one try: a
// store that answers 503 was asked for four times as often, and a call it refused ended as one with no answer.
func (self *Sidecar) hostedRepoServedNow(ctx context.Context, repoId Id) (bool, error) {
	return self.askHostedRepoServed(ctx, repoId, false)
}

// Whether the hosted store says that a whole move is to bring the repo there, asked once after its gkm refused a call on the
// repo's keys, and whether its word on the repo is of no move. Neither where it holds nothing of the repo, which may come
// yet, or gives no answer now.
func (self *Sidecar) hostedRepoArrivesNow(ctx context.Context, repoId Id) (arrives bool, stands bool) {
	served, arriving, err := self.askHostedRepo(ctx, repoId, false)
	return arriving, served || err != nil && storageFollowedAnswered(err)
}

// The hosted evs's refusal for now of the ask ahead of a key group's call, as the answer to that call, nil for any other
// err: nothing was sent, and the gkm client waits it out as its own service's.
func storageFollowedKeysWait(request *http.Request, err error) *http.Response {
	refusal, ok := EvsErrorOf(err)
	if !ok || !refusal.RefusesNothing() {
		return nil
	}
	header := http.Header{}
	if 0 < refusal.RetryAfter {
		header.Set("Retry-After", strconv.FormatInt(int64((refusal.RetryAfter+time.Second-1)/time.Second), 10))
	}
	return &http.Response{
		StatusCode: refusal.Status, Status: fmt.Sprintf("%d %s", refusal.Status, http.StatusText(refusal.Status)),
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: header, Body: http.NoBody, Request: request,
	}
}

// Whether a gkm's answer refuses the call as one on a repo it does not hold. Its 409 and 412 name the winner of what the
// call would have written, and are the answer.
func storageFollowedKeysRefused(response *http.Response) bool {
	return response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusForbidden
}

// Whether an answer of the old holder's refuses this device, or a right of its. That store judges by its log, which stopped as
// the move began: a device admitted since has no admission there, which its evs answers 401 and its gkm 401 or 403, and a
// right given since is none, 403.
func storageFollowedDeviceRefused(response *http.Response) bool {
	return response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden
}

// Whether err, of an ask whether the hosted evs serves a repo, is that store's own refusal, as to a device with no right to
// read there, and not one that a later ask may not meet.
func storageFollowedAnswered(err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && !refusal.RefusesNothing() && !refusal.OutcomeUnknown || sidecarServiceTokenRefusalOf(err).final
}

// See the file header's keys row.
func (self *storageFollowTransport) keysRoundTrip(sidecar *Sidecar, store StorageStoreRef, repoId Id, request *http.Request) (*http.Response, error) {
	follow := sidecar.storageFollow()
	key := storageFollowedKeysPath + evsUrlId(repoId)
	if follow.hasLanded(store, repoId) {
		return self.hosted.RoundTrip(request)
	}
	if sidecar.madeRepoHosted(repoId) {
		response, err := self.hosted.RoundTrip(request)
		if err != nil || !storageFollowedKeysRefused(response) {
			return response, err
		}
		moved, err := sidecar.repoMovedDown(request.Context(), store, repoId, self.moved)
		if err == nil && !moved {
			return response, nil
		}
		response.Body.Close()
		if err != nil {
			// the refusal may be of a repo that moved, which would read as one of no right
			if wait := storageFollowedKeysWait(request, err); wait != nil {
				return wait, nil
			}
			return nil, err
		}
		again, err := storageFollowedAgain(request)
		if err != nil {
			return nil, err
		}
		return self.keysRoundTrip(sidecar, store, repoId, again)
	}
	served, err := self.serves(sidecar, request.Context(), repoId)
	switch {
	case err == nil && served:
		follow.setLanded(store, repoId)
		follow.setBehind(store, key, false)
		return self.hosted.RoundTrip(request)
	case err == nil:
		follow.setBehind(store, key, true)
	case !storageFollowedAnswered(err):
		// evs cannot be asked now. It may have said before that the repo is not there, but the repo may have come since, so
		// nothing is written to its keys at the holder. Nor does the hosted gkm's answer tell, on an app's first call too:
		// its refusal of a repo still to come would read as one of no right
		closeRequestBody(request)
		if wait := storageFollowedKeysWait(request, err); wait != nil {
			return wait, nil
		}
		return nil, err
	default:
		follow.setBehind(store, key, false)
	}
	// evs does not say, as to a device that only deposits in the repo: the hosted gkm's word that the repo is not there holds
	var refused *http.Response
	if !follow.asksFirst(store, key) {
		response, err := self.hosted.RoundTrip(request)
		if err != nil || response.StatusCode != http.StatusNotFound {
			return response, err
		}
		refused = response
	}
	left, leftErr := self.askLeft(sidecar, store, request)
	if leftErr == nil {
		if !storageFollowedKeysRefused(left) && !storageFollowedDeviceRefused(left) {
			if refused != nil {
				refused.Body.Close()
			}
			closeRequestBody(request)
			return left, nil
		}
		left.Body.Close()
	}
	if err := request.Context().Err(); err != nil {
		if refused != nil {
			refused.Body.Close()
		}
		closeRequestBody(request)
		return nil, err
	}
	if refused == nil {
		// a repo made since, whose first keys are on their way to the hosted store, is not the holder's either
		if refused, err = self.hosted.RoundTrip(request); err != nil {
			return nil, err
		}
	}
	if !storageFollowedKeysRefused(refused) || !sidecar.logNamesRepo(repoId) {
		return refused, nil
	}
	switch {
	case leftErr != nil:
		// away, or gone with the call in hand, which it may have done
		refused.Body.Close()
		return nil, leftErr
	case self.leftWithholds(sidecar, store, repoId, left, request):
		// the repo is there, on its way, as an evs call says of it
		refused.Body.Close()
		return nil, sidecar.stillMoving(store)
	}
	return refused, nil
}

// Whether left, the old holder's gkm's refusal of request, is of the device that asks or of a repo that left, and not of what
// is asked. A 401 is. A 403 is also gkm's for a call that its checks refuse, which the flow that made the call has to read as
// such, so the holder's evs says whether that store still has the repo for this device.
func (self *storageFollowTransport) leftWithholds(sidecar *Sidecar, store StorageStoreRef, repoId Id, left *http.Response, request *http.Request) bool {
	if left.StatusCode != http.StatusForbidden {
		return left.StatusCode == http.StatusUnauthorized && !sidecar.repoMadeSinceAdmission(repoId)
	}
	read, err := http.NewRequestWithContext(request.Context(), http.MethodGet, StorageServiceUrl+storageFollowedRepoPath+evsUrlId(repoId)+"/refs", nil)
	if err != nil {
		return false
	}
	answer, err := self.askLeft(sidecar, store, read)
	if err != nil {
		return false
	}
	defer answer.Body.Close()
	gone, err := self.gone(answer)
	// one that was never there is a repo made since, whose keys are the hosted store's to refuse
	return err == nil && gone && answer.StatusCode != http.StatusNotFound &&
		!(answer.StatusCode == http.StatusUnauthorized && sidecar.repoMadeSinceAdmission(repoId))
}

// See the file header's hints row: a lease, or the end of one, in a repo that the hosted store does not hold yet goes to the
// old holder as well. The answer stays the hosted store's, so the caller goes on asking until the repo came.
func (self *storageFollowTransport) leaseRoundTrip(sidecar *Sidecar, store StorageStoreRef, request *http.Request) (*http.Response, error) {
	response, err := self.hosted.RoundTrip(request)
	if err != nil || request.Method == http.MethodGet ||
		response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusConflict {
		return response, err
	}
	// read whole, so that it stands whatever the holder takes of the call's time
	if _, err := self.refusal(response); err != nil {
		response.Body.Close()
		return nil, err
	}
	absent, err := self.absent(response, storageRefHosted(sidecar.currentStoreRef()))
	if err != nil {
		response.Body.Close()
		return nil, err
	}
	if absent {
		if left, err := self.askLeft(sidecar, store, request); err == nil {
			left.Body.Close()
		}
	}
	return response, nil
}

// See the file header's reads row. A request whose body cannot be sent again goes to the hosted store alone.
func (self *storageFollowTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	sidecar := self.sidecar.Value()
	key := storageFollowedCall(request.Method, request.URL.Path)
	keysRepoId, keys := gkmCallRepo(request.Context())
	leases := strings.HasSuffix(request.URL.Path, storageFollowedLeasesPath)
	if sidecar == nil || key == "" && !keys && !leases || request.Body != nil && request.GetBody == nil {
		return self.hosted.RoundTrip(request)
	}
	store, followed := sidecar.storeFollowed()
	if !followed {
		response, err := self.hosted.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		begins, came, err := self.beginsToFollow(sidecar, key, request, response)
		if err == nil && !begins && !came {
			var arriving bool
			if arriving, came, err = self.stillArriving(sidecar, key, leases, request, response); err == nil && !arriving && !came {
				return response, nil
			}
			if arriving {
				response.Body.Close()
				return nil, &EvsHolderOfflineError{Since: sidecar.clock.Now(), Err: errStorageStillMoving, Moving: true}
			}
		}
		response.Body.Close()
		if err != nil {
			if wait := storageFollowedKeysWait(request, err); keys && wait != nil {
				return wait, nil
			}
			return nil, err
		}
		if came {
			return self.askHostedLanded(sidecar, request, self.askHostedAgain)
		}
		again, err := storageFollowedAgain(request)
		if err != nil {
			return nil, err
		}
		return self.RoundTrip(again)
	}
	if keys {
		return self.keysRoundTrip(sidecar, store, keysRepoId, request)
	}
	if leases {
		return self.leaseRoundTrip(sidecar, store, request)
	}
	follow := sidecar.storageFollow()
	repoId, err := ParseId(strings.TrimPrefix(key, storageFollowedRepoPath))
	if err != nil {
		return self.hosted.RoundTrip(request)
	}
	if follow.hasLanded(store, repoId) {
		return self.askHostedLanded(sidecar, request, self.hosted.RoundTrip)
	}
	planned, absent := storageRefHosted(sidecar.currentStoreRef()), false
	if sidecar.madeRepoHosted(repoId) {
		response, err := self.hosted.RoundTrip(request)
		if err != nil || !planned || response.StatusCode != http.StatusConflict {
			return response, err
		}
		reply, err := self.refusalReply(response)
		if err != nil {
			response.Body.Close()
			return nil, err
		}
		if reply.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_MOVED && !storageFollowedArrives(reply) {
			return response, nil
		}
		response.Body.Close()
		if !sidecar.noteNetworkStoreUsed() {
			return nil, sidecar.stillMoving(store)
		}
		again, err := storageFollowedAgain(request)
		if err != nil {
			return nil, err
		}
		return self.RoundTrip(again)
	}
	if planned && follow.asksFirst(store, key) {
		// asked by a call of its own, which carries no body. A holder that came back from an older copy of its store takes
		// writes to a repo that left it, and one that is off must keep nobody from a repo that moved
		served, err := self.serves(sidecar, request.Context(), repoId)
		if err == nil && served {
			follow.setLanded(store, repoId)
			follow.setBehind(store, key, false)
			return self.askHostedLanded(sidecar, request, self.hosted.RoundTrip)
		}
		// where evs does not say, its answer to the call itself does
		absent = err == nil
	}
	var refused *http.Response
	if !absent {
		response, err := self.hosted.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		if absent, err = self.absent(response, planned); err != nil {
			response.Body.Close()
			return nil, err
		}
		if absent && response.StatusCode == http.StatusNotFound {
			// a repo that is there answers so for what it does not have, a snapshot or an object, and no holder is asked for
			// it. It may have come only since that answer, so the call goes there once more
			if served, err := self.serves(sidecar, request.Context(), repoId); err == nil && served {
				follow.setLanded(store, repoId)
				response.Body.Close()
				return self.askHostedLanded(sidecar, request, self.askHostedAgain)
			}
		}
		if !absent {
			return response, nil
		}
		refused = response
	}
	left, err := self.askLeft(sidecar, store, request)
	if err != nil {
		if refused != nil && request.Context().Err() == nil && !sidecar.logNamesCallRepo(request, repoId) {
			return refused, nil
		}
		// the repo is one of the network's, and its content is where nobody answers now. A holder that ended the call without
		// an answer may have done what it asked, so that is no refusal either
		if refused != nil {
			refused.Body.Close()
		}
		closeRequestBody(request)
		if offline, away := EvsHolderOfflineOf(err); away {
			leaving := *offline
			leaving.Left = true
			err = &leaving
		}
		return nil, err
	}
	gone, err := self.gone(left)
	madeSince := left.StatusCode == http.StatusUnauthorized && sidecar.repoMadeSinceAdmission(repoId)
	if err == nil && gone && !madeSince && storageFollowedDeviceRefused(left) && sidecar.logNamesCallRepo(request, repoId) {
		// the hosted store refused this device no right, neither the call nor the ask ahead of it, and the holder judges by a
		// log that stopped as its move began, before this device or its right came: the repo is there, on its way
		left.Body.Close()
		if refused != nil {
			refused.Body.Close()
		}
		closeRequestBody(request)
		return nil, sidecar.stillMoving(store)
	}
	if err != nil || gone {
		left.Body.Close()
		follow.setBehind(store, key, false)
		switch {
		case left.StatusCode == http.StatusConflict:
			// the repo moved after the hosted store had said that it is not there
			if refused != nil {
				refused.Body.Close()
			}
			closeRequestBody(request)
			return self.askHostedMoved(sidecar, store, repoId, planned, request)
		case refused == nil:
			return self.hosted.RoundTrip(request)
		}
		return refused, nil
	}
	if refused != nil {
		refused.Body.Close()
	}
	closeRequestBody(request)
	follow.setBehind(store, key, true)
	return left, nil
}

// Sends the hosted store a call on a repo that has moved there, as its old holder says. An answer that the repo is not there,
// or is arriving, is an earlier one that a process of that store still keeps, or is of what the repo lacks.
func (self *storageFollowTransport) askHostedMoved(sidecar *Sidecar, store StorageStoreRef, repoId Id, planned bool, request *http.Request) (*http.Response, error) {
	response, err := self.askHostedAgain(request)
	if err != nil {
		return nil, err
	}
	absent, err := self.absent(response, planned)
	if err != nil {
		response.Body.Close()
		return nil, err
	}
	if !absent || !sidecar.logNamesCallRepo(request, repoId) {
		return response, nil
	}
	if storageFollowedDelete(request, repoId) || sidecar.restoresDeletedRepo(request, repoId) {
		// evs answers the deletion of a repo that it holds, deleted already or not, and its restore, so this is the earlier
		// answer
		response.Body.Close()
		return nil, sidecar.stillMoving(store)
	}
	served, err := self.serves(sidecar, request.Context(), repoId)
	if err != nil && storageFollowedAnswered(err) {
		// evs does not say, as to a device that only deposits in the repo: its answer to the call itself holds
		return response, nil
	}
	response.Body.Close()
	if err == nil && served {
		sidecar.storageFollow().setLanded(store, repoId)
		return self.askHostedLanded(sidecar, request, self.askHostedAgain)
	}
	if err := request.Context().Err(); err != nil {
		// the caller took the call back, which tells nothing of the repo
		return nil, err
	}
	return nil, sidecar.stillMoving(store)
}

// Sends the hosted store, by ask, a call on a repo that it was seen to serve. Each of its processes keeps for some seconds
// what it read of a repo, so the one that this call comes to can still say that the repo is arriving, which it no longer is:
// the call says that the repo is still moving, which holds a write for later, where that refusal ends it. An answer that the
// repo moved stands, since a move down that began since says so too, and the client follows it, and so does a restore's.
func (self *storageFollowTransport) askHostedLanded(sidecar *Sidecar, request *http.Request, ask func(request *http.Request) (*http.Response, error)) (*http.Response, error) {
	response, err := ask(request)
	if err != nil || storageFollowedRestore(request) {
		return response, err
	}
	arriving, err := self.arriving(response)
	if err != nil {
		response.Body.Close()
		return nil, err
	}
	store := sidecar.storageFollow().landedFrom()
	if !arriving || store.HolderId == nil {
		return response, nil
	}
	response.Body.Close()
	return nil, sidecar.stillMoving(store)
}

// Sends the hosted store a call that it has answered once, with its body from the start.
func (self *storageFollowTransport) askHostedAgain(request *http.Request) (*http.Response, error) {
	again, err := storageFollowedAgain(request)
	if err != nil {
		return nil, err
	}
	return self.hosted.RoundTrip(again)
}

// A call that was sent once, to send again with its body from the start.
func storageFollowedAgain(request *http.Request) (*http.Request, error) {
	again := request.Clone(request.Context())
	if request.GetBody != nil {
		var err error
		if again.Body, err = request.GetBody(); err != nil {
			return nil, err
		}
	}
	return again, nil
}

// See the file header's arrives row: whether response, the hosted store's to a call that follows no move, is that of a repo
// which the move of an island has yet to bring. evs's own answer, to a call on key's repo or for a lease, says so itself; a
// refused call on a repo's keys has evs asked, and so has one that found nothing in a repo still to be placed there: came is
// whether it stands there after all, whose own answer the call is to get.
func (self *storageFollowTransport) stillArriving(
	sidecar *Sidecar, key string, leases bool, request *http.Request, response *http.Response,
) (arriving bool, came bool, err error) {
	follow := sidecar.storageFollow()
	if repoId, keys := gkmCallRepo(request.Context()); keys {
		if !storageFollowedKeysRefused(response) || follow.isStanding(repoId) || !sidecar.logNamesRepo(repoId) || sidecar.logNamesStoreIndexer() {
			return false, false, nil
		}
		// where evs cannot be asked now, the refusal stands and a later one has it asked again
		arrives, stands := self.arrives(sidecar, request.Context(), repoId)
		if stands {
			follow.setStanding(repoId, true)
		}
		return arrives || !stands && sidecar.repoLeftOnIsland(repoId, false), false, nil
	}
	if key != "" && response.StatusCode == http.StatusNotFound {
		repoId, err := ParseId(strings.TrimPrefix(key, storageFollowedRepoPath))
		if err != nil || follow.isStanding(repoId) || sidecar.logNamesStoreIndexer() ||
			!sidecar.repoLeftOnIsland(repoId, sidecar.restoresDeletedRepo(request, repoId)) {
			return false, false, nil
		}
		if _, stands := self.arrives(sidecar, request.Context(), repoId); stands {
			follow.setStanding(repoId, true)
			return false, true, nil
		}
		return true, false, nil
	}
	if key == "" && !leases || response.StatusCode != http.StatusConflict {
		return false, false, nil
	}
	reply, err := self.refusalReply(response)
	if err != nil || !storageFollowedArrives(reply) || sidecar.logNamesStoreIndexer() {
		return false, false, err
	}
	if repoId, err := ParseId(strings.TrimPrefix(key, storageFollowedRepoPath)); err == nil {
		// it stood here once, moved down and comes back
		follow.setStanding(repoId, false)
	}
	return true, false, nil
}

// Whether evs's refusal says that the move of its whole store is to bring the repo there.
func storageFollowedArrives(reply *protocol.EvsRefusalReply) bool {
	return reply.GetCode() == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING && reply.GetArriving()
}

// See the file header's joined row: whether response, the hosted store's to a call on key's repo or on a repo's keys, has
// this device follow the move of the store that the log names. came is whether the repo came to the hosted store after that
// answer, which is not the call's then.
func (self *storageFollowTransport) beginsToFollow(sidecar *Sidecar, key string, request *http.Request, response *http.Response) (begins bool, came bool, err error) {
	repoId, keys := gkmCallRepo(request.Context())
	if keys && !storageFollowedKeysRefused(response) ||
		!keys && (key == "" || response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusConflict) {
		return false, false, nil
	}
	if !keys {
		if repoId, err = ParseId(strings.TrimPrefix(key, storageFollowedRepoPath)); err != nil {
			return false, false, nil
		}
	}
	deleted := !keys && (storageFollowedDelete(request, repoId) || sidecar.restoresDeletedRepo(request, repoId))
	store, over, named := sidecar.storeLeftByLog(repoId, deleted)
	if !named {
		return false, false, nil
	}
	arriving := false
	if !keys {
		if arriving, err = self.arriving(response); err != nil {
			return false, false, err
		}
	}
	if arriving && sidecar.storageFollow().hasCome(store, repoId) {
		// see askHostedLanded
		if storageFollowedRestore(request) {
			return false, false, nil
		}
		return false, false, sidecar.stillMoving(store)
	}
	follow, made := sidecar.storageFollow(), sidecar.madeRepoHosted(repoId)
	moved := false
	switch {
	case !keys && response.StatusCode == http.StatusConflict:
		reply, err := self.refusalReply(response)
		if err != nil {
			return false, false, err
		}
		// what moved down once and is to come back, whatever is known of the move up before that. Any other that is arriving
		// is no more there yet than one that is not there
		moved = reply.GetCode() == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED || made && storageFollowedArrives(reply)
		if !moved && !arriving {
			return false, false, nil
		}
		if moved && !sidecar.noteNetworkStoreUsed() {
			return false, false, sidecar.stillMoving(store)
		}
	case keys && (over || made) && !follow.hasLanded(store, repoId):
		// the hosted gkm names no move, so evs says whether this is such a repo
		if moved, err = sidecar.repoMovedDown(request.Context(), store, repoId, self.moved); err != nil {
			return false, false, err
		}
	}
	if moved {
		return true, false, sidecar.followStoreOfAbsentRepo(store)
	}
	if over || made || follow.hasLanded(store, repoId) {
		return false, false, nil
	}
	if deleted {
		// a repo that is there never answers its own deletion so, nor its restore, and one that the log marks deleted serves no
		// read to ask by
		return true, false, sidecar.followStoreOfAbsentRepo(store)
	}
	served, err := self.serves(sidecar, request.Context(), repoId)
	switch {
	case err == nil && served:
		// a repo that is there answers so for what it does not have, or it came only since
		follow.setLanded(store, repoId)
		return false, true, nil
	case err != nil && storageFollowedAnswered(err):
		return false, false, nil
	case err != nil:
		return false, false, err
	}
	return true, false, sidecar.followStoreOfAbsentRepo(store)
}

// The network store whose holder the verified log still names, on a device that uses the hosted store, where the log names
// repoId as well, for a call that deletes or restores the repo (deleted) also as one deleted already; over is whether that
// store's move up is known to have ended. False for none, and for this device's own.
func (self *Sidecar) storeLeftByLog(repoId Id, deleted bool) (store StorageStoreRef, over bool, named bool) {
	state, err := self.verifiedConfigState()
	identity := self.currentIdentity()
	if err != nil || identity == nil || !storageFollowedRepoStands(state.Repo(repoId)) && !(deleted && state.Repo(repoId) != nil) {
		return StorageStoreRef{}, false, false
	}
	indexer, designated := state.StoreIndexer()
	if !designated || indexer.SidecarId == identity.SidecarId || !storageRefHosted(self.currentStoreRef()) {
		return StorageStoreRef{}, false, false
	}
	if _, standing := state.standingSidecar(indexer.SidecarId, max(state.timeMs, self.clock.Now().UnixMilli())); !standing {
		return StorageStoreRef{}, false, false
	}
	if inUse, initialized := self.storageJoinInUse(); !initialized || !storageRefHosted(inUse) {
		return StorageStoreRef{}, false, false
	}
	holderId := indexer.SidecarId
	store = StorageStoreRef{
		Mode: StorageModeNetwork, HolderId: &holderId, Name: self.storageHolderConfigName(holderId), GenesisSha256: bytes.Clone(state.genesisChain[:]),
	}
	record, err := self.storageStateRecord()
	if err != nil {
		return StorageStoreRef{}, false, false
	}
	if ended := record.StoreFollowOver; ended != nil {
		over = storageSameStore(StorageStoreRef(*ended), store) && (len(ended.GenesisSha256) == 0 || bytes.Equal(ended.GenesisSha256, store.GenesisSha256))
	}
	return store, over, true
}

// Has this device follow store's move from here on, as one that went over in the middle of it does. False where that was not
// kept.
func (self *Sidecar) beginStoreFollowed(store StorageStoreRef) bool {
	begun := storageStateStoreRef(store)
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreFollowed == nil {
			if record.usedNoNetworkStore() {
				used := false
				record.NetworkStoreUsed = &used
			}
			record.StoreFollowed, record.StoreFollowedHeardMs, record.StoreFollowOver = begun.clone(), self.clock.Now().UnixMilli(), nil
		}
	}); err != nil {
		self.log.Warningf("[storage]the store that still moves up was not kept: %s", err)
		return false
	}
	self.storageFollow().beginAgain()
	if storageStoreLeft != nil {
		storageStoreLeft(self)
	}
	return true
}

// beginStoreFollowed for a call on a repo that the hosted store does not hold and store may. Where the following was not kept,
// as on a full disk, the call says that the repo is still moving: the hosted store's word that there is none would have a
// deletion taken for done, and the repo's keys dropped, with its content still at the holder.
func (self *Sidecar) followStoreOfAbsentRepo(store StorageStoreRef) error {
	if !self.beginStoreFollowed(store) {
		return self.stillMoving(store)
	}
	return nil
}

// Closes a request's body as a RoundTripper that sent a copy of it must.
func closeRequestBody(request *http.Request) {
	if request.Body != nil {
		request.Body.Close()
	}
}

// Sends request to the holder of the store left, which judges its peer: no token of the hosted store's goes with it (I-7).
func (self *storageFollowTransport) askLeft(sidecar *Sidecar, store StorageStoreRef, request *http.Request) (*http.Response, error) {
	handle := sidecar.StoreHandle(store)
	if err := handle.Err(); err != nil {
		return nil, err
	}
	endpoint := handle.Evs()
	base, err := url.Parse(endpoint.Url)
	if err != nil {
		return nil, err
	}
	asked := request.Clone(request.Context())
	asked.URL.Scheme, asked.URL.Host, asked.Host = base.Scheme, base.Host, ""
	asked.URL.Path = asked.URL.Path[storageServicePathAt(asked.URL.Path):]
	asked.URL.RawPath = ""
	for _, name := range []string{"Authorization", "DPoP", "Cookie"} {
		asked.Header.Del(name)
	}
	if request.GetBody != nil {
		if asked.Body, err = request.GetBody(); err != nil {
			return nil, err
		}
	}
	return endpoint.Transport.RoundTrip(asked)
}

// Where a hosted url's path becomes the route a held store serves.
func storageServicePathAt(path string) int {
	for _, prefix := range []string{"/evs/v1/", "/gkm/"} {
		if at := strings.Index(path, prefix); 0 <= at {
			return at
		}
	}
	return 0
}

// What a call on a repo says that the followed store still has to bring up, where its holder does not serve this device.
func (self *Sidecar) stillMoving(store StorageStoreRef) error {
	return &EvsHolderOfflineError{HolderId: *store.HolderId, Holder: store.Name, Since: self.clock.Now(), Err: errStorageStillMoving, Moving: true}
}

// Whether the network's log names a store indexer.
func (self *Sidecar) logNamesStoreIndexer() bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	_, designated := state.StoreIndexer()
	return designated
}

// Whether the network's log names the repo, and it is not deleted.
func (self *Sidecar) logNamesRepo(repoId Id) bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	return storageFollowedRepoStands(state.Repo(repoId))
}

// Keeps that the network's store was at home at some time since this device made its repos, whether or not its clients were
// there then: the hosted store said that a repo moved there. False where that was not kept.
func (self *Sidecar) noteNetworkStoreUsed() bool {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		used := true
		record.NetworkStoreUsed = &used
	}); err != nil {
		self.log.Warningf("[storage]that the network's store was at home was not kept: %s", err)
		return false
	}
	return true
}

// Whether this device made the repo and can have placed it in the hosted store alone (the file header's own row).
func (self *Sidecar) madeRepoHosted(repoId Id) bool {
	record, err := self.storageStateRecord()
	identity := self.currentIdentity()
	if err != nil || identity == nil || !record.usedNoNetworkStore() {
		return false
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	return storageRepoMadeBy(state.Repo(repoId), identity.SidecarId)
}

// Whether the log's rows show that sidecarId made the repo.
func storageRepoMadeBy(repo *protocol.AclRepo, sidecarId Id) bool {
	// a repo's creation is its first admin row, its signer's own: an admin that another one added made nothing
	var first *protocol.AclRepoAdminRow
	for _, admin := range repo.GetAdmins() {
		if first == nil || admin.GetAt() < first.GetAt() {
			first = admin
		}
	}
	return first != nil && bytes.Equal(first.GetSidecarId(), sidecarId.Bytes()) && bytes.Equal(first.GetSigner(), first.GetSidecarId())
}

// Whether the log shows the repo made after this device's admission. Asked of a repo that a store refuses this device for its
// admission: the log that store goes by ends before both, so it never had the repo. A repo that a holder of its keys has left
// since may have lost the row that its creation made, by which its other rows would date it too late, so it is taken for older.
func (self *Sidecar) repoMadeSinceAdmission(repoId Id) bool {
	state, err := self.verifiedConfigState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return false
	}
	repo, row := state.Repo(repoId), state.SidecarRow(identity.SidecarId)
	return row != nil && len(repo.GetAdmins()) != 0 && repo.GetHoldersShrunkAt() == 0 && row.GetAdmittedAt() < directoryRepoCreatedAt(repo)
}

// Whether a repo of the hosted store's went down with the network's store since and is still to come back, as moved asks the
// hosted store. It is kept, so from then on a repo that this device made is looked for as any other. Where it cannot be, as
// on a full disk, the repo is said to be still moving.
func (self *Sidecar) repoMovedDown(
	ctx context.Context, store StorageStoreRef, repoId Id, moved func(sidecar *Sidecar, ctx context.Context, repoId Id) (bool, error),
) (bool, error) {
	went, err := moved(self, ctx, repoId)
	if err != nil || !went {
		return false, err
	}
	if !self.noteNetworkStoreUsed() {
		return false, self.stillMoving(store)
	}
	return true, nil
}

// logNamesRepo for a call on the repo. The DELETE of the repo itself goes out once the log took the repo's deletion, for the
// content that the deleted row still names: a store that never held it does not answer for the one that does. Nor does it
// for the restore of a deleted one.
func (self *Sidecar) logNamesCallRepo(request *http.Request, repoId Id) bool {
	if self.logNamesRepo(repoId) || self.restoresDeletedRepo(request, repoId) {
		return true
	}
	if !storageFollowedDelete(request, repoId) {
		return false
	}
	state, err := self.verifiedConfigState()
	return err == nil && state.Repo(repoId) != nil
}

// Whether a call is the DELETE of the repo itself (§11.12), and of nothing in it.
func storageFollowedDelete(request *http.Request, repoId Id) bool {
	return request.Method == http.MethodDelete && strings.HasSuffix(request.URL.Path, storageFollowedRepoPath+evsUrlId(repoId))
}

// Whether a call is the restore of a repo (§11.12). evs reads the repo's state from its cluster for it, so what it says is no
// earlier answer that a process keeps, and the re-seed of a store goes on by its word that the repo has no keys yet
// (ReseedPlace).
func storageFollowedRestore(request *http.Request) bool {
	key := storageFollowedCall(request.Method, request.URL.Path)
	return key != "" && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, key+"/restore")
}

// Whether a call is the restore of a repo that the log has as deleted, and not for good: evs is asked for it before the log
// is.
func (self *Sidecar) restoresDeletedRepo(request *http.Request, repoId Id) bool {
	if !storageFollowedRestore(request) {
		return false
	}
	state, err := self.verifiedConfigState()
	return err == nil && storageSecondDeleted(state.Repo(repoId)) && !state.Repo(repoId).GetDeletion().GetNow()
}

// Whether a repo's row names content that has to be somewhere: one there, and not deleted.
func storageFollowedRepoStands(repo *protocol.AclRepo) bool {
	return repo != nil && (repo.GetDeletion() == nil || repo.GetDeletion().GetRestoredAt() != 0)
}

// Starts anew where store is another than the one followed before. Another name makes it no other store: the config head
// that names its holder may be read only later, and a person may name the holder anew. Under stateLock.
func (self *storageFollow) followWithLock(store StorageStoreRef) {
	named := store
	named.Name = self.store.Name
	if self.store.Equal(named) {
		self.store.Name = cmp.Or(store.Name, self.store.Name)
		return
	}
	self.store = store.clone()
	self.behind, self.landed, self.came = map[string]bool{}, map[Id]bool{}, nil
	self.held, self.done, self.retry, self.silentSince = nil, nil, 0, time.Time{}
	if store.HolderId != nil {
		self.holderId = *store.HolderId
	}
}

// This device left the store for the hosted one just now. Where it followed the same store before, and that store moved down
// and up again since, what the hosted store held then says nothing of what it holds now; the holder's last list stays, which
// may be of this move already. Called with the tracker's stateLock held, so it takes none but its own.
func (self *storageFollow) beginAgain() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.behind, self.landed, self.came = map[string]bool{}, map[Id]bool{}, nil
	self.retry, self.silentSince = 0, time.Time{}
	self.changeWithLock()
}

var _ storageStoreFollower = (*storageFollow)(nil)

// Closes as this device begins or ends to follow a move.
func (self *storageFollow) changes() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.changed
}

// Tells those that wait on changes. Under stateLock.
func (self *storageFollow) changeWithLock() {
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// Whether the old holder answered for key last.
func (self *storageFollow) asksFirst(store StorageStoreRef, key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	return self.behind[key]
}

// Whether the hosted store was seen to hold the repo.
func (self *storageFollow) hasLanded(store StorageStoreRef, repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	return self.landed[repoId]
}

// Whether the hosted store was seen to hold the repo in this move, or by the end of the last one where that is over: its word
// that the repo is arriving is an earlier one.
func (self *storageFollow) hasCome(store StorageStoreRef, repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	return self.landed[repoId] || self.came[repoId]
}

// The store that the repos seen at the hosted store came from.
func (self *storageFollow) landedFrom() StorageStoreRef {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.store.clone()
}

// Notes that the hosted store holds the repo, which no later call takes back.
func (self *storageFollow) setLanded(store StorageStoreRef, repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	self.landed[repoId] = true
}

// Whether the hosted evs was seen to serve or refuse the repo while this device followed no move.
func (self *storageFollow) isStanding(repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stands[repoId]
}

// Notes that the hosted evs serves or refuses the repo, or that a move is to bring it there again.
func (self *storageFollow) setStanding(repoId Id, stands bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if stands {
		self.stands[repoId] = true
	} else {
		delete(self.stands, repoId)
	}
}

// Notes whether the old holder answered for key.
func (self *storageFollow) setBehind(store StorageStoreRef, key string, behind bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	if behind {
		self.behind[key] = true
	} else {
		delete(self.behind, key)
	}
}

// Whether migration is the move that takes store up whole.
func (self *SidecarMigration) movesUp(store StorageStoreRef) bool {
	if !self.Whole || !storageSameStore(self.Source, store) || len(store.GenesisSha256) != 0 && len(self.Source.GenesisSha256) != 0 &&
		!bytes.Equal(self.Source.GenesisSha256, store.GenesisSha256) {
		return false
	}
	if self.Destination != nil {
		return storageRefHosted(*self.Destination)
	}
	for _, destination := range self.Destinations {
		if storageRefHosted(destination) {
			return true
		}
	}
	return false
}

// The driver of the store followed: every call to its holder under the mark network, and the list, where the holder's store
// closed since, under the mark moved.
func (self *Sidecar) followedStoreDriver(store StorageStoreRef) (*StorageMigrateDriver, error) {
	driver, err := self.StorageMigrateDriverFor(store)
	if err != nil {
		return nil, err
	}
	driver.closed = func() (*StorageMigrateDriver, error) {
		holder, err := self.storageRemoteHolder(store)
		if err != nil {
			return nil, err
		}
		holder.Mark = SocketStoreAppModeMoved
		closed, err := self.storeTracker().remoteStore(self, holder, store.Name)
		if err != nil {
			return nil, err
		}
		return NewStorageMigrateDriver(
			StorageEndpoint{Url: StorageServiceUrl, Transport: closed.transport, PeerAuthenticated: true}, self.storageMigrateSettings())
	}
	return driver, nil
}

// What this device shows of a holder's list: the list, or its error's stand-in where the holder is the one of a store this
// device left in the middle of its move.
func (self *Sidecar) noteHeldMigrations(held []*SidecarMigration, err error) []*SidecarMigration {
	if store, followed := self.storeFollowed(); followed {
		return self.noteFollowedMigrations(store, held, err)
	}
	if inUse, initialized := self.storageJoinInUse(); err == nil && initialized && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil {
		// this device may go over to the hosted store before it asks again, with the holder away
		follow := self.storageFollow()
		follow.stateLock.Lock()
		defer follow.stateLock.Unlock()
		follow.followWithLock(inUse)
		follow.held = cloneStorageMigrations(held)
	}
	return held
}

// Takes what the followed store's holder listed, or its error, and answers what this device shows: the holder's list, or
// its last one while it does not answer. The end of the move ends the following.
func (self *Sidecar) noteFollowedMigrations(store StorageStoreRef, held []*SidecarMigration, err error) []*SidecarMigration {
	follow := self.storageFollow()
	if errors.Is(err, errStorageStoreMovedUp) {
		self.endStoreFollowed(store, follow.landedMove(store))
		return nil
	}
	if err != nil || !slices.ContainsFunc(held, func(migration *SidecarMigration) bool { return migration.movesUp(store) }) {
		// a holder that no longer names the move says no more of it than one that is away
		follow.stateLock.Lock()
		defer follow.stateLock.Unlock()
		follow.followWithLock(store)
		if len(follow.held) == 0 {
			return held
		}
		return cloneStorageMigrations(follow.held)
	}
	var done *SidecarMigration
	changed := func() bool {
		follow.stateLock.Lock()
		defer follow.stateLock.Unlock()
		follow.followWithLock(store)
		before := storageMigrationsWord(follow.held)
		follow.held, follow.retry = cloneStorageMigrations(held), 0
		for _, migration := range held {
			if migration.movesUp(store) && migration.State == SidecarMigrationDone {
				done = migration.clone()
			}
		}
		return before != storageMigrationsWord(held)
	}()
	if done != nil {
		self.endStoreFollowed(store, done)
	} else if changed {
		self.storageFollowMoved()
	}
	return held
}

// What a bar shows of migrations, to tell a list that moved from one that did not.
func storageMigrationsWord(migrations []*SidecarMigration) string {
	words := &strings.Builder{}
	for _, migration := range migrations {
		fmt.Fprintf(words, "%s %s %d;", migration.MigrationId, migration.State, len(migration.Clashes))
		for _, repo := range migration.Repos {
			fmt.Fprintf(words, "%s ", repo.Step)
		}
	}
	return words.String()
}

// Copies a list of migrations.
func cloneStorageMigrations(migrations []*SidecarMigration) []*SidecarMigration {
	copied := make([]*SidecarMigration, 0, len(migrations))
	for _, migration := range migrations {
		copied = append(copied, migration.clone())
	}
	return copied
}

// The move this device followed is over: every call is the hosted store's from here on. done is the move as its holder said
// that it ended, or as the hosted store shows it (landedMove); nil where neither is known.
func (self *Sidecar) endStoreFollowed(store StorageStoreRef, done *SidecarMigration) {
	self.leaveStoreFollowed(store, done, true)
}

// Ends the following of store's move. over is whether the move is known to have ended, and not only that nobody tells of it.
func (self *Sidecar) leaveStoreFollowed(store StorageStoreRef, done *SidecarMigration, over bool) {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreFollowed != nil && StorageStoreRef(*record.StoreFollowed).Equal(store) {
			if over {
				record.StoreFollowOver = record.StoreFollowed
			}
			record.StoreFollowed, record.StoreFollowedHeardMs = nil, 0
		}
	}); err != nil {
		// it is asked again at the next pass
		self.log.Warningf("[storage]the end of the store's move was not kept: %s", err)
		return
	}
	follow := self.storageFollow()
	follow.stateLock.Lock()
	follow.followWithLock(store)
	follow.held, follow.done = nil, done
	follow.came = nil
	if over {
		follow.came = follow.landed
	}
	follow.behind, follow.landed = map[string]bool{}, map[Id]bool{}
	follow.changeWithLock()
	follow.stateLock.Unlock()
	self.storeTracker().closeStoresLeft()
	self.storageFollowMoved()
}

// The followed move stands elsewhere, or is over: raises the storage event at which a bar is read again. The state that the
// event carries counts this device's own migrations, so none of its fields says that the holder's moved.
func (self *Sidecar) storageFollowMoved() {
	self.storageJobEnded()
}

// The move this device followed, as its holder said that it ended, while this process runs; false for none.
func (self *Sidecar) followedStoreDone() (*SidecarMigration, Id, bool) {
	follow := self.storageFollow()
	follow.stateLock.Lock()
	defer follow.stateLock.Unlock()
	return follow.done.clone(), follow.holderId, follow.done != nil
}

// Asks how the followed move stands (the file header's asks and over rows), and answers when to ask again; false where this
// device follows none.
func (self *Sidecar) followStoreMove(ctx context.Context, least time.Duration, most time.Duration) (wait time.Duration, follows bool) {
	store, followed := self.storeFollowed()
	if !followed {
		return 0, false
	}
	askCtx, cancel := context.WithTimeout(ctx, least)
	defer cancel()
	answered := false
	driver, err := self.followedStoreDriver(store)
	if err == nil {
		var held []*SidecarMigration
		held, err = driver.Migrations(askCtx)
		self.noteFollowedMigrations(store, held, err)
		for _, migration := range held {
			answered = answered || migration.movesUp(store)
		}
	}
	if _, followed := self.storeFollowed(); !followed {
		return 0, false
	}
	if !answered && self.followedHolderLeft(store) {
		// nobody is left to ask, and nothing of its store to wait for
		self.endStoreFollowed(store, nil)
		return 0, false
	}
	follow := self.storageFollow()
	now := self.clock.Now()
	if err == nil || errors.Is(err, ErrStorageRefused) || errors.Is(err, ErrStorageMigrateDriverAnswer) {
		// a holder that tells this device nothing of the move is there all the same, and its store not closed yet
		self.noteStoreFollowedHeard(now, most)
	}
	first, silent := func() (bool, bool) {
		follow.stateLock.Lock()
		defer follow.stateLock.Unlock()
		follow.followWithLock(store)
		if answered {
			follow.silentSince = time.Time{}
			return false, false
		}
		first := follow.silentSince.IsZero()
		if first {
			follow.silentSince = now
		}
		return first, least <= now.Sub(follow.silentSince)
	}()
	if silent {
		// a holder that ends the move is away for a moment between its two listeners, and says itself how it ended
		// nor has one that takes the ask and never answers it used up the hosted store's time
		landedCtx, cancelLanded := context.WithTimeout(ctx, least)
		defer cancelLanded()
		landed, left, err := self.followedStoreLanded(landedCtx, store)
		if err != nil && ctx.Err() == nil {
			self.log.Infof("[storage]whether the store's move is over is not known yet: %s", err)
		}
		if landed {
			self.leaveStoreFollowed(store, follow.landedMove(store), !left)
			return 0, false
		}
		if err == nil && self.movedAnswerTime() <= now.Sub(self.storeFollowedHeard(now)) {
			// a repo that nobody ever placed, or that was left behind, never comes, and a holder whose move ended tells of it
			// no longer than this. A call on what the hosted store lacks looks for the holder anew (beginsToFollow)
			self.leaveStoreFollowed(store, nil, false)
			return 0, false
		}
	}
	follow.stateLock.Lock()
	defer follow.stateLock.Unlock()
	if answered || first {
		follow.retry = least
	} else {
		follow.retry = min(max(2*follow.retry, least), most)
	}
	return follow.retry, true
}

// The move of store as its holder last listed it, over now that the hosted store holds every repo; nil where none was listed.
func (self *storageFollow) landedMove(store StorageStoreRef) *SidecarMigration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	for _, migration := range self.held {
		if !migration.movesUp(store) {
			continue
		}
		done := migration.clone()
		done.State = SidecarMigrationDone
		for _, repo := range done.Repos {
			if repo.Step != SidecarMigrationStepSkipped {
				repo.Step = SidecarMigrationStepFreed
			}
		}
		return done
	}
	return nil
}

// Whether the network's verified log no longer has the device that held the followed store.
func (self *Sidecar) followedHolderLeft(store StorageStoreRef) bool {
	state, err := self.verifiedConfigState()
	if err != nil || state == nil {
		return false
	}
	_, standing := state.standingSidecar(*store.HolderId, max(state.timeMs, self.clock.Now().UnixMilli()))
	return !standing
}

// When the holder of the followed store last answered, or this device began to follow it: now where a clock set back
// since, or a record from before this was kept, does not say, and from then on.
func (self *Sidecar) storeFollowedHeard(now time.Time) time.Time {
	record, err := self.storageStateRecord()
	if err != nil {
		return now
	}
	if heard := time.UnixMilli(record.StoreFollowedHeardMs); 0 < record.StoreFollowedHeardMs && !now.Before(heard) {
		return heard
	}
	self.keepStoreFollowedHeard(now)
	return now
}

// The holder of the followed store answered just now: kept where it was kept last interval ago, not at each ask.
func (self *Sidecar) noteStoreFollowedHeard(now time.Time, interval time.Duration) {
	if interval <= now.Sub(self.storeFollowedHeard(now)) {
		self.keepStoreFollowedHeard(now)
	}
}

// Keeps now as the time at which that holder was last heard.
func (self *Sidecar) keepStoreFollowedHeard(now time.Time) {
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreFollowed != nil {
			record.StoreFollowedHeardMs = now.UnixMilli()
		}
	}); err != nil {
		self.log.Infof("[storage]when the store's holder was last heard was not kept: %s", err)
	}
}

// Whether the holder's last list says that the move goes on without the repo: the person left it behind, or no device ever
// placed it in the store.
func (self *storageFollow) goesWithout(store StorageStoreRef, repoId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followWithLock(store)
	for _, migration := range self.held {
		if !migration.movesUp(store) {
			continue
		}
		for _, repo := range migration.Repos {
			if repo.RepoId == repoId {
				return repo.Unplaced || repo.Step == SidecarMigrationStepSkipped
			}
		}
	}
	return false
}

// Whether the hosted store holds each repo of the log that this device reads, so nothing of the store left is missing here.
// left is whether that leaves out a repo: one that the holder's last list says the move goes on without, one that this
// device does not read, of which nothing tells here, or one whose deletion may still wait for the holder. It may be let read
// the second later, with the move still on, and asks for the third again.
func (self *Sidecar) followedStoreLanded(ctx context.Context, store StorageStoreRef) (landed bool, left bool, err error) {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil {
		return false, false, err
	}
	acl, err := state.Acl()
	if err != nil {
		return false, false, err
	}
	now := self.clock.Now()
	follow := self.storageFollow()
	for _, repoId := range acl.RepoIds() {
		if repo := acl.Repo(repoId); !storageFollowedRepoStands(repo) {
			left = left || !follow.hasLanded(store, repoId) && self.deletionMayWait(repoId, repo.GetDeletion())
			continue
		}
		if !acl.EvsAccess(AclSubject{Kind: AclSubjectSidecar, Id: identity.SidecarId}, repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead) {
			left = true
			continue
		}
		if follow.hasLanded(store, repoId) {
			continue
		}
		made := self.madeRepoHosted(repoId)
		serves, err := follow.serves(self, ctx, repoId)
		if err != nil && !(made && storageFollowedAnswered(err)) {
			return false, false, err
		}
		if !serves {
			if made {
				// a creation that was cut off is waited for by nobody, and what moved down since is to come back
				moved, err := self.repoMovedDown(ctx, store, repoId, follow.moved)
				if err != nil {
					return false, false, err
				}
				if !moved {
					continue
				}
			}
			if !follow.goesWithout(store, repoId) {
				return false, false, nil
			}
			left = true
			continue
		}
		follow.setLanded(store, repoId)
	}
	return true, left, nil
}

// Whether the deletion of a repo may not have reached the holder of the store that moves up, whose log stopped as the move
// began: one no older than that holder is waited for, of a repo that may be there. With the move taken for over, the hosted
// store's word that it holds no such repo would tell the person who asks for the deletion again that the repo is gone.
func (self *Sidecar) deletionMayWait(repoId Id, deletion *protocol.AclRepoDeletionRow) bool {
	age := time.UnixMilli(self.logClockMs()).Sub(time.UnixMilli(deletion.GetDeletedTimeMs()))
	return age < self.movedAnswerTime() && !self.madeRepoHosted(repoId)
}

// The join's pass for a store that moved up, on the device that followed it and on the one that held it: the wait before the
// next pass, wait at most. Under passLock.
func (self *Sidecar) storageFollowPass(ctx context.Context, wait time.Duration) time.Duration {
	settings, device := self.storageJoinSettings()
	defaults := DefaultSidecarStorageSettings()
	least := cmp.Or(max(settings.HolderRetryInterval, 0), defaults.HolderRetryInterval)
	most := max(least, cmp.Or(max(settings.HolderRetryMaxInterval, 0), defaults.HolderRetryMaxInterval))
	if again, follows := self.followStoreMove(ctx, least, most); follows {
		wait = min(wait, again)
	}
	self.boundStoreMovedUp(most)
	moved := &self.storageJoin().moved
	if err := self.listenMovedStore(ctx, settings, device); err != nil {
		moved.retry = storageListenRetry(moved.retry, settings, device)
		if reason := err.Error(); reason != moved.reason && ctx.Err() == nil {
			moved.reason = reason
			self.log.Infof("[storage]the store that moved up does not answer for its move yet: %s", reason)
		}
		return min(wait, moved.retry)
	}
	moved.retry, moved.reason = 0, ""
	return wait
}

// The store this device held and moved up whole, while it answers for it; false for none.
func (self *Sidecar) storeMovedUp() (StorageStoreRef, bool) {
	record, err := self.storageStateRecord()
	if err != nil || record.StoreMovedUp == nil {
		return StorageStoreRef{}, false
	}
	if self.movedAnswerTime() <= time.UnixMilli(self.logClockMs()).Sub(time.UnixMilli(record.StoreMovedUp.TimeMs)) {
		return StorageStoreRef{}, false
	}
	return StorageStoreRef(record.StoreMovedUp.Store).clone(), true
}

// This device's clock, or the time of the verified log's newest entry where that is later, Unix milliseconds.
func (self *Sidecar) logClockMs() int64 {
	now := self.clock.Now().UnixMilli()
	if state, err := self.verifiedConfigState(); err == nil {
		now = max(now, state.timeMs)
	}
	return now
}

// Holds the end of this device's move up to the log's time where the clock that stamped it was ahead: with it set right, the
// answers would go on for as long as it was ahead beside their own time. A clock behind by less than tolerance comes up to
// the stamp by itself. Where the clock that stamped it was behind the log, the move ended no earlier than the log's newest
// entry then: storeMovedUp counts by the later of the two, and would have the answers end by as much too soon, or at once.
func (self *Sidecar) boundStoreMovedUp(tolerance time.Duration) {
	record, err := self.storageStateRecord()
	if err != nil || record.StoreMovedUp == nil {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return
	}
	bounded := *record.StoreMovedUp
	if bounded.LogTimeMs == 0 {
		bounded.LogTimeMs = state.timeMs
		if self.clock.Now().UnixMilli() < state.timeMs {
			bounded.TimeMs = max(bounded.TimeMs, state.timeMs)
		}
	}
	if tolerance.Milliseconds() < bounded.TimeMs-self.logClockMs() {
		bounded.TimeMs = bounded.LogTimeMs
	}
	if bounded.TimeMs == record.StoreMovedUp.TimeMs && bounded.LogTimeMs == record.StoreMovedUp.LogTimeMs {
		return
	}
	if err := self.updateStorageStateRecord(func(record *StorageStateRecord) {
		if record.StoreMovedUp != nil {
			record.StoreMovedUp.TimeMs, record.StoreMovedUp.LogTimeMs = bounded.TimeMs, bounded.LogTimeMs
		}
	}); err != nil {
		self.log.Infof("[storage]the log's time as the store's move ended was not kept: %s", err)
	}
}

// How long a holder answers how the move of its store up ended.
func (self *Sidecar) movedAnswerTime() time.Duration {
	if settings := self.storageMigrateSettings(); settings != nil && 0 < settings.MovedAnswerTime {
		return settings.MovedAnswerTime
	}
	return DefaultSidecarStorageSettings().Migrate.MovedAnswerTime
}

// The holder's listener for a store that moved up, and the driver's route on its service.
type storageMovedListening struct {
	service     *StorageService
	closeDriver func()
	listener    *StorageListener
	stop        func() bool
	retry       time.Duration
	reason      string
}

// Ends the listener, if any.
func (self *storageMovedListening) closeListener() {
	if self.listener != nil {
		self.stop()
		_ = self.listener.Close()
		self.listener, self.stop = nil, nil
	}
}

// Ends the listener and the driver's route.
func (self *storageMovedListening) close() {
	self.closeListener()
	if self.closeDriver != nil {
		self.closeDriver()
	}
	self.service, self.closeDriver = nil, nil
}

// Listens for the devices that ask how the move of a store this device held ended, while its MovedAnswerTime runs. Under the
// join's passLock.
func (self *Sidecar) listenMovedStore(ctx context.Context, settings *SidecarStorageSettings, device *SidecarStorageDeviceSettings) error {
	moved := &self.storageJoin().moved
	store, movedUp := self.storeMovedUp()
	component := self.storageComponent()
	if !movedUp || component == nil {
		moved.close()
		return nil
	}
	// the store stands open as its move's source, for this device's own calls (storage_component_source.go)
	service := component.sourceService(store)
	if service == nil || service.ctx.Err() != nil {
		moved.close()
		return errors.New("it is not open")
	}
	if moved.service != service {
		moved.close()
		closeDriver, err := self.mountStoreMigrateDriver(service)
		if err != nil {
			return err
		}
		moved.service, moved.closeDriver = service, closeDriver
	}
	if moved.listener != nil {
		select {
		case <-moved.listener.served:
		default:
			moved.listener.StoreChanged()
			return nil
		}
	}
	moved.closeListener()
	if _, err := service.classifier.snapshot(); err != nil {
		return fmt.Errorf("its gate holds no state: %w", err)
	}
	if err := self.storageJoinConnected(service.networkId, self.currentIdentity()); err != nil {
		return err
	}
	listenCtx, cancel := context.WithTimeout(ctx, device.JoinReadTimeout)
	defer cancel()
	listener, err := NewStorageListener(listenCtx, &StorageListenerArgs{
		Sidecar: self, Service: &storageMovedService{service: service}, Mark: SocketStoreAppModeMoved, StoreGenesis: store.GenesisSha256,
		Settings: settings,
	})
	if err != nil {
		return err
	}
	moved.listener = listener
	moved.stop = context.AfterFunc(service.ctx, func() { _ = listener.Close() })
	return nil
}

// The service of a store that moved up, of which a peer reaches the driver's route alone.
type storageMovedService struct {
	service *StorageService
}

// Serves the stream with its peer marked as one of a store that moved up.
func (self *storageMovedService) ServeStream(ctx context.Context, conn net.Conn, peer *StoragePeer) error {
	if peer != nil {
		peer = peer.clone()
		peer.moved = true
	}
	return self.service.ServeStream(ctx, conn, peer)
}

// The service's own judgment of the peer.
func (self *storageMovedService) ClassifyCaller(peer *StoragePeer) (*StoragePeer, error) {
	return self.service.ClassifyCaller(peer)
}

// Mounts on the service itself.
func (self *storageMovedService) Mount(pattern string, access StorageRouteAccess, handler http.Handler) error {
	return self.service.Mount(pattern, access, handler)
}
