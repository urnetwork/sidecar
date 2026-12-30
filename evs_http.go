// The client's transport to evs (§11.20's routes), on every leg: net/http over SidecarApi's transport, which dials by
// the client strategy on a connect leg and is fetch in the page Worker, behind absoluteUrlTransport, so no request
// carries a token anywhere but an absolute evs url (api_transport.go).
//
// Each call presents a service token for evs with the repo scope its route takes (§7.8: repo:<id>:deposit|r|rw|admin),
// from the caller's ServiceToken, which keeps a token at most 10 of its 15 minutes and never across a client
// generation. A token carries one repo scope here, well under the 64 one exchange may ask for. The token goes only
// into the request's Authorization header: never into a url, a reply, an error or a log (I-7). URLs carry opaque ids
// only (I-13), and an error never repeats a url or a body.
//
// Answers map to typed errors: every answer but a 200 is an *EvsError, its code from §11.8's fixed table with
// recorded, retry_after_ms, outcome unknown, the paths a 409 names, needs_format, §20.7's QuotaRefusal and a
// depositor's head, as EvsRefusalReply carries them. A 502 or 504 whose body is not an evs refusal is the lb's
// answer, no answer from evs at all, so its outcome is unknown (QD-758): the lb answers a streamed segment PUT whose
// upstream died so, since it cannot send a body it has begun streaming to another block. A read retries a 429 or a
// 503 that refuses nothing, after retry_after_ms, and hosted evs's answer lost with its connection (storeAnswerLost),
// before its first byte or in its middle (sendRead), after ReadRetryWait, so a clone or a fetch goes on over a network
// that drops, a read of long ranges from where its answer was cut (evs_read_resume.go); a store it never reached it
// reports at once, and what a holder's link lost is the link's to tell (storage_current_remote.go), a read on a stream
// from before the holder restarted going once more on a new one (askStoreAgain), as one does whose answer the link lost
// in its middle, which net/http sends no second time (asksAgain).
// Nothing else retries here, since a push's retries are the push sender's, under its one push id, and the uploads',
// each with its same bytes (§11.8's retry id row).
//
// The one exception is 401 UNAUTHENTICATED, which refuses nothing on any route (§11.20, owner decision 411): the
// token does not authenticate, or a rev/ object voids its client, sidecar or member. Every call drops that token
// (EvsClientArgs.ForgetServiceToken) and goes once more with a new one; a second 401, or no new token, is
// ErrEvsUnauthorized, never an *EvsError, so no caller reads it as 403 SCOPE's state no longer granting the right.
//
// A segment PUT's bytes stream from their source, a blob or a mirror file, from the first byte on each attempt and on
// any retry the transport makes itself, never held whole (R-EVS-14, owner decision 814; a staged segment's 16 KiB is
// the one held), the request's Content-Length their exact count, since evs takes a segment's size from it and refuses a
// body it is not told the length of. A push part's POST streams so too, the part from its blob, and a path-map part's
// request, the part from part/<k> (owner decision 815), each as its protobuf type. A source that fails, a sealed file
// failing its seal among them, or that ends before its count or runs past it, ends the attempt with its own error
// (errEvsRawBodyUnread), whatever came back: it is no answer of evs's, nor the lack of one, so nothing sends it again.
//
// The read reply is a stream of u32be(length) | EvsReadFrame (plan-EVS1-format-bytes#8), which EvsReadFrames reads one
// frame at a time, so a reply of 32 MiB of ranges is never held whole (R-EVS-14), a directory's delta frames folded
// back into its path and an error frame answered as its refusal (QD-662); for a reader that asks, every frame into one
// buffer that each object's body is lent from, never copied (owner decision 814).
//
// A store a device holds (owner decision 816; sidecar_store_handle.go) is reached through the endpoint SetStoreEndpoint
// swaps in, with no token. Where its holder is another device and cannot be reached, the transport's dial answers
// *EvsHolderOfflineError (storage_current_remote.go), which every call here hands on unchanged and never retries:
// EVS_HOLDER_OFFLINE, naming the holder and since when (§11.20; D-SDK-37). A 409 MOVED carries the destination's mode
// in EvsError.MovedTo, which a device follows only to the store its tier or the store's designation names
// (storage_current_switch.go).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The body type of every evs request and answer but a segment PUT's raw bytes.
const evsHttpContentType = "application/x-protobuf"

// The audience prefix and roles of an evs capability scope (§7.8).
const (
	evsScopeRead    = "r"
	evsScopeWrite   = "rw"
	evsScopeAdmin   = "admin"
	evsScopeDeposit = "deposit"
)

var (
	// A method this draft of the client does not build yet: the task that builds it is named in the error, and the
	// call does nothing.
	ErrEvsNotBuilt = errors.New("evs: not built")
	// evs refused the call's token (401 UNAUTHENTICATED) and the new one minted for it too, or no new one could be
	// minted: the token exchange's subject is revoked, or its tokens do not authenticate at evs. Each call has already
	// dropped the refused token and gone once more (the file's comment).
	ErrEvsUnauthorized = errors.New("evs: token refused")
	// An answer that does not hold §11.20's form: a body that does not parse, a frame past its bound, a stream its
	// store ended too soon. Its body gives no refusal evidence. The HTTP status and headers may still be available.
	ErrEvsReplyInvalid = errors.New("evs: reply invalid")
	// An answer whose connection, deadline or caller ended before the whole of it had come, with what did. It says
	// nothing of the store, as no answer does.
	ErrEvsReplyCut = errors.New("evs: the answer was cut short")
	// A request that had no answer yet as EvsSettings.RequestTimeout passed. net/http answers it with the cancel that
	// ended it, which it still holds, though its caller cancelled nothing.
	ErrEvsReplyLate = errors.New("evs: no answer in time")
)

// EVS_HOLDER_OFFLINE, the code of an *EvsHolderOfflineError as a tool, the sdk and the cli name it (§11.20).
const EvsHolderOfflineCode = "EVS_HOLDER_OFFLINE"

// The holder could not be reached: no listener, or no ACCEPT in time. The link redials on its own.
var ErrStorageHolderOffline = errors.New("storage holder offline")

// The store's holder is another device and could not be reached: what errors.Is matches an *EvsHolderOfflineError by.
var ErrEvsHolderOffline = errors.New("evs: the store's holder is offline")

// A call that needed the store's holder while it could not be reached (§11.11, §11.13.1; D-EVS-76, D-SDK-37): the
// device's store is held by another device, and the dial of its evs/store found no listener, got no ACCEPT in time
// or failed some other way. Retryable: the link redials on its own, and a foreground or the person's retry redials
// at once. The evs, gkm and log clients all answer it, since one transport carries the three. Its text names the code
// alone, never the holder's name or id (I-13).
type EvsHolderOfflineError struct {
	// The holder's sidecar_id.
	HolderId Id
	// The holder's config device name, "" where the device has not read it: the app's "on <Holder>, offline".
	Holder string
	// When the holder was first found unreachable, since its last answer.
	Since time.Time
	// The dial's own error, for errors.Is and errors.As: ErrStorageHolderOffline, a socket code, or another.
	Err error
	// The request had gone out on a stream that the holder then fell silent on, and the dial only asked why: the holder may
	// have done what it was asked. False where the dial failed for the request itself, which then reached nobody.
	Unanswered bool
	// The holder is there, and serves this device nothing of a repo that is still on its way to the hosted store
	// (storage_follow.go's joined row), or the hosted store alone says that the repo is on its way (its arrives row), which
	// names no holder.
	Moving bool
	// The holder that is away is the one that the network's storage is leaving: this device uses the hosted store, which has the
	// log by then (storage_follow.go).
	Left bool
}

// The code and what it means, with nothing of the holder's.
func (self *EvsHolderOfflineError) Error() string {
	if self.Moving {
		return EvsHolderOfflineCode + ": the repo is still moving from its holder to the hosted store"
	}
	return EvsHolderOfflineCode + ": the store's holder is offline"
}

// Whether target is ErrEvsHolderOffline; the dial's own error is matched through Unwrap.
func (self *EvsHolderOfflineError) Is(target error) bool {
	return target == ErrEvsHolderOffline
}

// The dial's own error.
func (self *EvsHolderOfflineError) Unwrap() error {
	return self.Err
}

// EvsHolderOfflineCode.
func (self *EvsHolderOfflineError) Code() string {
	return EvsHolderOfflineCode
}

// The *EvsHolderOfflineError err holds, and false for any other error.
func EvsHolderOfflineOf(err error) (*EvsHolderOfflineError, bool) {
	var offline *EvsHolderOfflineError
	if errors.As(err, &offline) {
		return offline, true
	}
	return nil, false
}

// Whether err says that the call's repo is with the store that the network's storage is leaving, which gave this device no
// answer. The log went to the hosted store first, and the store that is left judges by it (StorageService.FollowHostedLog), so
// a statement on the repo reaches it all the same.
func evsRepoStillToLeave(err error) bool {
	offline, away := EvsHolderOfflineOf(err)
	return away && (offline.Moving || offline.Left)
}

// A service token for an audience url with scopes, Sidecar.ServiceToken's shape: for an in-process caller only.
type EvsServiceTokenFunction func(ctx context.Context, resource string, scopes []string) (string, error)

// Drops the token an EvsServiceTokenFunction keeps for an audience url and scopes, so its next call mints a new one:
// Sidecar.ForgetServiceToken's shape.
type EvsForgetServiceTokenFunction func(resource string, scopes []string)

// A call's token could not be had, which after a 401 ends the call as ErrEvsUnauthorized.
var errEvsNoServiceToken = errors.New("no service token")

// An upload's own bytes could not be read as their count states: a local failure, which ends its call after that one
// attempt with the source's error beside it (the file's comment).
var errEvsRawBodyUnread = errors.New("the upload's bytes could not be read")

// A call did not receive a complete response from the store. The holder may have applied it.
type storeTransportFailure struct {
	error
	cause error
}

// The public error and the read failure where the public error does not already carry it.
func (self storeTransportFailure) Unwrap() []error {
	if self.cause == nil {
		return []error{self.error}
	}
	return []error{self.error, self.cause}
}

// Has net/http send a request once more, on a new stream, where the one it went on ended unanswered and was open since
// before: a holder that restarted holds none of those, and it may be back before this device knows. Only for one that
// may come twice: a read, a repo's lifecycle route, which its statement decides, or a migration act, which its mover
// takes once (takeAct). net/http does so for a GET by itself, and for another method by this header, which it does not
// send while it holds no value.
func askStoreAgain(request *http.Request) {
	request.Header["Idempotency-Key"] = []string{}
}

// Whether err is an answer lost with a connection that stood: it ended, or its read or write failed, or on HTTP/2, which
// the lb speaks, the answer's stream alone was reset, or the lb went away under it. A store the dial did not reach, and
// a call its caller or its deadline ended, are none.
func storeAnswerLost(err error) bool {
	var transport storeTransportFailure
	if !errors.As(err, &transport) || errors.Is(err, ErrEvsHolderOffline) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var operation *net.OpError
	if errors.As(err, &operation) && (operation.Op == "read" || operation.Op == "write") {
		return true
	}
	var stream storeStreamError
	if errors.As(err, &stream) {
		return stream.Code == storeStreamInternalError
	}
	return strings.Contains(transport.Error(), storeConnectionGoneText)
}

// RFC 9113's INTERNAL_ERROR, with which nginx and net/http's server end an answer whose upstream or handler died: what
// closes the connection on HTTP/1.1. Every other code says something of the request, or net/http acts on it itself.
const storeStreamInternalError = 0x2

// How net/http says that a server which had said GOAWAY ended the connection with the answer outstanding. It exports no
// type for it.
const storeConnectionGoneText = "http2: server sent GOAWAY and closed the connection"

// net/http's error for one HTTP/2 stream, which it does not export and hands to errors.As for a struct of these names.
type storeStreamError struct {
	StreamID uint32
	Code     uint32
	Cause    error
}

// The stream's code alone.
func (self storeStreamError) Error() string {
	return fmt.Sprintf("http2 stream error %d", self.Code)
}

// storeAnswerLost, and in a browser every call the network failed: fetch says "failed" alone, whether the connection ended
// under the answer or never stood, so a read lost there is asked for again too, which changes nothing. Where the browser
// knows that its device has no network, the person is told at once, as on any other device; on a network that leads
// nowhere it takes ReadRetryCount times ReadRetryWait, 3 s by default.
func (self *evsHttp) answerLost(err error) bool {
	if storeAnswerLost(err) {
		return true
	}
	var transport storeTransportFailure
	return self.fetches && errors.As(err, &transport) && !errors.Is(err, ErrEvsHolderOffline) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
		(self.offline == nil || !self.offline())
}

// Whether err says nothing of what was asked, only that no answer to it came for now, from evs, gkm, or api for their
// token: the connection failed, the holder is away, or the service or the front before it said it could not. The same
// call may be answered later, so what shows it to a person says that and not that the act failed.
func StoreUnanswered(err error) bool {
	if evs, ok := EvsErrorOf(err); ok {
		return evs.RefusesNothing() || evs.OutcomeUnknown &&
			(evs.Status == http.StatusServiceUnavailable || evs.Status == http.StatusBadGateway || evs.Status == http.StatusGatewayTimeout)
	}
	if gkm, ok := GkmErrorOf(err); ok {
		return gkm.RefusesNothing()
	}
	if errors.Is(err, errEvsNoServiceToken) || errors.Is(err, errGkmNoServiceToken) {
		// the request never went: api gave no token for now, or refused one for good
		return !sidecarServiceTokenRefusalOf(err).final
	}
	var transport storeTransportFailure
	_, holderOffline := EvsHolderOfflineOf(err)
	return errors.As(err, &transport) || holderOffline || errors.Is(err, ErrGkmNoAnswer)
}

// Every answer of evs's but a 200 (§11.20), as EvsRefusalReply carries it. Its text names the status and code and
// never a path, an id or a token.
type EvsError struct {
	Status int
	Code   protocol.EvsRefusalCode
	// The push, part, seal or lease the answer is about.
	PushId *Id
	// The head's refusal records answered this attempt (§11.8's refuse row): every later attempt of its push id gets
	// the same answer.
	Recorded bool
	// A 429's, or a 503's where it applies; Retry-After's when the body names none.
	RetryAfter time.Duration
	// Even an unparsed Retry-After is not the local holder's no-header refusal.
	retryAfterHeaderPresent bool
	// A 503 {outcome: unknown}: the attempt may yet have committed, which a retry of the same push id resolves. So is
	// a 502 or 504 whose body is not an evs refusal, which is the lb's answer and none from evs (QD-758): the push
	// sender and the uploads send that attempt's bytes again, as when nothing answered.
	OutcomeUnknown bool
	// What a 409 names, in the push's path epoch.
	Paths []EvsTokenPath
	// FORMAT_UNSUPPORTED's needs_format.
	NeedsFormat uint32
	// QUOTA_PAYMENT, QUOTA_LIMIT and RESOURCE_EXHAUSTED past a quota (§20.7).
	Quota *protocol.EvsQuotaRefusal
	// BASE_STALE, or a push's 200, on the caller's own deposit ref (plan-EVS1-deposit-head).
	DepositHead *protocol.EvsDepositHead
	// MOVED's moved_to: the mode of the store the repo moved to (§11.20's migration row). A claim of the store that
	// answered, which a device follows only to the store its tier or the store's designation names
	// (Sidecar.FollowStoreMoved).
	MovedTo protocol.EvsStoreMode
	// REPO_KEYING's arriving: the move of its whole store has yet to bring the repo to the store that answered.
	Arriving bool
}

// Only QD-1893's compute quota triggers this action. A transfer balance,
// an island's capacity and a holder's timed refusal all stay separate.
func (self *EvsError) computeBalance() bool {
	return self.Status == http.StatusPaymentRequired && self.Code == protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT && self.Quota.GetLimitKey() == "compute_balance"
}

// The limit's refusal as every other door answers one, nil for an answer that names no limit.
func (self *EvsError) quotaRefusal() *QuotaRefusal {
	if self.Quota == nil {
		return nil
	}
	return &QuotaRefusal{
		LimitKey:     self.Quota.GetLimitKey(),
		Limit:        self.Quota.GetLimit(),
		Used:         self.Quota.GetUsed(),
		RetryAfterMs: self.Quota.GetRetryAfterMs(),
		Upgrade:      self.Quota.GetUpgrade(),
	}
}

// The status and code, whether the refusal was recorded or its outcome is unknown, and the limit it met in words.
func (self *EvsError) Error() string {
	text := fmt.Sprintf("evs refused: %d %s", self.Status, self.Code)
	if self.computeBalance() {
		text += " insufficient_quota"
	}
	if self.Recorded {
		text += " (recorded)"
	}
	if self.OutcomeUnknown {
		text += " (outcome unknown)"
	}
	if sentence := LimitSentence(self.quotaRefusal()); sentence != "" {
		text += ": " + sentence
	}
	return text
}

// Whether the answer refuses nothing, so the same request may go again after RetryAfter: a 429, or a 503 whose
// outcome is not unknown.
func (self *EvsError) RefusesNothing() bool {
	if self.OutcomeUnknown {
		return false
	}
	return self.Status == http.StatusTooManyRequests || self.Status == http.StatusServiceUnavailable
}

// A local holder's cap or disk refusal as a holder of an older build answers an
// upload, a 429 with no timed retry window; it answers 403 QUOTA_LIMIT now. The
// request still mutated nothing. Keep that distinct from RefusesNothing,
// which other callers use to decide more than whether to schedule a retry.
func (self *EvsError) noWindowLocalCapacity() bool {
	if self.Status != http.StatusTooManyRequests || self.Code != protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED ||
		self.OutcomeUnknown || self.Recorded || self.RetryAfter != 0 || self.retryAfterHeaderPresent ||
		self.Quota.GetRetryAfterMs() != 0 || self.Quota.GetUpgrade() {
		return false
	}
	switch self.Quota.GetLimitKey() {
	case "store_cap", "store_disk":
		return true
	default:
		return false
	}
}

// The day's limit of what a network's drops upload themselves, which host_quota_keys.go's rules name too: a const here, as
// that file is on neither the page Worker's leg nor the iPhone extension's.
const quotaLimitKeyDropUploadBytesPerDay = "evs_drop_upload_bytes_per_day"

// Whether the network's day of a drop's own uploads is used up, which goes on at the next 00:00 UTC and no retry before.
func (self *EvsError) dropUploadsSpent() bool {
	return self.Status == http.StatusTooManyRequests && self.Quota.GetLimitKey() == quotaLimitKeyDropUploadBytesPerDay
}

// Whether a held store refused for want of room, at its cap or its disk's reserve (§11.13.1's refusal row). It holds
// nothing of what it refused, and the same request lands once its holder has room.
func (self *EvsError) storeFull() bool {
	if self.OutcomeUnknown {
		return false
	}
	switch self.Quota.GetLimitKey() {
	case QuotaLimitKeyStoreCap, QuotaLimitKeyStoreDisk:
		return true
	default:
		return false
	}
}

// A later refusal can leave an earlier send of the exact statement still unresolved.
type evsUnsettledPushError struct{ cause error }

// Says that an earlier send of the push may have committed, with the failure that left it so.
func (self *evsUnsettledPushError) Error() string {
	return fmt.Sprintf("evs: an earlier attempt may have committed: %v", self.cause)
}

// The failure of the push's last send.
func (self *evsUnsettledPushError) Unwrap() error { return self.cause }

// A push whose holder no send of it reached: each one that failed ended at the dial, or before it for a revocation that goes
// first or a store that changed, or was refused with nothing applied.
type evsUnsentPushError struct{ cause error }

// Says that the push never left, with the failure of its last send.
func (self *evsUnsentPushError) Error() string {
	return fmt.Sprintf("evs: the push never reached the holder: %v", self.cause)
}

// The failure of the push's last send.
func (self *evsUnsentPushError) Unwrap() error { return self.cause }

// The *EvsError err holds. An unsettled push has no effective refusal, even if its last send met one.
func EvsErrorOf(err error) (*EvsError, bool) {
	var unsettled *evsUnsettledPushError
	if errors.As(err, &unsettled) {
		return nil, false
	}
	var evsError *EvsError
	if errors.As(err, &evsError) {
		return evsError, true
	}
	return nil, false
}

// Whether err is evs's answer with code.
func IsEvsRefusal(err error, code protocol.EvsRefusalCode) bool {
	evsError, ok := EvsErrorOf(err)
	return ok && evsError.Code == code
}

// One call to evs.
type evsCall struct {
	// The route's template for errors: its method and pattern, which hold no id.
	route  string
	method string
	// After the service url: /evs/v1/..., opaque ids only (I-13).
	path string
	// The repo the token's scope names, and the role the route takes.
	repoId Id
	role   string
	// A protobuf body, or nil for none.
	body proto.Message
	// A segment PUT's raw bytes instead, or a push part's or a path-map part's request, streamed afresh on each attempt
	// and never held whole (owner decisions 814 and 815).
	rawBody *evsRawBody
	// Whether a 429 or a 503 that refuses nothing, of evs or of the token exchange, goes again, as a lost answer does: a
	// read, and of the calls that change something only a migration's statements, whose equal bytes sent twice are one act.
	retry bool
	// Whether an answer cut in its middle ends the call at once, its caller asking for the rest (evs_read_resume.go).
	cutOnce bool
	// Whether a token exchange that api refuses for now ends the call at once, its caller asking again in a wait of its
	// own (PlaceWholeMigration).
	tokenOnce bool
	// Whether a 202 answers as a 200 does: a route that queues its work, as POST .../drops/preview does.
	accepted bool
	// A route with a smaller refusal envelope can enforce its bound before the shared protobuf decoder.
	// Nil uses the ordinary EVS refusal reader.
	readRefusal func(response *http.Response, maxByteCount int64) ([]byte, error)
	// The local check immediately before transport of a confirmed file write's signed request.
	beforeSend func() error
}

// A file write is reading its plan before it sends a push. Each planning
// request can use the push retry count when the service is unavailable.
type evsWritePlanningKey struct{}

// The function a caller others wait beside is told by that evs is answering: called at a call's 200 and at each read
// that brings some of its body.
type evsCallHeardKey struct{}

// The caller keeps what it could not write and says so, as the person's editor does ("Waits for the store"), so a
// store that does not serve is its answer: its planning requests go again as often as a read's alone.
type evsWriteKeptKey struct{}

// The context of a write whose caller keeps it while the store is away (evsWriteKeptKey).
func withEvsWriteKept(ctx context.Context) context.Context {
	return context.WithValue(ctx, evsWriteKeptKey{}, struct{}{})
}

// A segment PUT's raw bytes, or a push part's or a path-map part's request, as a call streams them (owner decisions 814
// and 815): their exact count, which the request's Content-Length states, and how to open a reader of the same bytes
// from the first, which each attempt does, and the transport again for a retry of its own (http.Request.GetBody).
type evsRawBody struct {
	byteCount int64
	open      func() (io.ReadCloser, error)
	// The request's Content-Type: a segment's application/octet-stream when empty, else a message's, whose encoding
	// the bytes are, as a push part's POST (evs_push_parts.go) and a path-map part's request (evs_epoch_map.go) are
	// (owner decision 815).
	contentType string
}

// A raw body already in memory: a staged segment's, at most 16 KiB.
func newEvsRawBodyOfBytes(body []byte) *evsRawBody {
	return &evsRawBody{byteCount: int64(len(body)), open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}}
}

// One attempt's readers of a raw body, and the first local failure one of them met, which is the attempt's answer
// (sendOnce). Safe for concurrent use: a transport reads, opens again and closes on goroutines of its own.
type evsRawAttempt struct {
	body      *evsRawBody
	stateLock sync.Mutex
	readers   []*evsRawReader
	failure   error
}

// A reader of the body from its first byte: the attempt's own, or one the transport asks for again.
func (self *evsRawAttempt) open() (io.ReadCloser, error) {
	source, err := self.body.open()
	if err != nil {
		return nil, self.fail(err)
	}
	reader := &evsRawReader{attempt: self, source: source, remaining: self.body.byteCount}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readers = append(self.readers, reader)
	return reader, nil
}

// Keeps err as the attempt's failure unless one came first, and gives it back.
func (self *evsRawAttempt) fail(err error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure == nil {
		self.failure = err
	}
	return err
}

// The attempt's first local failure, nil for none.
func (self *evsRawAttempt) failed() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failure
}

// Closes every reader the attempt opened, as its end does whether or not the transport closed them.
func (self *evsRawAttempt) close() {
	self.stateLock.Lock()
	readers := self.readers
	self.stateLock.Unlock()
	for _, reader := range readers {
		reader.Close()
	}
}

// One reader of an attempt's raw body: exactly its count of its source's bytes. It closes the source once the count
// is read and the source ends there, once a read fails, or at Close. A source that fails, ends before the count or
// runs past it fails the read, and the attempt keeps that failure; a read after Close fails with nothing kept. Safe
// for concurrent use, as a transport may close it from another goroutine than its reads'.
type evsRawReader struct {
	attempt   *evsRawAttempt
	stateLock sync.Mutex
	// nil once closed
	source    io.ReadCloser
	remaining int64
	// every read's answer once the source is closed: io.EOF past the count, else the failure or the close
	done error
}

// The source's next bytes, at most what the count leaves; io.EOF once the count is read and the source shown to end.
func (self *evsRawReader) Read(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.source == nil {
		return 0, self.done
	}
	byteCount := self.attempt.body.byteCount
	n := 0
	if 0 < self.remaining {
		var err error
		n, err = self.source.Read(p[:min(int64(len(p)), self.remaining)])
		self.remaining -= int64(n)
		switch {
		case err != nil && !errors.Is(err, io.EOF):
			return n, self.end(self.attempt.fail(err))
		case err != nil && 0 < self.remaining:
			return n, self.end(self.attempt.fail(fmt.Errorf("a source %d bytes short of its %d", self.remaining, byteCount)))
		case 0 < self.remaining:
			return n, nil
		}
	}
	// the count read: the source ends here, or runs past it
	past := [1]byte{}
	if _, err := io.ReadFull(self.source, past[:]); !errors.Is(err, io.EOF) {
		if err == nil {
			err = fmt.Errorf("a source past its %d bytes", byteCount)
		}
		return n, self.end(self.attempt.fail(err))
	}
	return n, self.end(io.EOF)
}

// Closes the source and makes err every later read's answer, giving it back.
func (self *evsRawReader) end(err error) error {
	self.source.Close()
	self.source = nil
	self.done = err
	return err
}

// Closes the source unless a read already did. Safe to call again.
func (self *evsRawReader) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.source != nil {
		self.end(io.ErrClosedPipe)
	}
	return nil
}

// The client's half of evs's HTTP surface.
type evsHttp struct {
	baseUrl      string
	transport    http.RoundTripper
	serviceToken EvsServiceTokenFunction
	// nil for a serviceToken that keeps nothing, whose next call mints a new token anyway
	forgetServiceToken EvsForgetServiceTokenFunction
	settings           *EvsSettings
	clock              Clock
	// EvsClientArgs.RepoEnded, nil for none
	repoEnded func(repoId Id)
	// the store handle's endpoint where one was set (SetStoreEndpoint), which replaces the four fields above whole;
	// nil sends as the fields say, as every hosted client did before the handle
	endpoint atomic.Pointer[evsHttpEndpoint]

	stateLock sync.Mutex
	// closed and dropped at each setEndpoint, made at the first endpointUntilSwapped; nil while nothing waits
	swapped chan struct{}
	// the requests under way that may write, by the caller's role, and what is closed once there is none: nil while
	// nothing waits
	writeCount  int
	writesEnded chan struct{}
	// how many of them each route has, for the log of who waits
	writeRoutes map[string]int
	// the requests go through a browser's fetch, which answers one error for every loss (answerLost)
	fetches bool
	// whether that browser says its device has no network, where no read is asked for again
	offline func() bool
}

// One endpoint as a call takes it, read once per attempt so a swap is atomic.
type evsHttpEndpoint struct {
	baseUrl            string
	transport          http.RoundTripper
	serviceToken       EvsServiceTokenFunction
	forgetServiceToken EvsForgetServiceTokenFunction
	// no token is minted or sent and a 401 re-mints nothing (sidecar_store_handle.go)
	peerAuthenticated bool
	// The selection that sent the attempt receives any typed move refusal.
	observeStoreMove func(error)
	// The repos of this store that are with the hosted store by now, nil for a store that none leaves.
	repoRoute storageRepoRoute
	// The same of a repo that stands stopped for a move.
	observeStoreStop func(repoId Id)
	// nil but for the hosted store of a device that followed a move there
	following storageFollowingTransport
}

// A durable queue operation may use only the endpoint selected for the operation.
type evsHttpQueueEndpointKey struct{}

var errEvsQueueStoreChanged = errors.New("evs: queued change belongs to a different or unverified store")

// The endpoint a durable queue operation selected, held to the client and the endpoint configured when it was
// selected.
type evsHttpQueueEndpoint struct {
	owner      *evsHttp
	configured *evsHttpEndpoint
	endpoint   *evsHttpEndpoint
	// the store answered a request of the operation, whatever it said, while the operation still had time
	answered atomic.Bool
}

// Whether the store selected for ctx's operation answered any request of it, though the operation may have ended with
// one that it did not: a device that holds the store and answers is not away.
func evsQueueEndpointAnswered(ctx context.Context) bool {
	selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint)
	return ok && selected.answered.Load()
}

// A nil configured endpoint means the client uses its default route. Keep the same selection through the write,
// including a write that began on a hosted route and must not switch to a remote queue midway.
func (self *evsHttp) withQueueEndpoint(ctx context.Context) (context.Context, *evsHttpEndpoint) {
	if selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint); ok {
		return ctx, selected.endpoint
	}
	configured := self.endpoint.Load()
	endpoint := configured
	if endpoint == nil {
		endpoint = self.defaultEndpoint()
	}
	selected := &evsHttpQueueEndpoint{owner: self, configured: configured, endpoint: endpoint}
	return context.WithValue(ctx, evsHttpQueueEndpointKey{}, selected), endpoint
}

// Whether the client went over to another store since ctx was bound to one (withQueueEndpoint).
func (self *evsHttp) queueEndpointLeft(ctx context.Context) bool {
	selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint)
	return ok && selected.owner == self && selected.configured != self.endpoint.Load()
}

// ctx bound to the store in use now, for an operation that goes on there after the one it was bound to was left.
func (self *evsHttp) rebindQueueEndpoint(ctx context.Context) context.Context {
	ctx, _ = self.withQueueEndpoint(context.WithValue(ctx, evsHttpQueueEndpointKey{}, nil))
	return ctx
}

// A successful response and the endpoint that sent its request, including after a retry.
type evsHttpResponse struct {
	*http.Response
	endpoint *evsHttpEndpoint
}

// A hosted store's transport behind which the store a device left is followed while it moves up (storage_follow.go).
type storageFollowingTransport interface {
	// Whether that move still goes on, so that a repo the hosted store does not hold may yet come.
	followsStore() bool
}

// Swaps the endpoint every later attempt takes. A hosted endpoint sends exactly as the fields do.
func (self *evsHttp) setEndpoint(endpoint StorageEndpoint) {
	inUse := evsHttpEndpointOf(endpoint)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// under the lock with the close below, so endpointUntilSwapped never pairs the new endpoint with the old channel
	self.endpoint.Store(inUse)
	if self.swapped != nil {
		close(self.swapped)
		self.swapped = nil
	}
}

// A store's endpoint as the client calls it. One whose peer isn't proved by its address goes through the sidecar api's
// checks.
func evsHttpEndpointOf(endpoint StorageEndpoint) *evsHttpEndpoint {
	transport := endpoint.Transport
	following, _ := transport.(storageFollowingTransport)
	if !endpoint.PeerAuthenticated {
		transport = wrapSidecarApiTransport(transport)
	}
	return &evsHttpEndpoint{
		baseUrl: endpoint.Url, transport: transport, serviceToken: endpoint.Token, forgetServiceToken: endpoint.ForgetToken,
		peerAuthenticated: endpoint.PeerAuthenticated, observeStoreMove: endpoint.observeStoreMove, repoRoute: endpoint.repoRoute,
		observeStoreStop: endpoint.observeStoreStop, following: following,
	}
}

// A channel closed at the next setEndpoint. Taken before currentEndpoint is read, so a swap between the two is not
// missed: the evs component follows the store's hints by it (evs_component.go).
func (self *evsHttp) endpointSwapped() <-chan struct{} {
	_, swapped := self.endpointUntilSwapped()
	return swapped
}

// The endpoint an attempt takes now, and a channel closed at the setEndpoint that replaces it. The two are read together:
// one that keeps something open by the endpoint, as the store's hints stream, is not told of the swap that brought it.
func (self *evsHttp) endpointUntilSwapped() (*evsHttpEndpoint, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.swapped == nil {
		self.swapped = make(chan struct{})
	}
	return self.currentEndpoint(), self.swapped
}

// Counts a request of route that may write from before it takes its endpoint until its answer: the function ends it.
func (self *evsHttp) beginWrite(route string) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.writeCount += 1
	if self.writeRoutes == nil {
		self.writeRoutes = map[string]int{}
	}
	self.writeRoutes[route] += 1
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.writeCount -= 1
		if self.writeRoutes[route] -= 1; self.writeRoutes[route] == 0 {
			delete(self.writeRoutes, route)
		}
		if self.writeCount == 0 && self.writesEnded != nil {
			close(self.writesEnded)
			self.writesEnded = nil
		}
	}
}

// The requests of a retired client that may still write (RetireStorageClientEndpoints).
type RetiredStorageWrites struct {
	// closed once each of them is answered or given up
	ended <-chan struct{}
	// their routes when the client was retired, sorted, without what a call puts into one
	routes []string
}

// Closed once no request that may write is under way, nil where none is. After a setEndpoint, none that began before it
// is left then: each is answered, or has failed at its caller, which still holds what it sent.
func (self *evsHttp) writesUnderWay() *RetiredStorageWrites {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writeCount == 0 {
		return nil
	}
	if self.writesEnded == nil {
		self.writesEnded = make(chan struct{})
	}
	return &RetiredStorageWrites{ended: self.writesEnded, routes: slices.Sorted(maps.Keys(self.writeRoutes))}
}

// The endpoint an attempt takes now.
func (self *evsHttp) currentEndpoint() *evsHttpEndpoint {
	if endpoint := self.endpoint.Load(); endpoint != nil {
		return endpoint
	}
	return self.defaultEndpoint()
}

// The endpoint this client was built with: its base URL, transport and service token.
func (self *evsHttp) defaultEndpoint() *evsHttpEndpoint {
	return &evsHttpEndpoint{
		baseUrl: self.baseUrl, transport: self.transport, serviceToken: self.serviceToken, forgetServiceToken: self.forgetServiceToken,
	}
}

// What tells work on one store from work on another: the endpoint configured when ctx's operation selected its own, with
// the client that did, or the one configured now, and no client, where ctx selected none and each request takes the
// endpoint of its time. A nil endpoint is the client's default route.
func (self *evsHttp) selection(ctx context.Context) (*evsHttp, *evsHttpEndpoint) {
	if selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint); ok {
		return selected.owner, selected.configured
	}
	return nil, self.endpoint.Load()
}

// Whether the client went over to another store since it took from, its endpoint then. Every store that a device holds has
// the one url (StorageServiceUrl), so a held one is told from another by its endpoint alone.
func (self *evsHttp) leftStore(from *evsHttpEndpoint) bool {
	inUse := self.currentEndpoint()
	return inUse.baseUrl != from.baseUrl || inUse.peerAuthenticated && inUse != from
}

// Whether err is the hosted store's refusal of a repo it does not hold yet, whose store is still moving up there: not there,
// arriving, or moved at an earlier move down (storage_follow.go's reads row).
func (self *evsHttp) repoToCome(err error) bool {
	if offline, ok := EvsHolderOfflineOf(err); ok && offline.Moving {
		return true
	}
	if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) && !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING) &&
		!IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED) {
		return false
	}
	following := self.currentEndpoint().following
	return following != nil && following.followsStore()
}

// Uses the endpoint authorized by the operation.
func (self *evsHttp) endpointFor(ctx context.Context) (*evsHttpEndpoint, error) {
	if selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint); ok {
		if selected.owner != self || selected.configured != self.endpoint.Load() {
			return nil, errEvsQueueStoreChanged
		}
		return selected.endpoint, nil
	}
	return self.currentEndpoint(), nil
}

// An id as a route's path and query name it: 32 lowercase hex characters with no dashes, as evs parses them and as
// object keys hold them (plan-EVS1-format-bytes#9).
func evsUrlId(id Id) string {
	return hex.EncodeToString(id[:])
}

// The repo scope one call presents.
func evsRepoScope(repoId Id, role string) string {
	return sidecarExchangeRepoScopePrefix + repoId.String() + ":" + role
}

// The context key of the repo that a restore's step reads and writes, an Id.
type evsRestoreScopeKey struct{}

// ctx under which every evs call about repoId presents an admin's scope. While a restore holds a network, the exchange
// mints its Owners' and Admins' devices that scope alone (§7.8's re-seed mode), and an admin's scope reads and writes.
// Two steps go under it: a repo's walk (storageRecoverEvsRepos.Reseed), which first reads what the store has, and the base
// that resumes the network's log and ends the hold (Sidecar.ReseedNetwork), before which the device reads the config head
// again and may push one. No token from before the loss lives by then.
func withEvsRestoreScope(ctx context.Context, repoId Id) context.Context {
	return context.WithValue(ctx, evsRestoreScopeKey{}, repoId)
}

// The scopes one call's token carries: its repo's, at its route's role, or an admin's under withEvsRestoreScope.
func evsCallScopes(ctx context.Context, call *evsCall) []string {
	if repoId, ok := ctx.Value(evsRestoreScopeKey{}).(Id); ok && repoId == call.repoId {
		return []string{evsRepoScope(call.repoId, evsScopeAdmin)}
	}
	return []string{evsRepoScope(call.repoId, call.role)}
}

// Sends call and answers the 200's body, at most limit bytes, or an *EvsError for any other answer.
func (self *evsHttp) do(ctx context.Context, call *evsCall, limit int64) ([]byte, error) {
	body, _, err := self.doFrom(ctx, call, limit)
	return body, err
}

// The bounded body and the endpoint whose request got it.
func (self *evsHttp) doFrom(ctx context.Context, call *evsCall, limit int64) ([]byte, *evsHttpEndpoint, error) {
	var body []byte
	var endpoint *evsHttpEndpoint
	err := self.sendRead(ctx, call, func(response *evsHttpResponse) error {
		var err error
		body, err = readEvsResponseBody(response.Body, call.route, limit)
		endpoint = response.endpoint
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return body, endpoint, nil
}

// Reads a bounded success body after any headers specific to its route have been checked.
func readEvsResponseBody(reader io.Reader, route string, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if limit < int64(len(body)) {
		return nil, fmt.Errorf("%w: %s: an answer past %d bytes", ErrEvsReplyInvalid, route, limit)
	}
	if err != nil {
		return nil, evsReplyCut(route, err)
	}
	return body, nil
}

// What a caller gets for a 200 whose body failed before its end: no answer, with what cut it.
func evsReplyCut(what string, cause error) error {
	return storeTransportFailure{error: fmt.Errorf("%w: %s: %w", ErrEvsReplyCut, what, cause)}
}

// A 200's body that keeps what ended it before its end, since a reader of its messages sees only bytes that stop: an
// answer cut on its way is no answer, and one that the store itself ended too soon is a malformed one.
type evsReplyBody struct {
	io.Reader
	failure error
}

// Reads on, and keeps an error other than the end.
func (self *evsReplyBody) Read(p []byte) (int, error) {
	n, err := self.Reader.Read(p)
	if err != nil && err != io.EOF {
		self.failure = err
	}
	return n, err
}

// Sends call and unmarshals the 200's body into reply, which may be nil for an answer with no body.
func (self *evsHttp) callMessage(ctx context.Context, call *evsCall, reply proto.Message) error {
	if log, ok := reply.(*protocol.EvsLogReply); ok {
		// Unrestricted range readers still page, including config replay. Catch-up supplies its own limits.
		page, _, err := self.streamLogPage(ctx, call, evsLogPageLimits{})
		if err != nil {
			return err
		}
		log.Reset()
		log.Statements, log.NextVersion = page.Statements, page.NextVersion
		return nil
	}
	_, err := self.callMessageFrom(ctx, call, reply)
	return err
}

// A protobuf call that also identifies the endpoint that answered.
func (self *evsHttp) callMessageFrom(ctx context.Context, call *evsCall, reply proto.Message) (*evsHttpEndpoint, error) {
	body, endpoint, err := self.doFrom(ctx, call, self.settings.ReplyMaxByteCount)
	if err != nil {
		return nil, err
	}
	if reply != nil {
		if err := proto.Unmarshal(body, reply); err != nil {
			return nil, fmt.Errorf("%w: %s: a body that does not parse", ErrEvsReplyInvalid, call.route)
		}
	}
	return endpoint, nil
}

// A protobuf call whose answer says something in its headers too.
func (self *evsHttp) callMessageWithHeader(ctx context.Context, call *evsCall, reply proto.Message) (http.Header, error) {
	var header http.Header
	var body []byte
	err := self.sendRead(ctx, call, func(response *evsHttpResponse) error {
		var err error
		body, err = readEvsResponseBody(response.Body, call.route, self.settings.ReplyMaxByteCount)
		header = response.Header
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(body, reply); err != nil {
		return nil, fmt.Errorf("%w: %s: a body that does not parse", ErrEvsReplyInvalid, call.route)
	}
	return header, nil
}

// Sends call, retrying as call.retry allows, and answers a 200's response with its body unread, or an *EvsError.
// The first 401 of a call takes a new token (sendWithNewToken); a second is ErrEvsUnauthorized. The caller closes the
// body.
func (self *evsHttp) send(ctx context.Context, call *evsCall) (*evsHttpResponse, error) {
	attempt := 0
	return self.sendCounted(ctx, call, &attempt)
}

// Sends call and has read take its 200's answer, which it answers nil for only once it has the whole of it. A read whose
// answer lost its connection in the middle is asked for again from its start, as one lost before its first byte is, both
// counted against the one ReadRetryCount. read begins anew with each answer and drops what it took of one that was cut,
// so nothing half read is ever taken as whole.
func (self *evsHttp) sendRead(ctx context.Context, call *evsCall, read func(response *evsHttpResponse) error) error {
	attempt := 0
	return self.sendReadCounted(ctx, call, &attempt, read)
}

// sendRead, counting on from the attempts its caller made before.
func (self *evsHttp) sendReadCounted(ctx context.Context, call *evsCall, attempts *int, read func(response *evsHttpResponse) error) error {
	for ; ; *attempts += 1 {
		response, err := self.sendCounted(ctx, call, attempts)
		if err != nil {
			return err
		}
		err = func() error {
			defer response.Body.Close()
			return read(response)
		}()
		if errors.Is(err, ErrEvsReplyCut) && ctx.Err() != nil {
			// the caller's own end cut it
			return ctx.Err()
		}
		if err == nil || call.cutOnce || !self.asksAgain(call, err, *attempts) {
			return err
		}
		if err := self.awaitRetry(ctx, self.settings.ReadRetryWait); err != nil {
			return err
		}
	}
}

// Whether a read's answer was lost with its connection, and may be asked for once more. Of a store that another device
// holds only one that had begun is, since the link and net/http ask for the others: the holder may have restarted, and the
// next dial says so of one that is away.
func (self *evsHttp) asksAgain(call *evsCall, err error, attempt int) bool {
	if !call.retry || !self.answerLost(err) {
		return false
	}
	if self.currentEndpoint().peerAuthenticated {
		return errors.Is(err, ErrEvsReplyCut) && attempt < self.settings.HolderReadRetryCount
	}
	return attempt < self.settings.ReadRetryCount
}

// Whether api answered a read's token exchange with a 429 or a 5xx, which refuse nothing, as an api that has just started
// answers until it has loaded the network's state, and the read may ask once more, after the wait it answers.
func (self *evsHttp) asksTokenAgain(call *evsCall, err error, attempt int) (time.Duration, bool) {
	var apiErr *SidecarApiError
	if !call.retry || call.tokenOnce || self.settings.ReadRetryCount <= attempt || !errors.Is(err, errEvsNoServiceToken) || !errors.As(err, &apiErr) {
		return 0, false
	}
	refusal := sidecarServiceTokenRefusalOf(err)
	wait := refusal.retryAfter
	if wait <= 0 {
		wait = self.settings.ReadRetryWait
	}
	return wait, !refusal.final && wait <= self.settings.ReadRetryMaxWait
}

// Waits before a retry, for wait or until ctx ends, whose error it answers.
func (self *evsHttp) awaitRetry(ctx context.Context, wait time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.clock.After(wait):
		return nil
	}
}

// send, counting on from the attempts its caller made before.
func (self *evsHttp) sendCounted(ctx context.Context, call *evsCall, attempts *int) (*evsHttpResponse, error) {
	tokenRenewed := false
	for ; ; *attempts += 1 {
		attempt := *attempts
		response, err := self.sendOnce(ctx, call)
		if errors.Is(err, ErrEvsUnauthorized) && !tokenRenewed {
			endpoint, endpointErr := self.endpointFor(ctx)
			if endpointErr != nil {
				return nil, endpointErr
			}
			if !endpoint.peerAuthenticated {
				tokenRenewed = true
				response, err = self.sendWithNewToken(ctx, call, endpoint)
			}
		}
		if err == nil {
			return response, nil
		}
		noteStoreAnswer(ctx, err)
		if self.asksAgain(call, err, attempt) {
			if err := self.awaitRetry(ctx, self.settings.ReadRetryWait); err != nil {
				return nil, err
			}
			continue
		}
		if wait, asks := self.asksTokenAgain(call, err, attempt); asks {
			if err := self.awaitRetry(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		evsError, ok := EvsErrorOf(err)
		if !ok || !call.retry || !evsError.RefusesNothing() {
			return nil, err
		}
		retryCount := self.settings.ReadRetryCount
		if evsError.Status == http.StatusServiceUnavailable && evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE && !evsError.Recorded &&
			ctx.Value(evsWritePlanningKey{}) != nil && ctx.Value(evsWriteKeptKey{}) == nil {
			retryCount = max(retryCount, self.settings.PushRetryCount)
		}
		if retryCount <= attempt {
			return nil, err
		}
		wait := evsError.RetryAfter
		if wait <= 0 {
			wait = self.settings.ReadRetryWait
		}
		if self.settings.ReadRetryMaxWait < wait {
			return nil, err
		}
		if err := self.awaitRetry(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// 401 UNAUTHENTICATED's answer (§11.20): the refused token goes and call goes once more, under a token minted for it.
// Nothing was refused, so the same request, a push's same push id and bytes included, goes as it went. A token that
// cannot be minted, as for a client, sidecar or member a rev/ object voids, whose exchange api refuses, ends the call
// as the 401 did: ErrEvsUnauthorized, with the reason.
func (self *evsHttp) sendWithNewToken(ctx context.Context, call *evsCall, endpoint *evsHttpEndpoint) (*evsHttpResponse, error) {
	if endpoint.forgetServiceToken != nil {
		endpoint.forgetServiceToken(endpoint.baseUrl, evsCallScopes(ctx, call))
	}
	response, err := self.sendOnce(ctx, call)
	if errors.Is(err, errEvsNoServiceToken) {
		return nil, fmt.Errorf("%w, and no new one: %w", ErrEvsUnauthorized, err)
	}
	return response, err
}

// One attempt at the store that the call's repo is in. The answer names the endpoint that was selected, whichever store
// gave it: the queue, the journals and the cache go by the store in use.
func (self *evsHttp) sendOnce(ctx context.Context, call *evsCall) (*evsHttpResponse, error) {
	if call.role != evsScopeRead {
		defer self.beginWrite(call.route)()
	}
	endpoint, err := self.endpointFor(ctx)
	if err != nil {
		return nil, err
	}
	if endpoint.repoRoute == nil || !endpoint.repoRoute.follows() {
		return self.sendTo(ctx, call, endpoint)
	}
	response, err := sendByRepo(ctx, endpoint.repoRoute, call.repoId, func(hosted bool) (*evsHttpResponse, error) {
		if hosted {
			response, err := self.sendHosted(ctx, call, endpoint.repoRoute)
			if endpoint.observeStoreMove != nil && endpoint.repoRoute.wentOn(err) {
				endpoint.observeStoreMove(err)
			}
			return response, err
		}
		return self.sendTo(ctx, call, endpoint)
	})
	if response != nil {
		response.endpoint = endpoint
	}
	return response, err
}

// One attempt at the hosted store beside the one in use, and once more under a new token where the first was refused.
func (self *evsHttp) sendHosted(ctx context.Context, call *evsCall, route storageRepoRoute) (*evsHttpResponse, error) {
	hosted, err := route.hostedEvs()
	if err != nil {
		return nil, err
	}
	endpoint := evsHttpEndpointOf(hosted)
	response, err := self.sendTo(ctx, call, endpoint)
	if !errors.Is(err, ErrEvsUnauthorized) {
		return response, err
	}
	if endpoint.forgetServiceToken != nil {
		endpoint.forgetServiceToken(endpoint.baseUrl, evsCallScopes(ctx, call))
	}
	response, err = self.sendTo(ctx, call, endpoint)
	if errors.Is(err, errEvsNoServiceToken) {
		return nil, fmt.Errorf("%w, and no new one: %w", ErrEvsUnauthorized, err)
	}
	return response, err
}

// One attempt at endpoint. A raw body goes as a fresh reader of its source, its count stated, and a local failure
// reading it is the attempt's answer whatever came back (the file's comment); its readers close with the attempt but
// for a 200's, which close themselves once read.
func (self *evsHttp) sendTo(ctx context.Context, call *evsCall, endpoint *evsHttpEndpoint) (*evsHttpResponse, error) {
	var body []byte
	if call.body != nil {
		var err error
		body, err = proto.MarshalOptions{Deterministic: true}.Marshal(call.body)
		if err != nil {
			return nil, fmt.Errorf("evs %s: a body that does not marshal: %w", call.route, err)
		}
	}
	token := ""
	if !endpoint.peerAuthenticated {
		var err error
		token, err = endpoint.serviceToken(ctx, endpoint.baseUrl, evsCallScopes(ctx, call))
		if err != nil {
			return nil, fmt.Errorf("evs %s: %w: %w", call.route, errEvsNoServiceToken, err)
		}
	}
	callCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(self.settings.RequestTimeout, cancel)
	request, err := http.NewRequestWithContext(callCtx, call.method, endpoint.baseUrl+call.path, bytes.NewReader(body))
	if err != nil {
		stop()
		cancel()
		return nil, fmt.Errorf("evs %s: a request that does not build", call.route)
	}
	var raw *evsRawAttempt
	switch {
	case call.rawBody != nil:
		// http.NewRequest states a length, and reopens a body, only for bytes it holds: both set here, so nothing goes
		// chunked and a retry of the transport's own starts from the first byte
		raw = &evsRawAttempt{body: call.rawBody}
		reader, err := raw.open()
		if err != nil {
			stop()
			cancel()
			return nil, fmt.Errorf("evs %s: %w: %w", call.route, errEvsRawBodyUnread, err)
		}
		request.Body, request.ContentLength, request.GetBody = reader, call.rawBody.byteCount, raw.open
		contentType := call.rawBody.contentType
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		request.Header.Set("Content-Type", contentType)
	case body != nil:
		request.Header.Set("Content-Type", evsHttpContentType)
	}
	if !endpoint.peerAuthenticated {
		request.Header.Set("Authorization", "Bearer "+token)
	} else if call.retry {
		askStoreAgain(request)
	}
	if call.beforeSend != nil {
		err = call.beforeSend()
	}
	if err == nil && ctx.Value(evsHttpQueueEndpointKey{}) != nil {
		_, err = self.endpointFor(ctx)
	}
	if err != nil {
		if raw != nil {
			raw.close()
		}
		stop()
		cancel()
		return nil, err
	}
	response, err := endpoint.transport.RoundTrip(request)
	if err != nil {
		stop()
		cancel()
		if raw != nil {
			raw.close()
			if failure := raw.failed(); failure != nil {
				// net/http answers a body's own read error as its error: a local failure, not a lost answer
				return nil, fmt.Errorf("evs %s: %w: %w", call.route, errEvsRawBodyUnread, failure)
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if callCtx.Err() != nil {
			err = fmt.Errorf("%w: %w", ErrEvsReplyLate, err)
		}
		// a transport error may hold the url, which holds only ids, but never the token
		return nil, fmt.Errorf("evs %s: %w", call.route, storeTransportFailure{error: err})
	}
	if selected, ok := ctx.Value(evsHttpQueueEndpointKey{}).(*evsHttpQueueEndpoint); ok && ctx.Err() == nil {
		selected.answered.Store(true)
	}
	if response.StatusCode == http.StatusOK || (call.accepted && response.StatusCode == http.StatusAccepted) {
		// the body's reader ends the deadline once it is closed
		heard, _ := ctx.Value(evsCallHeardKey{}).(func())
		progressed := workProgressed(ctx)
		if heard == nil {
			heard = progressed
		} else {
			told := heard
			heard = func() {
				told()
				progressed()
			}
		}
		heard()
		response.Body = &evsHttpBody{ReadCloser: response.Body, heard: heard, done: func() { stop(); cancel() }}
		return &evsHttpResponse{Response: response, endpoint: endpoint}, nil
	}
	defer func() {
		response.Body.Close()
		if raw != nil {
			// after the answer is read: a reader closed under a body still being sent would cut the connection
			raw.close()
		}
		stop()
		cancel()
	}()
	if raw != nil {
		if failure := raw.failed(); failure != nil {
			// what evs answered was to bytes that are not the segment
			return nil, fmt.Errorf("evs %s: %w: %w", call.route, errEvsRawBodyUnread, failure)
		}
	}
	if response.StatusCode == http.StatusUnauthorized {
		// 401 UNAUTHENTICATED, as every 401 is, the lb answering none: an older evs sent it with no code, so the status
		// decides it alone
		return nil, fmt.Errorf("%w: %s", ErrEvsUnauthorized, call.route)
	}
	var refusalBody []byte
	var more bool
	var readErr error
	if call.readRefusal != nil {
		refusalBody, readErr = call.readRefusal(response, self.settings.ReplyMaxByteCount)
		if readErr != nil {
			return nil, readErr
		}
	} else {
		refusalBody, more, readErr = readSidecarApiBody(response.Body, self.settings.ReplyMaxByteCount)
	}
	refusal := evsErrorOfAnswer(response, refusalBody)
	if readErr == nil && !more && ctx.Err() == nil {
		switch {
		case endpoint.observeStoreMove != nil && refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED:
			endpoint.observeStoreMove(refusal)
		case endpoint.observeStoreStop != nil && refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVING:
			endpoint.observeStoreStop(call.repoId)
		}
	}
	if readErr == nil && !more && self.repoEnded != nil && !endpoint.peerAuthenticated && call.repoId != (Id{}) &&
		refusal.Code == protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING {
		self.repoEnded(call.repoId)
	}
	return nil, refusal
}

// A 200's body, which ends the call's deadline when closed.
type evsHttpBody struct {
	io.ReadCloser
	heard func()
	done  func()
}

// The answer's next bytes. Each that comes is told to the read's joined callers, so a slow answer is not taken for a silent one.
func (self *evsHttpBody) Read(data []byte) (int, error) {
	count, err := self.ReadCloser.Read(data)
	if 0 < count {
		self.heard()
	}
	return count, err
}

// Closes the body and ends the call's deadline.
func (self *evsHttpBody) Close() error {
	err := self.ReadCloser.Close()
	self.done()
	return err
}

// The *EvsError a refusal's status and body give. A body that does not parse leaves the code the status's own:
// UNAVAILABLE for a 503, WAIT for a 429, else unspecified, so a proxy's error page is never read as a code.
//
// A 502 or 504 whose body is not an evs refusal, an EvsRefusalReply naming a code of §11.8's table, is the lb's
// answer and no answer from evs at all (QD-758): nginx's, when the block a request reached died or went silent
// under it and it could not pass the request on, as with a streamed segment PUT once its body has begun, or when
// its tries ran out. Nothing of its body is read, and its outcome is unknown, so retryRefusingNothing sends the same
// bytes again after ReadRetryWait, as for no answer, until §11.8's 200, 409 or 412; a read, which retries no lost
// answer here, takes it as it took one before. An evs refusal a 502 or 504 carries keeps its meaning, as any other
// answer's does.
func evsErrorOfAnswer(response *http.Response, body []byte) *EvsError {
	reply := &protocol.EvsRefusalReply{}
	parsed := len(body) != 0 && proto.Unmarshal(body, reply) == nil
	if response.StatusCode == http.StatusBadGateway || response.StatusCode == http.StatusGatewayTimeout {
		if _, refusal := EvsRefusalStatus(reply.GetCode()); !parsed || !refusal {
			return &EvsError{Status: response.StatusCode, OutcomeUnknown: true}
		}
	}
	evsError := &EvsError{Status: response.StatusCode}
	_, evsError.retryAfterHeaderPresent = response.Header["Retry-After"]
	if parsed {
		if status, ok := EvsRefusalStatus(reply.GetCode()); ok && status == response.StatusCode {
			evsError.Code = reply.GetCode()
		}
		if pushId, err := IdFromBytes(reply.GetPushId()); err == nil {
			evsError.PushId = &pushId
		}
		evsError.Recorded = reply.GetRecorded()
		evsError.RetryAfter = time.Duration(reply.GetRetryAfterMs()) * time.Millisecond
		evsError.OutcomeUnknown = reply.GetOutcome() == protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN
		for _, path := range reply.GetPaths() {
			if tokenPath, err := ParseEvsTokenPath(path.GetToken()); err == nil {
				evsError.Paths = append(evsError.Paths, tokenPath)
			}
		}
		evsError.NeedsFormat = reply.GetNeedsFormat()
		evsError.Quota = reply.GetQuota()
		evsError.DepositHead = reply.GetDepositHead()
		if evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED {
			evsError.MovedTo = reply.GetMovedTo()
		}
		evsError.Arriving = evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING && reply.GetArriving()
	}
	if evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
		switch response.StatusCode {
		case http.StatusServiceUnavailable:
			evsError.Code = protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE
		case http.StatusTooManyRequests:
			evsError.Code = protocol.EvsRefusalCode_EVS_REFUSAL_WAIT
		}
	}
	if evsError.RetryAfter <= 0 {
		if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && 0 < seconds {
			evsError.RetryAfter = time.Duration(seconds) * time.Second
		}
	}
	return evsError
}

// Reads a read reply's frames one at a time: u32be(length) | EvsReadFrame, each at most the format's
// ReadFrameMaxByteCount, the last with end set. A directory's deltas come one a frame after its path frame, each a
// path frame of its token path with continues set and that delta alone (QD-662), with its delta_proofs entry beside
// it (QD-681), which Next folds back into the path's deltas and delta_proofs, one proof entry a delta, at most
// ReadPathDeltaMaxCount of them, so a caller sees a path in one frame as before; a frame with error set ends the
// reply as that refusal. A reader that sets borrowBodies reads every frame into one buffer, and an object frame's
// body is left there, not copied out, so it holds only until the next frame is read (owner decision 814). Not safe
// for concurrent use.
type EvsReadFrames struct {
	in     *evsReplyBody
	format *EvsFormatSettings
	ended  bool
	// the frame read past a path's last delta frame, or the error met reading it, which the next call returns
	held    *protocol.EvsReadFrame
	heldErr error
	// set by a reader that keeps no object's body past the next frame (postRead), and the buffer each frame is read
	// into then
	borrowBodies bool
	buffer       []byte
}

// Reads frames from in, under the format's bounds.
func NewEvsReadFrames(in io.Reader) *EvsReadFrames {
	return &EvsReadFrames{in: &evsReplyBody{Reader: in}, format: DefaultEvsFormatSettings()}
}

// The next frame, a path's delta frames folded into it. io.EOF once the frame with end set has been read; a stream
// that stops before it, a frame that does not parse or passes its bound, or a delta frame that does not continue the
// path before it, is ErrEvsReplyInvalid; one whose reader fails before it is ErrEvsReplyCut with that failure; an error
// frame is evs's *EvsError, UNAVAILABLE as evs sends it.
func (self *EvsReadFrames) Next() (*protocol.EvsReadFrame, error) {
	frame, err := self.nextFrame()
	if err != nil || frame.GetPath() == nil {
		return frame, err
	}
	path := frame.GetPath()
	if path.GetContinues() {
		return nil, fmt.Errorf("%w: a delta frame with no path before it", ErrEvsReplyInvalid)
	}
	for {
		following, err := self.nextFrame()
		if err != nil {
			// the path stands as far as it came; the error ends the reply at the next call
			self.heldErr = err
			return frame, nil
		}
		if !following.GetPath().GetContinues() {
			self.held = following
			return frame, nil
		}
		delta := following.GetPath()
		if !evsDeltaFrameContinues(path, following) {
			return nil, fmt.Errorf("%w: a delta frame that does not continue the path before it", ErrEvsReplyInvalid)
		}
		if self.format.ReadPathDeltaMaxCount <= len(path.GetDeltas()) {
			return nil, fmt.Errorf("%w: a path of more than %d deltas", ErrEvsReplyInvalid, self.format.ReadPathDeltaMaxCount)
		}
		// one delta_proofs entry a delta, in order: an entry a frame left out is an empty proof, which stands only for
		// an inline statement's delta (QD-681)
		if len(path.GetDeltas()) < len(path.GetDeltaProofs()) {
			return nil, fmt.Errorf("%w: a path of more delta proofs than deltas", ErrEvsReplyInvalid)
		}
		for len(path.GetDeltaProofs()) < len(path.GetDeltas()) {
			path.DeltaProofs = append(path.DeltaProofs, &protocol.EvsDeltaProof{})
		}
		path.Deltas = append(path.Deltas, delta.GetDeltas()...)
		if len(delta.GetDeltaProofs()) == 1 {
			path.DeltaProofs = append(path.DeltaProofs, delta.GetDeltaProofs()[0])
		} else {
			path.DeltaProofs = append(path.DeltaProofs, &protocol.EvsDeltaProof{})
		}
	}
}

// Whether a delta frame continues path: its token path, one delta, at most that delta's one delta_proofs entry, and
// nothing else, so no part of a path but its deltas and their proofs is ever taken from a frame after its own.
func evsDeltaFrameContinues(path *protocol.EvsReadPathReply, frame *protocol.EvsReadFrame) bool {
	delta := frame.GetPath()
	if frame.GetHead() != nil || frame.GetStatement() != nil || frame.GetBehind() != 0 || frame.GetMore() != 0 ||
		frame.GetObject() != nil || frame.GetEnd() || frame.GetError() != nil {
		return false
	}
	if len(delta.GetDeltas()) != 1 || 1 < len(delta.GetDeltaProofs()) || len(delta.GetTokenPath()) != len(path.GetTokenPath()) {
		return false
	}
	for i, token := range delta.GetTokenPath() {
		if !bytes.Equal(token, path.GetTokenPath()[i]) {
			return false
		}
	}
	// what is left once its token path, its delta, that delta's proof and continues are set aside, with no copy of
	// the delta's bytes
	tokenPath, deltas, deltaProofs := delta.TokenPath, delta.Deltas, delta.DeltaProofs
	delta.TokenPath, delta.Deltas, delta.DeltaProofs, delta.Continues = nil, nil, nil, false
	rest := proto.Size(delta)
	delta.TokenPath, delta.Deltas, delta.DeltaProofs, delta.Continues = tokenPath, deltas, deltaProofs, true
	return rest == 0
}

// The next frame as it came. A frame with error set ends the reply: its refusal, with nothing read after it.
func (self *EvsReadFrames) nextFrame() (*protocol.EvsReadFrame, error) {
	if held := self.held; held != nil {
		self.held = nil
		return held, nil
	}
	if err := self.heldErr; err != nil {
		self.heldErr = nil
		return nil, err
	}
	if self.ended {
		return nil, io.EOF
	}
	lengthBytes := [4]byte{}
	if _, err := io.ReadFull(self.in, lengthBytes[:]); err != nil {
		return nil, self.shortReply("a read reply that ends before its last frame")
	}
	length := binary.BigEndian.Uint32(lengthBytes[:])
	if uint64(self.format.ReadFrameMaxByteCount) < uint64(length) {
		return nil, fmt.Errorf("%w: a read frame of %d bytes", ErrEvsReplyInvalid, length)
	}
	var frameBytes []byte
	if self.borrowBodies {
		if cap(self.buffer) < int(length) {
			// a frame past half the bound takes a buffer of the bound, which a range's next frames fit
			size := int(length)
			if self.format.ReadFrameMaxByteCount/2 < size {
				size = self.format.ReadFrameMaxByteCount
			}
			self.buffer = make([]byte, size)
		}
		frameBytes = self.buffer[:length]
	} else {
		frameBytes = make([]byte, length)
	}
	if _, err := io.ReadFull(self.in, frameBytes); err != nil {
		return nil, self.shortReply("a read frame cut short")
	}
	frame := &protocol.EvsReadFrame{}
	var err error
	if self.borrowBodies {
		err = evsUnmarshalReadFrameBorrowing(frameBytes, frame)
	} else {
		err = proto.Unmarshal(frameBytes, frame)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: a read frame that does not parse", ErrEvsReplyInvalid)
	}
	if refusal := frame.GetError(); refusal != nil {
		self.ended = true
		return nil, evsErrorOfReadFrame(refusal)
	}
	if frame.GetEnd() {
		self.ended = true
	}
	return frame, nil
}

// A reply that stopped before its end: cut on its way where its reader failed, else a malformed one.
func (self *EvsReadFrames) shortReply(what string) error {
	if failure := self.in.failure; failure != nil {
		return evsReplyCut("a read reply", failure)
	}
	return fmt.Errorf("%w: %s", ErrEvsReplyInvalid, what)
}

// The *EvsError an error frame gives: its code where it is one a refusal answers, else UNAVAILABLE, a 503 either way
// that refuses nothing, since the read changed nothing; and its retry delay.
func evsErrorOfReadFrame(refusal *protocol.EvsRefusalReply) *EvsError {
	evsError := &EvsError{
		Status:     http.StatusServiceUnavailable,
		Code:       protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE,
		RetryAfter: time.Duration(refusal.GetRetryAfterMs()) * time.Millisecond,
	}
	if status, ok := EvsRefusalStatus(refusal.GetCode()); ok && status == http.StatusServiceUnavailable {
		evsError.Code = refusal.GetCode()
	}
	return evsError
}

// One frame's bytes as a read reply carries it, for evs and for tests that stand in for it: at most the format's
// ReadFrameMaxByteCount.
func EncodeEvsReadFrame(frame *protocol.EvsReadFrame) ([]byte, error) {
	frameBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(frame)
	if err != nil {
		return nil, err
	}
	if DefaultEvsFormatSettings().ReadFrameMaxByteCount < len(frameBytes) {
		return nil, fmt.Errorf("%w: a read frame of %d bytes", ErrEvsReplyInvalid, len(frameBytes))
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(frameBytes))), frameBytes...), nil
}
