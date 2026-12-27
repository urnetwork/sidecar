//go:build !ios_extension

// A person's look at what their own repos hold. Opening the model picker, its task types and its filters stay on the
// device (DESIGN-COMPUTE §40.17), so a look must tell no service that it happened, and a read tells evs. What is behind
// the picker's rows stands in the person's repos all the same: their models key and acknowledgments in the vault, each
// sign-in in a repo of its own.
//
//	look     withEvsLook marks a context as a look and says how to repeat it. evsLooked is a repo as such a context
//	         reads it, and the repo itself for every other context: nothing that a call, a run or a write rests on is
//	         read as a look
//	held     what History, ReadHead and List last gave of main, as the verifying reader gave it, with the pin it was
//	         read at. The answers are held and never what a caller made of them, so which writer counts and what has
//	         expired are judged again at each look
//	current  a held answer answers again only while this client follows the whole of main, its rounds running and its
//	         lease standing, and knows of nothing newer: main's pin is the one the answer was read at, no hint names a
//	         later version and no push of this device committed at one. Anything else asks, as every read did
//	bound    LookHeldByteCount for all that a client holds so. An answer past it is given and not held
//	again    a change the subscriber raises on main of a repo looked at repeats the last look of each surface that has
//	         read it, then and there. The reads that a change makes so come at the change and not when the person looks
//	         next. A surface that need not hide when it is looked at gives nothing to repeat, and asks at its next look:
//	         the programs' views, which read every agent's card, status and summary and each time asked for all of them
//
// The first look at a repo leases main for it, unless another subscription of the client has. An owner-bound repo that
// this sidecar does not write is asked at each look, since each of its reads leaves a receipt (§8.19).
//
// On every leg but the iOS extension, which shows no one anything and looks at no repo (evs_read_extension.go). Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"sync"
	"time"
)

// The context key of a look.
type evsLookKey struct{}

// One look, as its context carries it.
type evsLook struct {
	// The surface that looks, which has one last look: the picker's is "".
	surface string
	// Looks once more, on a context marked as this look is; nil for a surface whose looks no change repeats.
	again func(ctx context.Context)
}

// ctx for a person's look (see the file header), which again repeats once a repo it read has moved.
func withEvsLook(ctx context.Context, again func(ctx context.Context)) context.Context {
	return withEvsSurfaceLook(ctx, "", again)
}

// withEvsLook for a surface of its own, whose looks leave the last look of every other to be repeated.
func withEvsSurfaceLook(ctx context.Context, surface string, again func(ctx context.Context)) context.Context {
	return context.WithValue(ctx, evsLookKey{}, &evsLook{surface: surface, again: again})
}

// repo as ctx reads it: through the answers this device holds where ctx is a look and repo a client's repo, else repo.
func evsLooked[R any](ctx context.Context, repo R) R {
	look, _ := ctx.Value(evsLookKey{}).(*evsLook)
	asked, _ := any(repo).(*EvsRepo)
	if look == nil || asked == nil {
		return repo
	}
	looked, ok := any(&evsLookedRepo{EvsRepo: asked, look: look}).(R)
	if !ok {
		return repo
	}
	return looked
}

// The one read of a repo that a sealed file's reader makes.
type evsHeadReader interface {
	ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
}

// A repo as a look reads it.
type evsLookedRepo struct {
	*EvsRepo
	look *evsLook
}

// EvsRepo.ReadHead, or the answer held.
func (self *evsLookedRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	answer, held, err := self.client.looks.answer(ctx, self, "head", args, func() (*evsLookAnswer, error) {
		// out bounds what the caller takes, so the copy is never larger than that
		var data bytes.Buffer
		info, err := self.EvsRepo.ReadHead(ctx, args, io.MultiWriter(out, &data))
		return &evsLookAnswer{info: info, data: data.Bytes(), passing: err == nil && (info.Offline != nil || info.Drop != nil)}, err
	})
	if err != nil {
		return nil, err
	}
	if held {
		if _, err := out.Write(answer.data); err != nil {
			return nil, err
		}
	}
	info := *answer.info
	return &info, nil
}

// What a look asked of a repo's main ref.
type evsLookQuestion struct {
	method       string
	path         string
	version      uint64
	settings     bool
	indexFiles   bool
	provenance   bool
	newestLife   bool
	noWait       bool
	maxByteCount int64
	versionCount int
}

// Where a ref's pin stood, the zero value for none.
type evsLookPin struct {
	version uint64
	chain   [sha256.Size]byte
}

// One answer, by the method that gave it.
type evsLookAnswer struct {
	history *EvsHistory
	listing *EvsListing
	info    *EvsFileInfo
	data    []byte
	// the path is not there: the error that said so
	absent error
	// true of this moment alone, as an answer of the offline cache is: never held
	passing bool
	// main's pin before and after the read
	pin evsLookPin
}

// About what an answer takes in memory: its bytes, and a row's fields, names and links for each version and entry.
func (self *evsLookAnswer) byteCount() int64 {
	const rowByteCount = 256
	rows := 1
	if self.history != nil {
		rows += len(self.history.Versions)
	}
	if self.listing != nil {
		rows += len(self.listing.Entries)
	}
	return int64(len(self.data)) + rowByteCount*int64(rows)
}

// What a client holds of one repo for the looks at it.
type evsRepoLooks struct {
	// main's id
	refId           Id
	questionAnswers map[evsLookQuestion]*evsLookAnswer
	// the surfaces that read this repo and have a look to repeat
	surfaces map[string]bool
	// main's subscription, nil until one was made for the looks, whether one is being made, and when the next may be
	// tried once one was refused
	subscription *EvsSubscription
	subscribing  bool
	subscribeAt  time.Time
}

// A client's looks. See the file header.
type evsLooks struct {
	client *EvsClient
	// the life of the repeated looks and of the subscriptions' first leases, which the client's Close ends
	ctx    context.Context
	cancel context.CancelFunc

	stateLock   sync.Mutex
	repoIdLooks map[Id]*evsRepoLooks
	// what the answers of all repos take, within LookHeldByteCount
	heldByteCount int64
	// the last look of each surface that read a repo here, which a change of that repo repeats
	surfaceLooks map[string]*evsLook
	// the surfaces whose last look is still to be repeated, and whether looks are being repeated
	movedSurfaces map[string]bool
	repeating     bool
}

// The looks of client, none yet.
func newEvsLooks(client *EvsClient) *evsLooks {
	ctx, cancel := context.WithCancel(context.Background())
	return &evsLooks{client: client, ctx: ctx, cancel: cancel, repoIdLooks: map[Id]*evsRepoLooks{}, surfaceLooks: map[string]*evsLook{},
		movedSurfaces: map[string]bool{}}
}

// Ends what the looks run in the background. A client built without looks, a nil self, has none.
func (self *evsLooks) end() {
	if self != nil {
		self.cancel()
	}
}

// The answer held for args, true, or the one read gives now, which is held from then on where it may be. A nil self holds
// none.
func (self *evsLooks) answer(ctx context.Context, repo *evsLookedRepo, method string, args *EvsReadArgs, read func() (*evsLookAnswer, error)) (*evsLookAnswer, bool, error) {
	if self == nil || args == nil || args.RefName != nil || args.RefId != nil || args.After != nil || args.Fresh {
		answer, err := read()
		return answer, false, err
	}
	looks := self.of(ctx, repo)
	if looks == nil {
		answer, err := read()
		return answer, false, err
	}
	question := evsLookQuestion{method: method, path: args.Path, version: args.Version, settings: args.Settings, indexFiles: args.IndexFiles,
		provenance: args.Provenance, newestLife: args.NewestLife, noWait: args.NoWait, maxByteCount: args.MaxByteCount,
		versionCount: args.VersionCount}
	held := func() *evsLookAnswer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if repo.look.again != nil {
			self.surfaceLooks[repo.look.surface] = repo.look
			looks.surfaces[repo.look.surface] = true
		}
		return looks.questionAnswers[question]
	}()
	if held != nil && self.current(repo.repoId, looks.refId, held.pin) {
		return held, true, held.absent
	}

	before, pinned := self.pin(repo.repoId, looks.refId)
	answer, err := read()
	if errors.Is(err, ErrEvsPathAbsent) {
		answer = &evsLookAnswer{absent: err}
	} else if err != nil {
		return nil, false, err
	}
	after, stillPinned := self.pin(repo.repoId, looks.refId)
	if pinned && stillPinned && before == after && !answer.passing {
		answer.pin = after
		self.hold(looks, question, answer)
	}
	self.follow(repo.EvsRepo, looks)
	return answer, false, answer.absent
}

// Holds answer for question, within LookHeldByteCount.
func (self *evsLooks) hold(looks *evsRepoLooks, question evsLookQuestion, answer *evsLookAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// what was read at another pin answers no look any more, nor does what this answer replaces
	maps.DeleteFunc(looks.questionAnswers, func(asked evsLookQuestion, other *evsLookAnswer) bool {
		if other.pin == answer.pin && asked != question {
			return false
		}
		self.heldByteCount -= other.byteCount()
		return true
	})
	if self.client.settings.LookHeldByteCount < self.heldByteCount+answer.byteCount() {
		return
	}
	self.heldByteCount += answer.byteCount()
	looks.questionAnswers[question] = answer
}

// What is held of repo, made at its first look; nil where a look at it must ask: main's id or the verified state does not
// read, or a read of the repo leaves a receipt.
func (self *evsLooks) of(ctx context.Context, repo *evsLookedRepo) *evsRepoLooks {
	if receipt, err := self.client.needsReceipt(repo.repoId); err != nil || receipt {
		return nil
	}
	made := func() *evsRepoLooks {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoIdLooks[repo.repoId]
	}
	if looks := made(); looks != nil {
		return looks
	}
	refId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return nil
	}
	looks, first := func() (*evsRepoLooks, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if looks := self.repoIdLooks[repo.repoId]; looks != nil {
			return looks, false
		}
		looks := &evsRepoLooks{refId: refId, questionAnswers: map[evsLookQuestion]*evsLookAnswer{}, surfaces: map[string]bool{}}
		self.repoIdLooks[repo.repoId] = looks
		return looks, true
	}()
	if first {
		self.client.AddRepoChangeListener(&repo.repoId, func(change *EvsRepoChange) {
			if change.RefId == refId {
				self.moved(looks)
			}
		})
	}
	return looks
}

// Where the ref's pin stands, false where the pins do not read.
func (self *evsLooks) pin(repoId Id, refId Id) (evsLookPin, bool) {
	pin, found, err := self.client.pins.Pin(repoId, refId)
	if err != nil {
		return evsLookPin{}, false
	}
	if !found {
		return evsLookPin{}, true
	}
	return evsLookPin{version: pin.Version, chain: pin.Chain}, true
}

// Whether what was read at pin is still all this client knows of the ref (the file header's current row).
func (self *evsLooks) current(repoId Id, refId Id, pin evsLookPin) bool {
	now, pinned := self.pin(repoId, refId)
	return pinned && now == pin && self.client.hintedVersion(repoId, refId) <= pin.version &&
		self.client.epochs.ownFloor(repoId, refId) <= pin.version && self.client.subscriber.followsWhole(repoId, refId)
}

// Has main leased for the looks, on its own goroutine, unless the client follows it already or keeps no subscriptions. A
// refused lease is tried again at a look SubscribeRetryMaxWait later.
func (self *evsLooks) follow(repo *EvsRepo, looks *evsRepoLooks) {
	if !self.client.subscriber.running() || self.client.subscriber.followsWhole(repo.repoId, looks.refId) {
		return
	}
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if looks.subscription != nil || looks.subscribing || self.ctx.Err() != nil || self.client.clock.Now().Before(looks.subscribeAt) {
			return false
		}
		looks.subscribing = true
		return true
	}()
	if !first {
		return
	}
	go func() {
		subscription, err := repo.Subscribe(self.ctx, &EvsSubscribeArgs{RefId: &looks.refId})
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		looks.subscribing = false
		looks.subscription = subscription
		if err != nil {
			looks.subscribeAt = self.client.clock.Now().Add(self.client.settings.SubscribeRetryMaxWait)
		}
	}()
}

// A change on a repo looked at: the last look of each surface that read it is repeated, once for the changes that come
// while they are. It runs on the subscriber's goroutine and does not block.
func (self *evsLooks) moved(looks *evsRepoLooks) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	maps.Copy(self.movedSurfaces, looks.surfaces)
	if self.repeating || len(self.movedSurfaces) == 0 || self.ctx.Err() != nil {
		return
	}
	self.repeating = true
	go self.repeat()
}

// Repeats the last look of each moved surface until no change came while it did.
func (self *evsLooks) repeat() {
	for {
		surfaceLooks := func() []*evsLook {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			surfaceLooks := []*evsLook{}
			if self.ctx.Err() == nil {
				for surface := range self.movedSurfaces {
					surfaceLooks = append(surfaceLooks, self.surfaceLooks[surface])
				}
			}
			clear(self.movedSurfaces)
			self.repeating = 0 < len(surfaceLooks)
			return surfaceLooks
		}()
		if len(surfaceLooks) == 0 {
			return
		}
		for _, look := range surfaceLooks {
			look.again(context.WithValue(self.ctx, evsLookKey{}, look))
		}
	}
}
