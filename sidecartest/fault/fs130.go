//go:build !sidecar_http && !sidecar_page && !js && !ios_extension

// FS-130 on T2, the write queue's half (§22.8; §11.11's queue and settle rows; D-EVS-76, D-SDK-37, D-MCP-36's device
// half; owner decision 816; STORAGE-814 T46), over the evs world's real engine and devices (evs_world.go). D and P are
// Community devices whose store the store indexer I holds: each client's store endpoint is a peer-authenticated
// stand-in for the held store's evs/store transport (Fs130Link) in front of the world's model of the lb, its hints
// naming I, each request carrying the token the world's evs asks of every device in place of the held store's own
// admission (FS-129's), and I going away from a device and coming back as a step says, every request meanwhile
// answering EVS_HOLDER_OFFLINE naming I, as the device's link does (storage_current_remote.go). I's engine is evs1,
// the one instance D and P reach, and the world's reader reads what landed from evs itself. D's and P's clients are
// Net processes over stores each keeps across a kill, so a Kill drops a client's memory and a Restart builds it again
// from its store alone.
//
//	Fs130QueueDelivered  the twin: D and P each write online through I, and P reads the path D wrote. I away from
//	                     both: D queues a change of that path and one of its own path, P one of its own path and one
//	                     of the shared path from the same base; each counts "2 changes waiting for I", D's read of the
//	                     shared path shows its change as `queued:<id>`, and D's read of what its cache lacks answers
//	                     EVS_HOLDER_OFFLINE naming I at once. D killed between queuing and delivery keeps both. I
//	                     back: D's first round is killed after its first change's attempt was kept SENT and before its
//	                     POST, and the round of the D built again waits on that attempt until its bound passes; then,
//	                     with each push's answer applied and then dropped, D's two changes commit in the order made,
//	                     each once by its push id, D having posted one push per change. P's first push is applied and
//	                     its answer lost with its link, and the round after I is back resolves it from the history
//	                     with nothing sent again; P's change of the shared path, whose base D's change passed, ends in
//	                     PATH_CONFLICT kept against its queue_id with evs_conflict raised, as the same push sent online
//	                     ends. Then D queues two more, and I, killed after the first's head CAS and before its answer,
//	                     comes back, the round after it resolving that push from the history before the next goes.
//	Fs130QueueRefused    a change D queued away from I, while P, which still reaches I, deletes the repo: once I is
//	                     back the change is refused 409 REPO_DELETED and kept against its queue_id with that code.
//
// After every step FI-32 (fi32.go) reads what the schedule witnessed, beside the world's checks: FI-1, FI-2, FI-3,
// FI-6 and FI-15, the outcomes and the alarms. S14 (sidecartest's scenario_s14_test.go) runs the same world under the
// privacy harness and the schema guard.
//
// Readings and gaps: FS-130's exhaustive schedules (RunRow's explorer, every write's lost response and the child
// processes) are the review phase's, so fs130_test.go runs each schedule fixed beside its twin, and the case's own
// TestFs130, which calls RunRow, waits for them, the gate reading the row missing until then. FS-130's cache clauses
// are T45's (fs130_cache_test.go). The git-mode ref's 412 TIP and settle are the local tier's journal's
// (evs_local_journal_test.go); a 2 GiB cache past which 3 GiB of queued writes stay whole, ur storage cache's caps and
// a week offline with 10,000 changes run in sidecar's own tests (evs_mirror_cache_test.go, evs_queue_test.go,
// evs_queue_deliver_test.go), whose clients reach a stand-in of evs; and T3 and T4 wait for server's sidecart3 and the
// app hosts.

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs130 = Register("FS-130", "", []Tier{TierT2}, Twin(Fs130QueueRefused, Fs130QueueDelivered))

// I's config device name, as D's and P's links give it.
const fs130HolderName = "I"

// The write queue's barrier after a change's attempt was kept SENT and before its first POST (sidecar's
// evs_queue_deliver.go).
const fs130BarrierQueueSent = "evs.queue.sent"

// The devices whose store I holds.
var fs130Devices = []string{"D", "P"}

// What a link answers a push whose answer a step drops, once the push applied: a lost response.
var errFs130AnswerDropped = errors.New("fs130: the push applied and its answer was lost")

// I's sidecar_id, the same on every run.
func fs130QueueHolderId() sidecar.Id {
	sum := sha256.Sum256([]byte("fs130 queue holder I"))
	return sidecar.Id(sum[:16])
}

// A device's link to I: see the file header. Its hints name I; each request carries the device's token for the world's
// evs; while I is away from the device each request answers EVS_HOLDER_OFFLINE naming I; and the first answer to each
// of the next pushes a step names is dropped once the push applied: a transport error, or EVS_HOLDER_OFFLINE with the
// link gone with it.
type Fs130Link struct {
	lb       http.RoundTripper
	holderId sidecar.Id
	token    func() (string, error)
	now      func() time.Time

	stateLock sync.Mutex
	away      bool
	since     time.Time
	// pushes whose first answer is still to be dropped, and whether the link goes as each is
	drops    int
	dropGoes bool
	dropped  map[sidecar.Id]bool
}

func (self *Fs130Link) HintHolderId() sidecar.Id {
	return self.holderId
}

func (self *Fs130Link) StorageGenesisSha256() [sha256.Size]byte {
	return sha256.Sum256([]byte("fs130 queue store Genesis"))
}

// Cache reads refer to the same store as queued writes.
func (self *Fs130Link) HintStoreGenesis() [sha256.Size]byte {
	return self.StorageGenesisSha256()
}

// No hints stream: the queue's rounds are this row's, each a step's.
func (self *Fs130Link) FeedHints(ctx context.Context, lane *sidecar.PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

func (self *Fs130Link) offline(since time.Time) error {
	return &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Holder: fs130HolderName, Since: since, Err: sidecar.ErrStorageHolderOffline}
}

func (self *Fs130Link) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	away, since, drops := self.away, self.since, self.drops
	self.stateLock.Unlock()
	if away {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, self.offline(since)
	}
	token, err := self.token()
	if err != nil {
		return nil, err
	}
	request = request.Clone(request.Context())
	request.Header.Set("Authorization", "Bearer "+token)
	drop, goes := false, false
	if 0 < drops && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") && request.Body != nil {
		body, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		if pushId, ok := evsWorldPushIdOf(request, body); ok {
			self.stateLock.Lock()
			if 0 < self.drops && !self.dropped[pushId] {
				self.drops -= 1
				self.dropped[pushId] = true
				drop, goes = true, self.dropGoes
			}
			self.stateLock.Unlock()
		}
	}
	response, err := self.lb.RoundTrip(request)
	if !drop || err != nil {
		return response, err
	}
	// applied, and its answer lost
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if goes {
		self.goAway()
		self.stateLock.Lock()
		since := self.since
		self.stateLock.Unlock()
		return nil, self.offline(since)
	}
	return nil, errFs130AnswerDropped
}

func (self *Fs130Link) goAway() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.away {
		self.away, self.since = true, self.now()
	}
}

func (self *Fs130Link) comeBack() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.away = false
}

// The first answer of each of the next count pushes is dropped once the push applied, and the link goes with each where
// goes says so.
func (self *Fs130Link) dropAnswers(count int, goes bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.drops, self.dropGoes = count, goes
}

// How many pushes' answers the link dropped so far, and how many it is still to drop.
func (self *Fs130Link) droppedCounts() (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.dropped), self.drops
}

// One change a step queued, with its write in the world's ledger.
type fs130Queued struct {
	device string
	write  *evsWorldWrite
}

// FS-130's world: see the file header.
type Fs130World struct {
	World    *EvsWorld
	holderId sidecar.Id
	witness  *fi32Witness

	stateLock sync.Mutex
	links     map[string]*Fs130Link
	// the store each device's client keeps across a kill
	stores map[string]sidecar.SidecarStore
	// each queued change, by queue_id, and each device's in the order queued
	queued map[sidecar.Id]*fs130Queued
	order  map[string][]sidecar.Id
	// the queue_ids each device's evs_conflict events named
	conflicts map[string][]sidecar.Id
}

// The evs world of FS-130's file header on net, its instances' handlers serving through the Net's privacy capture
// where capture says so (S14).
func NewFs130World(net *Net, capture bool) *Fs130World {
	settings := DefaultEvsWorldSettings()
	settings.Instances = []string{"evs1", "evsr"}
	settings.Devices = []*EvsWorldDeviceSettings{
		{Name: "D", Instances: []string{"evs1"}, Writer: true},
		{Name: "P", Instances: []string{"evs1"}, Writer: true},
		{Name: "reader", Instances: []string{"evsr"}},
	}
	settings.Capture = capture
	world := NewEvsWorld(net, settings)
	return &Fs130World{
		World:     world,
		holderId:  fs130QueueHolderId(),
		witness:   newFi32Witness(world, fs130Devices),
		links:     map[string]*Fs130Link{},
		stores:    map[string]sidecar.SidecarStore{},
		queued:    map[sidecar.Id]*fs130Queued{},
		order:     map[string][]sidecar.Id{},
		conflicts: map[string][]sidecar.Id{},
	}
}

// The world's checks with FI-32's.
func (self *Fs130World) Checks() []Invariant {
	return self.World.Checks(FI(32))
}

// The first step: the world set up, D's and P's links to I, each device's client started over a store it keeps as a
// Net process of its name, and FI-32's witness.
func (self *Fs130World) Setup(ctx context.Context, net *Net) error {
	if err := self.World.Setup(ctx, net); err != nil {
		return err
	}
	repoScope := "repo:" + self.World.RepoId.String()
	for _, name := range fs130Devices {
		device := self.World.Device(name)
		link := &Fs130Link{
			lb:       device.transport,
			holderId: self.holderId,
			token: func() (string, error) {
				return self.World.issueToken(device, []string{repoScope + ":rw", repoScope + ":admin"})
			},
			now:     net.Clock().Now,
			dropped: map[sidecar.Id]bool{},
		}
		self.stateLock.Lock()
		self.links[name] = link
		self.stores[name] = sidecartest.NewFakeStore().Root()
		self.stateLock.Unlock()
		if device.Client != nil {
			// the world's own client of the device, over a store nothing keeps: this world's takes its place
			device.Client.Close()
		}
		if _, err := net.AddProcess(name, self.startClient); err != nil {
			return fmt.Errorf("%s's client: %w", name, err)
		}
	}
	_, err := net.AddProcess(fi32WitnessName, func(context.Context, string) (any, error) {
		return self.witness, nil
	})
	return err
}

// D's or P's client over the store it keeps, built as the world's startDevice builds a device's, its store endpoint
// its link to I: what Setup starts and a Restart builds again from that store alone.
func (self *Fs130World) startClient(ctx context.Context, name string) (any, error) {
	world := self.World
	device := world.Device(name)
	self.stateLock.Lock()
	link, store := self.links[name], self.stores[name]
	self.stateLock.Unlock()
	if link == nil || store == nil {
		return nil, fmt.Errorf("%s has no link to I: Setup runs first", name)
	}
	world.stateLock.Lock()
	gkm := world.gkm
	world.stateLock.Unlock()
	device.Gkm = gkm.Client(device.Signer.SidecarId, device.Signer.Sign)
	device.Gkm.AuthAdvanced(world.viewOf(device, world.currentView()))
	identity := &sidecar.SidecarIdentity{
		NetworkId: world.NetworkId, SidecarId: device.Signer.SidecarId, ClientId: device.ClientId, Generation: 1,
		IdentityPublicKey: device.Signer.PublicKey(),
	}
	settings := sidecar.DefaultEvsSettings()
	// one helper goroutine at a time, as the world's devices
	settings.UploadConcurrency = 1
	settings.PartConcurrency = 1
	client, err := sidecar.NewEvsClient(&sidecar.EvsClientArgs{
		NetworkId: world.NetworkId,
		EvsUrl:    "https://evs.example",
		Transport: device.transport,
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			return world.issueToken(device, scopes)
		},
		Sign:     sidecar.EvsSignFunction(device.Signer.Sign),
		Identity: func() *sidecar.SidecarIdentity { return identity },
		Gkm:      device.Gkm,
		Store:    store,
		Config:   func() sidecar.GkmAuthView { return world.viewOf(device, world.currentView()) },
		FileStatement: func(ctx context.Context, signedType bridge.SignedType, statement proto.Message) error {
			return world.fileStatement(device, signedType, statement)
		},
		Emit: func(event sidecar.SidecarEvent) {
			self.emitted(name, event)
		},
		Clock:    &evsWorldDeviceClock{clock: world.net.Clock(), actors: world.net.Actors(), device: name},
		Log:      sidecar.NewNoopLogger(),
		Settings: settings,
	})
	if err != nil {
		return nil, err
	}
	if err := client.SetStoreEndpoint(sidecar.StorageEndpoint{Url: "https://evs.example", Transport: link, PeerAuthenticated: true}); err != nil {
		client.Close()
		return nil, err
	}
	device.Client = client
	device.Repo = client.Repo(world.RepoId)
	return client, nil
}

// A device's event: an alarm goes to the world's, which NoAlarms reads, and an evs_conflict is kept by its queue_id.
func (self *Fs130World) emitted(name string, event sidecar.SidecarEvent) {
	switch event.Kind {
	case sidecar.SidecarEventEvsAlarm:
		self.World.stateLock.Lock()
		defer self.World.stateLock.Unlock()
		self.World.deviceAlarms[name] = append(self.World.deviceAlarms[name], fmt.Sprintf("%s at %q", event.EvsAlarm, event.Path))
	case sidecar.SidecarEventEvsConflict:
		if event.RequestId == nil {
			return
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.conflicts[name] = append(self.conflicts[name], *event.RequestId)
	}
}

// The running client of a device.
func (self *Fs130World) client(net *Net, name string) (*sidecar.EvsClient, error) {
	client, ok := net.Process(name).(*sidecar.EvsClient)
	if !ok {
		return nil, fmt.Errorf("%s's client is not running", name)
	}
	return client, nil
}

// A step action: I goes away from each device named, each request of its answering EVS_HOLDER_OFFLINE naming I.
func (self *Fs130World) Away(names ...string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, name := range names {
			self.stateLock.Lock()
			link := self.links[name]
			self.stateLock.Unlock()
			link.goAway()
			self.witness.setBack(name, false)
		}
		return nil
	}
}

// A step action: I answers each device named again.
func (self *Fs130World) Back(names ...string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, name := range names {
			self.stateLock.Lock()
			link := self.links[name]
			self.stateLock.Unlock()
			link.comeBack()
			self.witness.setBack(name, true)
		}
		return nil
	}
}

// A step action: the first answer of each of device's next count pushes is dropped once the push applied, the link
// going with each where goes says so.
func (self *Fs130World) DropAnswers(device string, count int, goes bool) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		self.stateLock.Lock()
		link := self.links[device]
		self.stateLock.Unlock()
		link.dropAnswers(count, goes)
		return nil
	}
}

// A step action: device's link dropped the answers of count pushes in all, none left to drop.
func (self *Fs130World) ExpectDropped(device string, count int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		self.stateLock.Lock()
		link := self.links[device]
		self.stateLock.Unlock()
		if dropped, left := link.droppedCounts(); dropped != count || left != 0 {
			return fmt.Errorf("%s's link dropped %d answers, not %d, with %d left to drop", device, dropped, count, left)
		}
		return nil
	}
}

// A step action: device writes content to path through I, which must commit online, as the world's Write does.
func (self *Fs130World) Write(device string, path string, content []byte) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		write, err := self.World.write(ctx, device, path, content)
		if err != nil {
			return err
		}
		if write.state != evsWorldWriteCommitted || write.version == 0 {
			return fmt.Errorf("%s's write of %q did not commit online: %v", device, path, write.err)
		}
		return nil
	}
}

// A step action: device writes content to path away from I, which must queue as the count'th change waiting and end,
// once delivered, as want with code, as the same push sent online would (FI-32's witness). The world's ledger holds
// the write pending until it ends, as it holds an online write in flight.
func (self *Fs130World) Queue(device string, path string, content []byte, count int, want sidecar.EvsQueueState, code string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		write := &evsWorldWrite{device: device, content: bytes.Clone(content), state: evsWorldWritePending}
		self.World.stateLock.Lock()
		self.World.pathWrites[path] = append(self.World.pathWrites[path], write)
		self.World.stateLock.Unlock()
		result, err := client.Repo(self.World.RepoId).Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content))})
		if err != nil {
			return fmt.Errorf("%s's write of %q away from I: %w", device, path, err)
		}
		if result.Queued == nil || result.Queued.Count != count || result.PushId != (sidecar.Id{}) || result.Version != 0 {
			return fmt.Errorf("%s's write of %q away from I is not change %d waiting: %+v, %+v", device, path, count, result, result.Queued)
		}
		self.stateLock.Lock()
		self.queued[result.Queued.QueueId] = &fs130Queued{device: device, write: write}
		self.order[device] = append(self.order[device], result.Queued.QueueId)
		self.stateLock.Unlock()
		self.witness.track(device, result.Queued.QueueId, want, code)
		return nil
	}
}

// Moves each of device's queued changes that ended to its end in the world's ledger, as an online write's goes there:
// committed at its version under its push, or refused.
func (self *Fs130World) noteEnds(device string, client *sidecar.EvsClient) error {
	self.stateLock.Lock()
	queueIds := []sidecar.Id{}
	for queueId, queued := range self.queued {
		if queued.device == device {
			queueIds = append(queueIds, queueId)
		}
	}
	self.stateLock.Unlock()
	for _, queueId := range queueIds {
		entry, ok, err := client.QueueEntry(queueId)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%s lost queued change %s", device, queueId)
		}
		self.stateLock.Lock()
		write := self.queued[queueId].write
		self.stateLock.Unlock()
		self.World.stateLock.Lock()
		switch entry.State {
		case sidecar.EvsQueueCommitted:
			write.state, write.version, write.pushId = evsWorldWriteCommitted, entry.CommitVersion, *entry.PushId
		case sidecar.EvsQueueConflict, sidecar.EvsQueueRefused:
			write.state, write.err = evsWorldWriteRefused, fmt.Errorf("queued change %s ended %s %s", queueId, entry.State, entry.Code)
		}
		self.World.stateLock.Unlock()
	}
	return nil
}

// A step action: one round of device's queue, which must deliver every waiting change.
func (self *Fs130World) Deliver(device string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		roundErr := client.DeliverQueue(ctx)
		if err := self.noteEnds(device, client); err != nil {
			return err
		}
		if roundErr != nil {
			return fmt.Errorf("%s's round: %w", device, roundErr)
		}
		if count := client.QueueCount(); count != 0 {
			return fmt.Errorf("%s's round left %d changes waiting", device, count)
		}
		return nil
	}
}

// A step action: one round of device's queue, which must stop with waiting changes left, its error saying why.
func (self *Fs130World) DeliverStops(device string, waiting int, why string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		roundErr := client.DeliverQueue(ctx)
		if err := self.noteEnds(device, client); err != nil {
			return err
		}
		if roundErr == nil {
			return fmt.Errorf("%s's round delivered everything, where it must stop with %d waiting", device, waiting)
		}
		if count := client.QueueCount(); count != waiting || !strings.Contains(roundErr.Error(), why) {
			return fmt.Errorf("%s's round stopped with %d changes waiting, not %d, on %q, not %q", device, count, waiting, roundErr, why)
		}
		return nil
	}
}

// A step action: one round of device's queue, ending any way, for a step that kills what it reaches; whatever it
// ended goes to the ledger.
func (self *Fs130World) DeliverAny(device string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		client.DeliverQueue(ctx)
		if ctx.Err() != nil {
			return nil
		}
		return self.noteEnds(device, client)
	}
}

// A step action: device's queue holds count changes waiting.
func (self *Fs130World) ExpectWaiting(device string, count int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		if waiting := client.QueueCount(); waiting != count {
			return fmt.Errorf("%s has %d changes waiting, not %d", device, waiting, count)
		}
		return nil
	}
}

// A step action: device's quiet sync status counts "N changes waiting for I", naming I, or with none waiting says
// nothing; refused counts the changes its queue keeps refused.
func (self *Fs130World) ExpectStatus(device string, count int, refused int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		status, err := client.QueueStatus()
		if err != nil {
			return err
		}
		want := ""
		if 0 < count {
			noun := "changes"
			if count == 1 {
				noun = "change"
			}
			want = fmt.Sprintf("%d %s waiting for %s", count, noun, fs130HolderName)
		}
		if status.Count != count || status.Text != want || status.Refused != refused ||
			(0 < count && (status.Holder != fs130HolderName || status.HolderId == nil || *status.HolderId != self.holderId)) {
			return fmt.Errorf("%s's queue status %+v, not %q with %d refused", device, status, want, refused)
		}
		return nil
	}
}

// A step action: device's read of path shows its queued change, `queued:<id>`, with content, read back from its cache.
func (self *Fs130World) ExpectQueuedRead(device string, path string, content []byte) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		out := &bytes.Buffer{}
		info, err := client.Repo(self.World.RepoId).ReadQueued(ctx, &sidecar.EvsReadArgs{Path: path}, out)
		if err != nil {
			return fmt.Errorf("%s's read of %q: %w", device, path, err)
		}
		if info.Queued == nil || !bytes.Equal(out.Bytes(), content) || info.Version != 0 {
			return fmt.Errorf("%s read %q as %d bytes, %+v, not its queued change", device, path, out.Len(), info)
		}
		entry, ok, err := client.QueueEntry(info.Queued.QueueId)
		if err != nil || !ok || entry.State != sidecar.EvsQueueWaiting || !slices.Contains(entry.Paths, path) {
			return fmt.Errorf("%s's read of %q names %s, which its queue holds as %+v (%t), %v", device, path, sidecar.EvsQueuedBase(info.Queued.QueueId), entry, ok, err)
		}
		return nil
	}
}

// A step action: device's read of path, which its cache lacks, answers EVS_HOLDER_OFFLINE naming I at once to a caller
// that will not wait.
func (self *Fs130World) ExpectOffline(device string, path string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		out := &bytes.Buffer{}
		_, err = client.Repo(self.World.RepoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, NoWait: true}, out)
		offline, ok := sidecar.EvsHolderOfflineOf(err)
		if !ok || !errors.Is(err, sidecar.ErrEvsHolderOffline) || offline.HolderId != self.holderId || offline.Holder != fs130HolderName {
			return fmt.Errorf("%s's read of %q: %v, not EVS_HOLDER_OFFLINE naming I", device, path, err)
		}
		return nil
	}
}

// A step action: device's queued changes that committed committed in the order queued.
func (self *Fs130World) ExpectInOrder(device string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		self.stateLock.Lock()
		order := slices.Clone(self.order[device])
		self.stateLock.Unlock()
		last := uint64(0)
		for _, queueId := range order {
			entry, ok, err := client.QueueEntry(queueId)
			if err != nil || !ok {
				return fmt.Errorf("%s's queued change %s: %t, %v", device, queueId, ok, err)
			}
			if entry.State != sidecar.EvsQueueCommitted {
				continue
			}
			if entry.CommitVersion <= last {
				return fmt.Errorf("%s's queued change %s committed at %d, after a change queued before it at %d", device, queueId, entry.CommitVersion, last)
			}
			last = entry.CommitVersion
		}
		return nil
	}
}

// A step action: device posted count push ids in all, each queued change one: no statement sent twice.
func (self *Fs130World) ExpectPosted(device string, count int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		if posted := len(self.World.DevicePushes(device)); posted != count {
			return fmt.Errorf("%s posted %d push ids, not %d", device, posted, count)
		}
		return nil
	}
}

// A step action: count of device's pushes main's history holds that no write of the world's ledger names as committed,
// pushes whose answer the device has yet to read: after I was killed past a push's head CAS, that push.
func (self *Fs130World) ExpectUnanswered(device string, count int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		named := map[sidecar.Id]bool{}
		self.World.stateLock.Lock()
		for _, writes := range self.World.pathWrites {
			for _, write := range writes {
				if write.device == device && write.state == evsWorldWriteCommitted {
					named[write.pushId] = true
				}
			}
		}
		self.World.stateLock.Unlock()
		unanswered := []sidecar.Id{}
		for _, push := range self.World.DevicePushes(device) {
			if _, committed := self.World.committedVersionOf(push.PushId); committed && !named[push.PushId] {
				unanswered = append(unanswered, push.PushId)
			}
		}
		if len(unanswered) != count {
			return fmt.Errorf("%s's pushes %v committed with their answers unread, not %d", device, unanswered, count)
		}
		return nil
	}
}

// A step action: the push that committed device's write of path reached the lb attempts times in all.
func (self *Fs130World) ExpectAttempts(device string, path string, attempts int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		pushIds := []sidecar.Id{}
		self.World.stateLock.Lock()
		for _, write := range self.World.pathWrites[path] {
			if write.device == device && write.state == evsWorldWriteCommitted {
				pushIds = append(pushIds, write.pushId)
			}
		}
		self.World.stateLock.Unlock()
		if len(pushIds) == 0 {
			return fmt.Errorf("%s's write of %q has not committed", device, path)
		}
		pushId := pushIds[len(pushIds)-1]
		for _, push := range self.World.DevicePushes(device) {
			if push.PushId != pushId {
				continue
			}
			sent := 0
			for _, answer := range push.Answers {
				if answer.Instance == "lb" {
					sent += 1
				}
			}
			if sent != attempts {
				return fmt.Errorf("%s's push %s of %q reached the lb %d times, not %d", device, pushId, path, sent, attempts)
			}
			return nil
		}
		return fmt.Errorf("%s never posted push %s of %q", device, pushId, path)
	}
}

// A step action: device's evs_conflict events named exactly its changes that ended in a conflict, each once, and its
// queue lists them as its conflicts.
func (self *Fs130World) ExpectConflicts(device string, count int) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		self.stateLock.Lock()
		raised := slices.Clone(self.conflicts[device])
		self.stateLock.Unlock()
		listed, err := client.QueueConflicts()
		if err != nil {
			return err
		}
		if len(raised) != count || len(listed) != count {
			return fmt.Errorf("%s raised evs_conflict for %v and lists %d conflicts, not %d", device, raised, len(listed), count)
		}
		for _, entry := range listed {
			if !slices.Contains(raised, entry.QueueId) || entry.State != sidecar.EvsQueueConflict {
				return fmt.Errorf("%s lists conflict %+v, raised for %v", device, entry, raised)
			}
		}
		return nil
	}
}

// A step action: device's only unsettled change is path's, and both its versions read: mine, which device wrote while away,
// and theirs, which stands at the holder.
func (self *Fs130World) ExpectBothVersions(device string, path string, mine []byte, theirs []byte) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		changes, err := client.UnsettledChanges(ctx)
		if err != nil {
			return err
		}
		if len(changes) != 1 || changes[0].Path != path || changes[0].Theirs == nil || changes[0].Theirs.Removed {
			return fmt.Errorf("%s has %d files to choose on: %+v", device, len(changes), changes)
		}
		for side, content := range map[string][]byte{sidecar.EvsConflictMine: mine, sidecar.EvsConflictTheirs: theirs} {
			read := &bytes.Buffer{}
			if err := client.ReadUnsettledChange(ctx, changes[0].QueueId, side, changes[0].Theirs.Version, 0, read); err != nil {
				return err
			}
			if !bytes.Equal(read.Bytes(), content) {
				return fmt.Errorf("%s reads %d bytes as %s of %s, not what was written", device, read.Len(), side, path)
			}
		}
		return nil
	}
}

// A step action: device's only unsettled change is path's, refused for reason, and what device wrote while away still reads.
func (self *Fs130World) ExpectRefusedKept(device string, path string, mine []byte, reason string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		client, err := self.client(net, device)
		if err != nil {
			return err
		}
		changes, err := client.UnsettledChanges(ctx)
		if err != nil {
			return err
		}
		if len(changes) != 1 || changes[0].Path != path || changes[0].Reason != reason || !slices.Equal(changes[0].Choices, []string{sidecar.EvsConflictAgain, sidecar.EvsConflictDelete}) {
			return fmt.Errorf("%s has %d changes to decide on: %+v", device, len(changes), changes)
		}
		read := &bytes.Buffer{}
		if err := client.ReadUnsettledChange(ctx, changes[0].QueueId, sidecar.EvsConflictMine, 0, 0, read); err != nil {
			return err
		}
		if !bytes.Equal(read.Bytes(), mine) {
			return fmt.Errorf("%s reads %d bytes of its refused %s, not what was written", device, read.Len(), path)
		}
		return nil
	}
}

// FS-130's contents, by label.
func fs130Content(label string) []byte {
	return EvsWorldContent("fs130 "+label, 200)
}

// See the file header.
func Fs130QueueDelivered(net *Net) *Schedule {
	world := NewFs130World(net, false)
	committed := sidecar.EvsQueueCommitted
	steps := []*Step{
		{Actor: "D", Action: world.Setup},
		{Actor: "D", Action: world.Write("D", "shared.txt", fs130Content("shared online"))},
		{Actor: "P", Action: world.Write("P", "other.txt", fs130Content("other online"))},
		{Actor: "P", Action: world.World.Verify("P", "shared.txt")},
		// I away from both: each change queued, counted and read back as queued
		{Actor: "check", Action: world.Away("D", "P")},
		{Actor: "D", Action: world.Queue("D", "shared.txt", fs130Content("shared by D"), 1, committed, "")},
		{Actor: "D", Action: world.Queue("D", "d.txt", fs130Content("d"), 2, committed, "")},
		{Actor: "P", Action: world.Queue("P", "p.txt", fs130Content("p"), 1, committed, "")},
		{Actor: "P", Action: world.Queue("P", "shared.txt", fs130Content("shared by P"), 2, sidecar.EvsQueueConflict, "PATH_CONFLICT")},
		{Actor: "D", Action: world.ExpectStatus("D", 2, 0)},
		{Actor: "P", Action: world.ExpectStatus("P", 2, 0)},
		{Actor: "D", Action: world.ExpectQueuedRead("D", "shared.txt", fs130Content("shared by D"))},
		{Actor: "D", Action: world.ExpectOffline("D", "other.txt")},
		// D killed between queuing and delivery
		{Actor: "D", Kill: true},
		{Actor: "D", Restart: "D"},
		{Actor: "D", Action: world.ExpectStatus("D", 2, 0)},
		// I back: D's round killed after its first change's attempt was kept SENT, before its POST
		{Actor: "check", Action: world.Back("D", "P")},
		{Actor: "D", Action: world.DeliverAny("D"), Background: true},
		// D's online write of shared.txt reaches SENT first. Hold its first queued delivery.
		{Actor: "D", Await: fs130BarrierQueueSent, AwaitSkip: 1},
		{Actor: "D", Kill: true},
		{Actor: "D", Restart: "D"},
		// the attempt's outcome unknown until its statement's bound and the resolve margin pass
		{Actor: "D", Action: world.DeliverStops("D", 2, "not yet resolved")},
		{Advance: 26 * time.Minute},
		// each delivery applied and its answer dropped, then answered again under the same push id
		{Actor: "check", Action: world.DropAnswers("D", 2, false)},
		{Actor: "D", Action: world.Deliver("D")},
		{Actor: "check", Action: world.ExpectDropped("D", 2)},
		{Actor: "check", Action: world.ExpectAttempts("D", "shared.txt", 2)},
		{Actor: "check", Action: world.ExpectAttempts("D", "d.txt", 2)},
		{Actor: "check", Action: world.ExpectPosted("D", 3)},
		{Actor: "D", Action: world.ExpectInOrder("D")},
		// P's first push applied, its answer lost with its link; the next round resolves it from the history
		{Actor: "check", Action: world.DropAnswers("P", 1, true)},
		{Actor: "P", Action: world.DeliverStops("P", 2, sidecar.EvsHolderOfflineCode)},
		{Actor: "check", Action: world.ExpectDropped("P", 1)},
		{Actor: "check", Action: world.Back("P")},
		{Actor: "P", Action: world.Deliver("P")},
		{Actor: "P", Action: world.ExpectConflicts("P", 1)},
		{Actor: "P", Action: world.ExpectBothVersions("P", "shared.txt", fs130Content("shared by P"), fs130Content("shared by D"))},
		{Actor: "check", Action: world.ExpectAttempts("P", "p.txt", 1)},
		{Actor: "check", Action: world.ExpectPosted("P", 2)},
		{Actor: "reader", Action: world.World.Verify("reader", "shared.txt", "other.txt", "d.txt", "p.txt")},
		// I killed after a commit and before its answer
		{Actor: "check", Action: world.Away("D")},
		{Actor: "D", Action: world.Queue("D", "e.txt", fs130Content("e"), 1, committed, "")},
		{Actor: "D", Action: world.Queue("D", "f.txt", fs130Content("f"), 2, committed, "")},
		{Actor: "check", Action: world.Back("D")},
		{Fault: &FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: evsservice.HeadRepoPrefix(world.World.RepoId), Result: CrashAfterApply, Actor: "evs1", WritesOnly: true}},
		{Actor: "D", Action: world.DeliverAny("D"), Background: true},
		{Actor: "evs1", Await: FaultFired},
		{Actor: "evs1", Kill: true},
		{Actor: "D", Join: true},
		{Actor: "check", Action: world.ExpectUnanswered("D", 1)},
		{Actor: "D", Action: world.ExpectWaiting("D", 2)},
		{Actor: "evs1", Restart: "evs1"},
		{Actor: "D", Action: world.Deliver("D")},
		{Actor: "check", Action: world.ExpectPosted("D", 5)},
		{Actor: "D", Action: world.ExpectInOrder("D")},
		{Actor: "reader", Action: world.World.Verify("reader", "shared.txt", "d.txt", "e.txt", "f.txt")},
	}
	return &Schedule{Id: "FS-130 twin", Steps: steps, Check: world.Checks(), Tiers: []Tier{TierT2}}
}

// See the file header.
func Fs130QueueRefused(net *Net) *Schedule {
	world := NewFs130World(net, false)
	steps := []*Step{
		{Actor: "D", Action: world.Setup},
		{Actor: "D", Action: world.Write("D", "shared.txt", fs130Content("shared online"))},
		{Actor: "check", Action: world.Away("D")},
		{Actor: "D", Action: world.Queue("D", "late.txt", fs130Content("late"), 1, sidecar.EvsQueueRefused, "REPO_DELETED")},
		// P, which still reaches I, deletes the repo meanwhile
		{Actor: "P", Action: world.World.DeleteRepo("P", false)},
		{Actor: "check", Action: world.Back("D")},
		{Actor: "D", Action: world.Deliver("D")},
		{Actor: "D", Action: world.ExpectStatus("D", 0, 1)},
		{Actor: "D", Action: world.ExpectRefusedKept("D", "late.txt", fs130Content("late"), sidecar.EvsUnsettledReasonRepositoryGone)},
	}
	return &Schedule{
		Id: "FS-130", Steps: steps, Check: world.Checks(), Tiers: []Tier{TierT2},
		Refuses: "the change D queued away from I whose repo P deleted meanwhile: 409 REPO_DELETED once I is back, kept against its queue_id with that code",
	}
}
