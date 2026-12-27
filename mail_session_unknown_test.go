//go:build !sidecar_http && !js && !ios_extension

// A receiver's refusal for good, held to what was read after the letter (mail_session.go's rcpt row): the sender's
// server gives up at a 550, so a name or a customer's domain made since the last read must not get one.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A session server over a receiver's own mailcfg and a network status the test sets, all on one clock.
type mailSessionUnknownTestWorld struct {
	*mailSessionTestWorld
	phone *mailConfigTestDevice
	repo  *mailConfigTestRepo
	store *mailSessionUnknownTestStore

	unknownLock sync.Mutex
	verified    []string
	statusErr   error
	statusReads int
}

// The receiver's mailcfg repo, its Syncs counted.
type mailSessionUnknownTestStore struct {
	mailConfigStore
	stateLock sync.Mutex
	syncs     int
}

// Counts the sync.
func (self *mailSessionUnknownTestStore) Refresh(ctx context.Context) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.syncs += 1
	}()
	return self.mailConfigStore.Refresh(ctx)
}

// The syncs so far.
func (self *mailSessionUnknownTestStore) syncCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.syncs
}

// That server, the phone's settings and a status that reads.
func newMailSessionUnknownTestWorld(t *testing.T) *mailSessionUnknownTestWorld {
	t.Helper()
	repo, authority := newMailConfigTestWorld(t)
	world := &mailSessionUnknownTestWorld{
		repo: repo,
		phone: newMailConfigTestDevice(t, repo, authority, testMailConfigPhoneId, func(args *MailConfigArgs) {
			args.BurnerLabels = func(effectKey []byte) []string { return []string{"otter-4821"} }
		}),
	}
	world.phone.createId(t, "ann")
	world.mailSessionTestWorld = newMailSessionTestWorld(t, func(args *MailSessionArgs) {
		receiver := newMailConfigTestDevice(t, repo, authority, testMailConfigDesktopId, func(configArgs *MailConfigArgs) {
			configArgs.Clock = args.Clock
		})
		world.store = &mailSessionUnknownTestStore{mailConfigStore: receiver.config.store}
		receiver.config.store = world.store
		args.Resolve = nil
		args.mailConfig = receiver.config
		args.Status = func(context.Context) (*MailNetworkStatus, error) {
			world.unknownLock.Lock()
			defer world.unknownLock.Unlock()
			world.statusReads += 1
			if world.statusErr != nil {
				return nil, world.statusErr
			}
			return &MailNetworkStatus{Enabled: true, VerifiedDomains: append([]string{}, world.verified...)}, nil
		}
	})
	return world
}

// Has the status answer the verified domains, or fail.
func (self *mailSessionUnknownTestWorld) setStatus(statusErr error, verified ...string) {
	self.unknownLock.Lock()
	defer self.unknownLock.Unlock()
	self.statusErr, self.verified = statusErr, verified
}

// How often the status was read.
func (self *mailSessionUnknownTestWorld) statusReadCount() int {
	self.unknownLock.Lock()
	defer self.unknownLock.Unlock()
	return self.statusReads
}

// A letter to recipient on a sender of its own, up to its RCPT, whose reply's code is still to come, with the waits
// armed on the clock before that.
func (self *mailSessionUnknownTestWorld) letter(recipient string) (chan int, int) {
	self.t.Helper()
	sender := self.open(testMailSessionIngress(self.t))
	sender.envelope()
	armed := self.clock.armed()
	codes := make(chan int, 1)
	go func() {
		code, _ := sender.command("RCPT TO:<" + recipient + ">")
		codes <- code
	}()
	return codes, armed
}

// Waits until the letter waits on the clock, or fails at a reply that came first.
func (self *mailSessionUnknownTestWorld) requireHeld(armed int, codes chan int) {
	self.t.Helper()
	for {
		count, notify := self.clock.waitCount.Get()
		if armed < count {
			return
		}
		select {
		case code := <-codes:
			self.t.Fatalf("a recipient not known was answered %d on what was read before the letter", code)
		case <-notify:
		case <-self.ctx.Done():
			self.t.Fatal(self.ctx.Err())
		}
	}
}

// Requires the next answer to be code want.
func (self *mailSessionUnknownTestWorld) requireCode(codes chan int, want int) {
	self.t.Helper()
	select {
	case code := <-codes:
		if code != want {
			self.t.Fatalf("answered %d, not %d", code, want)
		}
	case <-self.ctx.Done():
		self.t.Fatal(self.ctx.Err())
	}
}

// A letter to recipient that is answered with no wait.
func (self *mailSessionUnknownTestWorld) requireAnswer(recipient string, want int) {
	self.t.Helper()
	codes, _ := self.letter(recipient)
	self.requireCode(codes, want)
}

// A domain verified just after the receiver read its status: the letter waits for the interval's next read and is
// taken. One the network never verified is refused for good by such a read, and a read that fails refuses nothing.
func TestMailSessionRefusesNoDomainOnAnOlderStatus(t *testing.T) {
	world := newMailSessionUnknownTestWorld(t)
	interval := world.server.settings.StatusInterval
	// the status and the mailcfg are read, and the domain is not verified yet
	world.requireAnswer("ann@acme.root.example", 250)
	world.setStatus(nil, "customer.example")

	codes, armed := world.letter("ann@customer.example")
	world.requireHeld(armed, codes)
	if reads := world.statusReadCount(); reads != 1 {
		t.Fatalf("%d reads of the status inside its interval", reads)
	}
	world.clock.Advance(interval)
	world.requireCode(codes, 250)

	// strangers' letters to domains that are not the network's share the next read
	strangers := []chan int{}
	for range 5 {
		codes, armed = world.letter("ann@stranger.example")
		world.requireHeld(armed, codes)
		strangers = append(strangers, codes)
	}
	if reads := world.statusReadCount(); reads != 2 {
		t.Fatalf("%d reads of the status for strangers' letters", reads)
	}
	world.clock.Advance(interval)
	for _, codes := range strangers {
		world.requireCode(codes, 550)
	}
	if reads := world.statusReadCount(); reads != 3 {
		t.Fatalf("%d reads of the status answered 5 letters", reads)
	}

	world.setStatus(errors.New("the api is away"))
	world.clock.Advance(interval)
	world.requireAnswer("ann@stranger.example", 451)
}

// An address made on another device just after the receiver read its mailcfg, by the same rule; a burned label, never
// issued again, waits for nothing.
func TestMailSessionRefusesNoAddressOnAnOlderMailConfig(t *testing.T) {
	world := newMailSessionUnknownTestWorld(t)
	interval := DefaultMailConfigSettings().MissRefreshInterval
	burner, err := world.phone.config.CreateBurnerRecord(context.Background(), &MailCreateBurnerArgs{Alias: "shop", Site: "shop.example", MailboxRepoId: testMailConfigMailboxId})
	if err != nil {
		t.Fatal(err)
	}
	if err := world.phone.config.SetBurnerState(context.Background(), burner.Label, protocol.MailBurnerState_MAIL_BURNER_BURNED); err != nil {
		t.Fatal(err)
	}
	world.requireAnswer("ann@acme.root.example", 250)
	synced := world.store.syncCount()
	world.requireAnswer("x@"+burner.Label+".acme.root.example", 550)
	world.phone.createId(t, "bo")

	codes, armed := world.letter("bo@acme.root.example")
	world.requireHeld(armed, codes)
	if count := world.store.syncCount(); count != synced {
		t.Fatalf("%d reads of the mailcfg inside the interval", count-synced)
	}
	world.clock.Advance(interval)
	world.requireCode(codes, 250)

	strangers := []chan int{}
	for range 5 {
		codes, armed = world.letter("nobody@acme.root.example")
		world.requireHeld(armed, codes)
		strangers = append(strangers, codes)
	}
	world.clock.Advance(interval)
	for _, codes := range strangers {
		world.requireCode(codes, 550)
	}
	if count := world.store.syncCount(); count != synced+2 {
		t.Fatalf("%d reads of the mailcfg answered 6 letters", count-synced)
	}

	world.repo.failReads = errors.New("the store is away")
	world.clock.Advance(interval + time.Second)
	world.requireAnswer("nobody@acme.root.example", 451)
}
