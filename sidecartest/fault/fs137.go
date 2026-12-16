//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-137 on T2 (§22.8; §15.4, §15.5, §15.6 and §11's deposits on Community; D-MAIL-17, D-MAIL-18, D-SOCK-22; owner
// decision 816's answers 8 and 23; STORAGE-814 T58), its two M7-out cases over mailworld.MailCommunityWorld: a Community
// network with no store indexer, its mail through MailWorld's router to the one receiver among its devices, each
// device's receiver the shipping MailReceiver held to Community's rule over the world's listeners list, and the
// mailbox's deposits on the receiver's own island store, the local backend over a FakeFs.
//
// The main case, deliveries:
//
//	Fs137OfflineReceiver   D, the device that first enabled mail and whose island holds the mail repos, is offline
//	                       and E, another device of the network, is online: E's receiver refuses to listen, its island
//	                       holding no mail repos, and a sender's STARTTLS closes in the handshake, the router finding
//	                       no receiver: a temporary failure, nothing opened, the edge holding nothing and nothing
//	                       deposited. D comes online, its key goes live, and the sender's next retry is 250, the
//	                       message deposited by D; no open reached E
//	Fs137DurableDeposit    with D serving, its island's store fails every commit of a deposit's head: the receiver's
//	                       client waits to retry, and the sender has no reply while nothing stands; the store back, the
//	                       retry commits, and only then the 250 comes, the message standing; the power to D's store's
//	                       disk is then cut and the store opens again from its directory alone, and the message still
//	                       stands, whole
//	Fs137OtherNetwork      a sidecar of another network asks to deposit into the network's mailbox, holding a deposit
//	                       token of its own network's and the network's config as if it had read it: the store
//	                       refuses it, 403 SCOPE at its first upload, as no sidecar its config admits, and nothing
//	                       stands; its twin, the same message through the router to D, stands
//
// The one-receiver case:
//
//	Fs137SecondDevice      D serves; E turns mail on, its island holding mail repos of its own: E lists smtp/25/mx,
//	                       finds D and never registers, its status saying another device listens, and asks again at
//	                       its re-list interval (§15.4's hour), never at its 30 s listen retry, refused again then. Its
//	                       twin: D gone, E's next re-list finds no other device and E listens and serves
//	Fs137Race              D and R (R's sidecar_id the higher) each read the list empty and register at once, in both
//	                       orders: each lists again once registered, R withdraws, its registration ending and its
//	                       withdrawal kept, so a restart of R's receiver refuses before it lists; D serves, and mail
//	                       reaches D
//	Fs137Newcomer          D serves; N, whose sidecar_id is the lower, reads the list empty and registers: it lists
//	                       again and withdraws for D, which serves, whatever their ids; mail still reaches D
//	Fs137NeverYields       D serves; a modified client M of the network, its sidecar_id the lowest, registers on
//	                       smtp/25/mx and serves: D never yields, and at its re-list, hourly once it serves, raises
//	                       mail_receiver_alarm{listed} naming M and no other; D still serves and mail still reaches D
//
// Readings and gaps, held as the report names them:
//   - The world's evs is MailWorld's engine with its Blobs on D's island's local backend (FakeBlobs.UseLocal), the
//     island store as the local tier holds it, its Redis the host's; a holder's restart losing its StorageMemory is
//     FS-127's to show. Another network's deposit is refused by evs's binding check, which the world answers as the
//     store's admission of its config's sidecars (FS-129's evs/store peer check, not on this world), past the fake
//     host's per-network gate, which stands for Pro's hosted one; D-KEYS-17's depositor that reads its destination's
//     config first is the depositor's own test.
//   - §15.6's wake before the temporary failure is FS-36's forced miss (sidecartest's
//     TestMailM8Fs36ForcedRouterMissWakesTheReceiverOnceAtOnce); the router here holds no wake. The world's Find
//     dials the first serving registration in the list's order, so which listener sockets' own Find dials when a
//     modified client serves beside D, an accepted loss of owner decision 816's, is not shown; D's alarm is.
//   - Not composed here, each run in its owner's tests: E's mail settings naming D and offering pairing (FS-148), the
//     receiver's move with the mail repos' migration (TestMailReceiverMoveCutsOverWithTheMailRepos), a reader's alarms
//     (TestMailReaderCommunityAlarmsOnAnotherReceiver), api holding no receiver row (server's), and a same-network
//     deposit queued in its sender's write queue landing once by its push id (TestMailSameNetworkDepositWaitsForTheHolder
//     answers it queued; the queue's once-by-push-id delivery is FS-130's), which FS-137's M9-out deposit case owns.
//   - fs137_test.go runs these under the convention's names, TestFs137 and TestFs137OneReceiver, which M7's exit runs,
//     QD-995's way, since the world is MailWorld's and needs a testing.TB: no fault.Builder is registered, so the
//     gate's registry reads both cases missing until the review phase writes one, with its explorer and every write's
//     lost response; T3's TestFs137OnT3 and TestFs137OneReceiverOnT3 are the review phase's too.

package fault

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// The sender every FS-137 run sends from: an RFC 5737 address, its domain .example.
var fs137Sender = netip.MustParseAddr("203.0.113.37")

// The sender's envelope and header address.
const fs137From = "sender@sender.example"

// A second device's Community settings: the world's, its re-list and settle waits a few minutes and seconds longer
// than every other receiver's, so a step names that device's own wait by its time, whenever its goroutine sets it.
func fs137OwnSettings(world *mailworld.MailCommunityWorld) *sidecar.MailCommunitySettings {
	settings := *world.CommunitySettings()
	settings.RelistInterval += 6 * time.Minute
	settings.SettleInterval += 6 * time.Second
	return &settings
}

// How many of its settle waits a serving receiver may take before its loop reads it serving and sets its re-list
// wait: a bound on a run that never re-lists, never a pause.
const fs137SettleRounds = 4

// How far the clock moves before a second device starts beside a serving receiver, so that device's own waits fall
// apart from every wait the receiver set and a step can name them by time.
const fs137StartOffset = 7 * time.Second

// A sidecar_id whose first byte is first and the rest fixed: §15.4's order compares sidecar_ids bytewise.
func fs137Id(first byte) sidecar.Id {
	var id sidecar.Id
	for index := range id {
		id[index] = 0x37
	}
	id[0] = first
	return id
}

// The ids the runs order: D's below R's and above N's and M's.
var (
	fs137IdD = fs137Id(0x40)
	fs137IdE = fs137Id(0x50)
	fs137IdR = fs137Id(0x60)
	fs137IdN = fs137Id(0x20)
	fs137IdM = fs137Id(0x10)
)

// A world whose D has fs137IdD, its receivers' Community intervals a little off the round hour and minute: a step names
// a receiver's own wait by its time, and the world's engines keep periodic waits of their own on the hour and on 5 s
// steps, which a goroutine arms again only once it runs, so a wait at the same time could stand in for one not yet
// armed. The rule is the same at any interval.
func newFs137World(t testing.TB) *mailworld.MailCommunityWorld {
	t.Helper()
	return mailworld.NewMailCommunityWorld(t, &mailworld.MailCommunityWorldSettings{
		ReceiverId: fs137IdD,
		Community: &sidecar.MailCommunitySettings{
			RelistInterval: 61 * time.Minute,
			SettleInterval: 61 * time.Second,
			ListTimeout:    30 * time.Second,
		},
	})
}

// One message to the mailbox's address, its subject naming what it is.
func fs137Message(world *mailworld.MailCommunityWorld, subject string) []byte {
	recipient := world.Mail.Settings().Addresses[0]
	return []byte("From: <" + fs137From + ">\r\nTo: <" + recipient + ">\r\nSubject: " + subject + "\r\n\r\nFor the network's mailbox.\r\n")
}

// message through the router, a whole transaction: the reply to its end of DATA.
func fs137Send(world *mailworld.MailCommunityWorld, message []byte) *sidecartest.MailReply {
	settings := world.Mail.Settings()
	return world.Mail.Send(fs137Sender, settings.MxHost(), fs137From, []string{settings.Addresses[0]}, message)
}

// The messages the mailbox holds, in order, as its owner's device reads them.
func fs137Standing(world *mailworld.MailCommunityWorld) [][]byte {
	messages := [][]byte{}
	for _, deposit := range world.Deposits() {
		messages = append(messages, deposit.Message)
	}
	return messages
}

// Fails t unless the mailbox holds exactly messages, in order.
func fs137ExpectStanding(t testing.TB, world *mailworld.MailCommunityWorld, what string, messages ...[]byte) {
	t.Helper()
	standing := fs137Standing(world)
	if !slices.EqualFunc(standing, messages, bytes.Equal) {
		t.Fatalf("%s: the mailbox holds %d messages, want %d", what, len(standing), len(messages))
	}
}

// Fails t unless device's first listen was refused by Community's rule, its status saying why with part, and it is
// not registered.
func fs137ExpectRefused(t testing.TB, world *mailworld.MailCommunityWorld, device *mailworld.MailCommunityDevice, err error, part string) {
	t.Helper()
	if !errors.Is(err, sidecar.ErrMailReceiverCommunity) {
		t.Fatalf("%s's listen answered %v, not Community's refusal", device.Name, err)
	}
	status := device.Status()
	if status.Listening || status.Serving || !strings.Contains(status.Problem, part) {
		t.Fatalf("%s's status %+v, want a refusal naming %q", device.Name, status, part)
	}
	if listed, _ := world.List.Listed(device.SidecarId); listed {
		t.Fatalf("%s registered on smtp/25/mx", device.Name)
	}
}

// Waits until device withdrew: its registration ended and its status saying so.
func fs137AwaitWithdrawn(world *mailworld.MailCommunityWorld, device *mailworld.MailCommunityDevice) {
	world.Await(device.Name+"'s withdrawal", func() bool {
		listed, _ := world.List.Listed(device.SidecarId)
		return !listed && strings.Contains(device.Status().Problem, "withdrew")
	})
}

// Fails t unless the opens the world's Find handed device are opens and its receiver served each.
func fs137ExpectOpens(t testing.TB, device *mailworld.MailCommunityDevice, opens int) {
	t.Helper()
	if openCount, servedCount := device.Opens(); openCount != opens || servedCount != opens {
		t.Fatalf("%s took %d opens and served %d, want %d", device.Name, openCount, servedCount, opens)
	}
}

// FS-137's main case, its offline receiver (see the file header).
func Fs137OfflineReceiver(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	settings := world.Mail.Settings()
	d := world.Receiver
	e := world.Device("E", fs137IdE, false)

	// E online, its island holding no mail repos: it never listens
	fs137ExpectRefused(t, world, e, e.Start(), "holds no mail repos")

	// D offline: the router finds no receiver and closes the sender's handshake, a temporary failure, holding nothing
	mta := world.Mail.Connect(fs137Sender)
	world.Mail.Greet(mta, "relay.sender.example")
	if _, err := world.Mail.StartTls(mta, sidecartest.MailMtaTlsConfig(settings.MxHost(), tls.VersionTLS13)); err == nil {
		t.Fatal("the handshake with no receiver online went through")
	}
	mta.Close()
	if opens := world.Mail.Opens(); len(opens) != 0 {
		t.Fatalf("the router opened %d streams with no receiver online", len(opens))
	}
	fs137ExpectStanding(t, world, "with no receiver online")

	// D online, its key live: the sender's next retry arrives at D alone
	world.StartServing(d)
	message := fs137Message(world, "the retry")
	if reply := fs137Send(world, message); !reply.Is(250) {
		t.Fatalf("the retry with D serving: %s", reply)
	}
	fs137ExpectStanding(t, world, "after the retry", message)
	fs137ExpectOpens(t, d, 1)
	fs137ExpectOpens(t, e, 0)
	if listed, _ := world.List.Listed(e.SidecarId); listed {
		t.Fatal("E registered on smtp/25/mx")
	}
}

// FS-137's main case, 250 only once durable and a PowerLoss after it losing nothing (see the file header).
func Fs137DurableDeposit(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	world.StartServing(world.Receiver)
	settings := world.Mail.Settings()
	stepTimeout := settings.StepTimeout

	// every commit of a deposit's head on D's island fails: the receiver's client waits to retry it, and the sender has
	// no reply, nothing standing
	message := fs137Message(world, "durable before its 250")
	mta := world.Mail.Begin(&mailworld.MailWorldSend{
		Sender: fs137Sender, Sni: settings.MxHost(), From: fs137From, Recipients: []string{settings.Addresses[0]}, Message: message,
	})
	defer mta.Close()
	before := world.Mail.Clock.PendingTimers()
	fired, err := world.Faults.Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpPut, KeyPrefix: evsservice.HeadRepoPrefix(world.Mail.RepoId), Result: sidecartest.FailBeforeApply, Repeat: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		reply *sidecartest.MailReply
		err   error
	}
	replies := make(chan outcome, 1)
	go func() {
		reply, err := mta.Data(message)
		replies <- outcome{reply: reply, err: err}
	}()
	select {
	case <-fired:
	case <-time.After(stepTimeout):
		t.Fatal("the deposit never reached its commit")
	}
	// the clock has not moved since the DATA began, so the one new wait is the failed commit's: its client's retry
	var retryAt time.Time
	world.Await("the deposit's retry", func() bool {
		for _, at := range world.Mail.Clock.PendingTimers() {
			if !slices.ContainsFunc(before, at.Equal) {
				retryAt = at
				return true
			}
		}
		return false
	})
	select {
	case answered := <-replies:
		t.Fatalf("the sender had %s, %v before the deposit committed", answered.reply, answered.err)
	default:
	}
	fs137ExpectStanding(t, world, "while the commit waits on its retry")

	// the store back: the retry commits, and only then the 250 comes
	world.Faults.Clear()
	world.Mail.Clock.AdvanceTo(retryAt)
	var answered outcome
	select {
	case answered = <-replies:
	case <-time.After(stepTimeout):
		t.Fatal("no reply once the deposit's retry was due")
	}
	if answered.err != nil || !answered.reply.Is(250) {
		t.Fatalf("DATA once the deposit committed: %s, %v", answered.reply, answered.err)
	}
	world.Mail.Finish(mta)
	fs137ExpectStanding(t, world, "after the 250", message)

	// the power to D's island store's disk is cut after the 250: nothing is lost
	world.PowerLoss()
	fs137ExpectStanding(t, world, "after the power loss", message)
	fs137ExpectOpens(t, world.Receiver, 1)
}

// FS-137's main case, another network's deposit (see the file header).
func Fs137OtherNetwork(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	world.StartServing(world.Receiver)

	other := world.OtherNetworkDepositor(sidecartest.NewFakeGkmSigner())
	body := fs137Message(world, "from another network's sidecar")
	results := make(chan error, 1)
	go func() {
		_, err := other.Repo(world.Mail.RepoId).Deposit(t.Context(), &sidecar.EvsDepositArgs{
			Body: bytes.NewReader(body), Size: int64(len(body)), RequireHolder: true,
		})
		results <- err
	}()
	// refused at once: a store that answered it unavailable instead would leave it to retry, which is no refusal
	var err error
	select {
	case err = <-results:
	case <-time.After(world.Mail.Settings().StepTimeout):
		t.Fatal("another network's deposit had no answer")
	}
	if err == nil {
		t.Fatal("another network's sidecar deposited")
	}
	if !sidecar.IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) {
		t.Fatalf("another network's deposit answered %v, not the store's refusal", err)
	}
	fs137ExpectStanding(t, world, "after another network's deposit")

	// the twin: the same message as internet mail through the router stands
	if reply := fs137Send(world, body); !reply.Is(250) {
		t.Fatalf("the same message through the router: %s", reply)
	}
	fs137ExpectStanding(t, world, "after the router's", body)
}

// FS-137's one-receiver case, a second device while one is listed (see the file header).
func Fs137SecondDevice(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	d := world.Receiver
	world.StartServing(d)
	receiverSettings := world.ReceiverSettings()

	// E turns mail on, its island holding mail repos of its own: it finds D and never registers
	world.Mail.Clock.Advance(fs137StartOffset)
	e := world.DeviceWith("E", fs137IdE, true, fs137OwnSettings(world))
	startedAt := world.Mail.Clock.Now()
	fs137ExpectRefused(t, world, e, e.Start(), "another device of the network listens")
	if count := world.List.ListCount(e.SidecarId); count != 1 {
		t.Fatalf("E listed %d times", count)
	}
	// E asks again at its re-list interval, never at its 30 s listen retry
	relistAt := startedAt.Add(e.Community.RelistInterval)
	world.Mail.AwaitTimerAt(relistAt)
	world.Mail.Clock.Advance(receiverSettings.ListenRetryInterval)
	if count := world.List.ListCount(e.SidecarId); count != 1 {
		t.Fatalf("E listed again at its listen retry: %d lists", count)
	}
	world.AdvanceTo(relistAt)
	world.Await("E's re-list", func() bool {
		return 2 <= world.List.ListCount(e.SidecarId) && strings.Contains(e.Status().Problem, "another device of the network listens")
	})
	if listed, _ := world.List.Listed(e.SidecarId); listed {
		t.Fatal("E registered beside D at its re-list")
	}
	if _, serving := world.List.Listed(d.SidecarId); !serving || !d.Status().Serving {
		t.Fatal("D stopped serving")
	}

	// the twin: D gone, E's next re-list finds no other device, and E listens and serves
	d.Stop()
	world.AdvanceTo(relistAt.Add(e.Community.RelistInterval))
	world.Await("E's listen once D is gone", func() bool {
		listed, _ := world.List.Listed(e.SidecarId)
		return listed
	})
	world.AwaitServing(e)
}

// FS-137's one-receiver case, the race (see the file header), with D registering first where dFirst says.
func Fs137Race(t testing.TB, dFirst bool) {
	t.Helper()
	world := newFs137World(t)
	d := world.Receiver
	r := world.DeviceWith("R", fs137IdR, true, fs137OwnSettings(world))
	first, second := d, r
	if !dFirst {
		first, second = r, d
	}
	startedAt := world.Mail.Clock.Now()

	// both read the list empty and register at once: the second's first list reads empty though the first registered
	if err := first.Start(); err != nil {
		t.Fatalf("%s's listen: %v", first.Name, err)
	}
	world.List.ScriptEmpty(second.SidecarId)
	if err := second.Start(); err != nil {
		t.Fatalf("%s's listen: %v", second.Name, err)
	}
	// each lists again once registered; R, the higher sidecar_id, withdraws at its next list
	if !dFirst {
		// R's list once registered may come before D registers, R's next at its own settle wait
		settleAt := startedAt.Add(r.Community.SettleInterval)
		withdrawn := func() bool {
			listed, _ := world.List.Listed(r.SidecarId)
			return !listed && strings.Contains(r.Status().Problem, "withdrew")
		}
		world.Await("R's withdrawal or its settle wait", func() bool {
			return withdrawn() || slices.ContainsFunc(world.Mail.Clock.PendingTimers(), settleAt.Equal)
		})
		if !withdrawn() {
			world.Mail.Clock.AdvanceTo(settleAt)
		}
	}
	fs137AwaitWithdrawn(world, r)
	for _, device := range []*mailworld.MailCommunityDevice{d, r} {
		world.Await(device.Name+"'s list once registered", func() bool {
			return 2 <= world.List.ListCount(device.SidecarId)
		})
	}
	if listed, _ := world.List.Listed(d.SidecarId); !listed {
		t.Fatal("D withdrew too")
	}

	// D serves, and mail reaches D
	world.AwaitServing(d)
	message := fs137Message(world, "after the race")
	if reply := fs137Send(world, message); !reply.Is(250) {
		t.Fatalf("mail after the race: %s", reply)
	}
	fs137ExpectStanding(t, world, "after the race", message)
	fs137ExpectOpens(t, d, 1)
	fs137ExpectOpens(t, r, 0)

	// R's withdrawal holds across a restart of its receiver: it refuses before it lists
	listCount := world.List.ListCount(r.SidecarId)
	fs137ExpectRefused(t, world, r, r.Start(), "withdrew")
	if count := world.List.ListCount(r.SidecarId); count != listCount {
		t.Fatalf("R's restarted receiver listed %d times", count-listCount)
	}
}

// FS-137's one-receiver case, a newcomer before a serving receiver (see the file header).
func Fs137Newcomer(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	d := world.Receiver
	world.StartServing(d)

	n := world.Device("N", fs137IdN, true)
	world.List.ScriptEmpty(n.SidecarId)
	if err := n.Start(); err != nil {
		t.Fatalf("N's listen: %v", err)
	}
	fs137AwaitWithdrawn(world, n)
	if count := world.List.ListCount(n.SidecarId); count != 2 {
		t.Fatalf("N listed %d times, want its empty read and its list once registered", count)
	}
	if _, serving := world.List.Listed(d.SidecarId); !serving || !d.Status().Serving {
		t.Fatal("D stopped serving for a newcomer")
	}
	message := fs137Message(world, "after the newcomer")
	if reply := fs137Send(world, message); !reply.Is(250) {
		t.Fatalf("mail after the newcomer: %s", reply)
	}
	fs137ExpectStanding(t, world, "after the newcomer", message)
	fs137ExpectOpens(t, n, 0)
}

// FS-137's one-receiver case, a serving receiver never yielding (see the file header).
func Fs137NeverYields(t testing.TB) {
	t.Helper()
	world := newFs137World(t)
	d := world.Receiver
	world.StartServing(d)
	servingAt := world.Mail.Clock.Now()
	communitySettings := world.CommunitySettings()

	// D's loop reads itself serving at its next settle wake at the latest, lists, and waits its re-list interval from
	// then: the one wait in that window, since no other receiver of the world waits that long
	var relistAt time.Time
	relistArmed := func() bool {
		window := world.Mail.Clock.Now().Add(communitySettings.RelistInterval)
		for _, at := range world.Mail.Clock.PendingTimers() {
			if !at.Before(servingAt.Add(communitySettings.RelistInterval)) && !at.After(window) {
				relistAt = at
				return true
			}
		}
		return false
	}
	for round := 0; !relistArmed(); round += 1 {
		if fs137SettleRounds <= round {
			t.Fatalf("D set no re-list wait in %d settle waits of serving", round)
		}
		listCount := world.List.ListCount(d.SidecarId)
		world.Mail.Clock.Advance(communitySettings.SettleInterval)
		world.Await("D's next list or its re-list wait", func() bool {
			return listCount < world.List.ListCount(d.SidecarId) || relistArmed()
		})
	}

	// M, a modified client, registers after D and serves; D's re-list finds M: an alarm naming M, and D serves on
	world.List.Register(fs137IdM, true)
	world.AdvanceTo(relistAt)
	world.Await("D's alarm on M", func() bool {
		return slices.Contains(d.Alarms(), fs137IdM)
	})
	for _, alarmed := range d.Alarms() {
		if alarmed != fs137IdM {
			t.Fatalf("D alarmed on %s", alarmed)
		}
	}
	if _, serving := world.List.Listed(d.SidecarId); !serving || !d.Status().Serving {
		t.Fatal("D yielded to M")
	}
	message := fs137Message(world, "with M registered")
	if reply := fs137Send(world, message); !reply.Is(250) {
		t.Fatalf("mail with M registered: %s", reply)
	}
	fs137ExpectStanding(t, world, "with M registered", message)
	fs137ExpectOpens(t, d, 1)
}
