//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-148's mail case (§22.8's FS-148 row, its M7-out mail case; §15.4's paired mail; D-MAIL-19, D-MAIL-22,
// D-MCP-41; owner decision 816's answer 25; STORAGE-814 T60), over mailworld.MailPairedWorld: a Community network with
// no store indexer, D its mail receiver, whose island holds the mail repos, and devices E and U, whose islands hold
// none.
//
//	Fs148MailPairedReadsTheReceiver       the main case: E, paired with D by `ur pair add`'s acts, reads D's mailbox
//	                                      live by D's remote mail, POST /mail/v1/remote/<call> on D's island store,
//	                                      keeping only its remote cache within its cap and asking D's changes every
//	                                      30 s while its mail view is open; makes an alias and sends same-network mail
//	                                      through D, each act's approval decided on E's gate, D's asked nothing, and
//	                                      an internet send neither D nor E proves refused before anything leaves (the
//	                                      routes that go are fs148_send.go's); with D offline shows
//	                                      what its cache holds and answers EVS_HOLDER_OFFLINE for the rest and for
//	                                      every act, queuing none; U, unpaired, answers MAIL_ON_RECEIVER naming D for
//	                                      every call, asks D nothing and is refused at D's store; and E's `ur pair rm`
//	                                      ends remote mail at once, E's cache purged and D refusing E from the
//	                                      hand-off on, then at its store once D's person answers
//	Fs148MailUnpairedPairsAndReads        its twin, the refused act made legal: U pairs with D and reads D's mail
//	                                      live through D
//	Fs148MailProSharesOneStore            the row's own twin: on Pro the same devices share one store, so E's store
//	                                      holds the mail repos, its place is local and it reads the mailbox itself,
//	                                      with no pairing and nothing asked of D's route
//
// Each takes the Net its world stands on: T2's (fs148_mail_test.go), or server's sidecart3's, whose tier judges and
// appends the mail network's authorization log on server's sequencer. They call the world directly, as FS-137's cases
// do (QD-995's way), since the world is M8World's and needs a testing.TB: no fault.Builder is registered for the mail
// case, so a gate's registry reads it missing until one is, with its explorer and every write's lost response. The world's
// readings and gaps are its file header's (sidecartest/mailworld/paired.go). Not here: P's app (M8, T63:
// fs148_apps.go), E's internet sends through D's outbox and a phone receiver's paired desktop proving its own (M9,
// T77: fs148_send.go), and the poll's wake of a closed app (storage-mail-paired-wake). Nothing sleeps: every wait is a timer armed on the shared
// clock, a pairing engine's change or a call's answer.

package fault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// The remote cache's own cap on the paired devices: room for every read a run makes, so the check is that the cache
// stays within it, not an eviction (mail_remote_client_test.go's TestMailRemoteCacheEvictsLeastRecentlyUsedWithinItsCap).
const fs148MailCacheByteCount = 256 * 1024

// The world every FS-148 mail run stands on: D with an alias bo and its first message, and devices E and U, neither
// paired. Its remote settings are §15.4's but for the cache's cap.
func newFs148MailWorld(t testing.TB, net *sidecartest.Net) (*mailworld.MailPairedWorld, *sidecar.MailAddressLookup, sidecar.MailMessageRef) {
	t.Helper()
	remote := sidecar.DefaultMailRemoteSettings()
	remote.CacheByteCount = fs148MailCacheByteCount
	world := mailworld.NewMailPairedWorld(t, net, &mailworld.MailPairedWorldSettings{Remote: remote})
	alias, err := world.Receiver.Mail.CreateAlias(world.Context(), &sidecar.MailAliasCreateArgs{LocalPart: "bo"})
	if err != nil || alias == nil || !strings.HasPrefix(alias.Address, "bo@") {
		t.Fatalf("D's alias %+v: %v", alias, err)
	}
	welcome := fs148MailDeliver(t, world, alias.Address, "Welcome", "Your code is 482913.")
	return world, alias, welcome
}

// A message to address through the router and D's receiver session, ingested into D's mailbox: its ref.
func fs148MailDeliver(t testing.TB, world *mailworld.MailPairedWorld, address string, subject string, body string) sidecar.MailMessageRef {
	t.Helper()
	world.M8.SyncReceiver()
	if reply := world.M8.Send(address, subject, body); !reply.Is(250) {
		t.Fatalf("%q to D: %s", subject, reply)
	}
	message := world.M8.Ingest()[subject]
	if message == nil {
		t.Fatalf("%q was not ingested into D's mailbox", subject)
	}
	return sidecar.MailMessageRef{Month: message.Month, Id: message.Id}
}

// The subjects of a page, in order.
func fs148MailSubjects(page *sidecar.MailListPage) []string {
	subjects := []string{}
	for _, entry := range page.Entries {
		subjects = append(subjects, entry.Entry.GetSubject())
	}
	return subjects
}

// The local parts of D's aliases, sorted.
func fs148MailAliases(t testing.TB, world *mailworld.MailPairedWorld) []string {
	t.Helper()
	lookups, err := world.Receiver.Mail.Aliases(world.Context())
	if err != nil {
		t.Fatal(err)
	}
	parts := []string{}
	for _, lookup := range lookups {
		localPart, _, _ := strings.Cut(lookup.Address, "@")
		parts = append(parts, localPart)
	}
	slices.Sort(parts)
	return parts
}

// err is MAIL_ON_RECEIVER naming D, its text naming none.
func fs148MailOnReceiver(t testing.TB, world *mailworld.MailPairedWorld, what string, err error) {
	t.Helper()
	onReceiver, ok := sidecar.MailOnReceiverOf(err)
	if !ok || !errors.Is(err, sidecar.ErrMailOnReceiver) || onReceiver.Receiver == nil || onReceiver.Receiver.SidecarId != world.Receiver.SidecarId() {
		t.Fatalf("%s: %v, wanted MAIL_ON_RECEIVER naming D", what, err)
	}
	if strings.Contains(err.Error(), world.Receiver.SidecarId().String()) {
		t.Fatalf("%s's text names the receiver", what)
	}
}

// err is EVS_HOLDER_OFFLINE naming D.
func fs148MailHolderOffline(t testing.TB, world *mailworld.MailPairedWorld, what string, err error) {
	t.Helper()
	offline, ok := sidecar.EvsHolderOfflineOf(err)
	if !ok || offline.HolderId != world.Receiver.SidecarId() {
		t.Fatalf("%s: %v, wanted EVS_HOLDER_OFFLINE naming D", what, err)
	}
}

// The main case: see the file header.
func Fs148MailPairedReadsTheReceiver(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, alias, welcome := newFs148MailWorld(t, net)
	ctx := world.Context()
	d := world.Receiver
	e := world.Device("E")
	u := world.Device("U")
	world.Pair(d, e)

	// E's mail is on D, online; U's is on the receiver, D, which it is not paired with
	place, err := e.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceRemote || !place.Online || place.Receiver == nil || place.Receiver.SidecarId != d.SidecarId() {
		t.Fatalf("E's place %+v: %v", place, err)
	}
	place, err = u.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceOnReceiver || place.Receiver == nil || place.Receiver.SidecarId != d.SidecarId() ||
		place.Receiver.ClientId != d.Island.ClientId() {
		t.Fatalf("U's place %+v: %v", place, err)
	}

	// E reads D's mailbox live, each call one POST to D's route
	page, err := e.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Equal(fs148MailSubjects(page), []string{"Welcome"}) {
		t.Fatalf("E's page %+v: %v", page, err)
	}
	read, err := e.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id})
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("E's read %+v: %v", read, err)
	}
	aliases, err := e.Mail.Aliases(ctx)
	if err != nil || !slices.ContainsFunc(aliases, func(lookup *sidecar.MailAddressLookup) bool { return lookup.Address == alias.Address }) {
		t.Fatalf("E's aliases %+v: %v", aliases, err)
	}
	status, err := e.Mail.Status(ctx)
	if err != nil || status == nil || !status.Enabled {
		t.Fatalf("E's status %+v: %v", status, err)
	}
	for _, call := range []string{sidecar.MailRemoteCallList, sidecar.MailRemoteCallRead, sidecar.MailRemoteCallAliases, sidecar.MailRemoteCallStatus} {
		if count := world.RouteCallCount(e, call); count != 1 {
			t.Fatalf("D's route served E's %s %d times", call, count)
		}
	}
	for _, served := range world.RouteCalls(e) {
		if served.Status != 200 {
			t.Fatalf("D's route answered E's %s %d", served.Call, served.Status)
		}
	}
	// only a cache within its cap, in E's mail directory, and nothing else of the mail
	if count, byteCount := e.CacheFiles(); count != 4 || fs148MailCacheByteCount < byteCount {
		t.Fatalf("E's cache holds %d entries, %d bytes", count, byteCount)
	}

	// the poll: asked at once when E's mail view opens, again only once 30 s pass, a change D served waking the view
	poll := sidecar.DefaultMailRemoteSettings().PollInterval
	waits := world.TimersAfter(poll)
	viewCtx, closeView := context.WithCancel(ctx)
	woken := make(chan struct{}, 1)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		e.Mail.WatchRemoteChanges(viewCtx, func() {
			select {
			case woken <- struct{}{}:
			default:
			}
		})
	}()
	// the view's first ask answered, its next waits 30 s
	world.AwaitTimers(poll, waits+1)
	if count := world.RouteCallCount(e, sidecar.MailRemoteCallChanges); count != 1 {
		t.Fatalf("E's open view asked D's changes %d times before 30 s", count)
	}
	seen := true
	if _, err := e.Mail.SetMessageFlags(ctx, []sidecar.MailMessageRef{welcome}, &sidecar.MailInboxFlags{Seen: &seen}); err != nil {
		t.Fatalf("E's flag: %v", err)
	}
	atReceiver, err := d.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id})
	if err != nil || atReceiver.Flags == nil || !atReceiver.Flags.Seen {
		t.Fatalf("the flag at D %+v: %v", atReceiver, err)
	}
	world.Advance(poll)
	stepCtx, cancelStep := context.WithTimeout(ctx, world.M8.Mail.Settings().StepTimeout)
	defer cancelStep()
	select {
	case <-woken:
	case <-stepCtx.Done():
		t.Fatal("the poll never woke E's view")
	}
	// the wake follows the second ask's answer
	if count := world.RouteCallCount(e, sidecar.MailRemoteCallChanges); count != 2 {
		t.Fatalf("E's open view asked D's changes %d times in 30 s", count)
	}
	closeView()
	<-watched
	world.Pairing.Advance(poll)
	if count := world.RouteCallCount(e, sidecar.MailRemoteCallChanges); count != 2 {
		t.Fatalf("E's closed view asked D's changes %d times", count)
	}

	// an alias made through D, its approval decided on E's gate alone, and a retry making nothing twice
	receiverActions := world.M8.Gate.ActionCount()
	created, err := e.Mail.CreateAlias(ctx, &sidecar.MailAliasCreateArgs{LocalPart: "cy"})
	if err != nil || created == nil || !strings.HasPrefix(created.Address, "cy@") {
		t.Fatalf("E's alias %+v: %v", created, err)
	}
	if !slices.Equal(fs148MailAliases(t, world), []string{"bo", "cy"}) {
		t.Fatalf("D's aliases %v", fs148MailAliases(t, world))
	}
	if world.M8.Gate.ActionCount() != receiverActions || e.Gate.ActionCount() != 1 {
		t.Fatalf("the act's approval: D's gate saw %d, E's %d", world.M8.Gate.ActionCount()-receiverActions, e.Gate.ActionCount())
	}
	if again, err := e.Mail.CreateAlias(ctx, &sidecar.MailAliasCreateArgs{LocalPart: "cy"}); err != nil || again == nil || again.Address != created.Address {
		t.Fatalf("a retry of E's alias %+v: %v", again, err)
	}
	if world.RouteCallCount(e, sidecar.MailRemoteCallAliasCreate) != 1 || !slices.Equal(fs148MailAliases(t, world), []string{"bo", "cy"}) {
		t.Fatalf("a retry made the alias twice: %v", fs148MailAliases(t, world))
	}

	// same-network mail through D, and an internet send refused on E before anything leaves: D, M8World's laptop, binds
	// no sender and E none either, so neither proves (fs148_send_test.go has the routes that go)
	sends := world.RouteCallCount(e, sidecar.MailRemoteCallSend)
	if _, err := e.Mail.Send(ctx, &sidecar.MailSendArgs{From: alias.Address, To: []string{"someone@outside.example"}, Subject: "Out", Text: "out"}); !errors.Is(err, sidecar.ErrMailRemoteSendInternet) ||
		world.RouteCallCount(e, sidecar.MailRemoteCallSend) != sends {
		t.Fatalf("an internet send from E: %v", err)
	}
	sent, err := e.Mail.Send(ctx, &sidecar.MailSendArgs{From: alias.Address, To: []string{created.Address}, Subject: "Same network", Text: "Through D."})
	if err != nil || sent == nil || len(sent.Recipients) != 1 || sent.Recipients[0].Outcome != sidecar.MailSendDelivered ||
		world.RouteCallCount(e, sidecar.MailRemoteCallSend) != sends+1 {
		t.Fatalf("E's same-network send %+v: %v", sent, err)
	}
	// in the member's mailbox as D lists it, sent by D's own Send, its approval E's
	atD, err := d.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Contains(fs148MailSubjects(atD), "Same network") {
		t.Fatalf("E's same-network mail at D %v: %v", fs148MailSubjects(atD), err)
	}

	// D away: what E's cache holds, offline; EVS_HOLDER_OFFLINE for the rest and for every act, none queued
	second := fs148MailDeliver(t, world, alias.Address, "Second", "Kept on D.")
	page, err = e.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Contains(fs148MailSubjects(page), "Second") {
		t.Fatalf("E's page before D goes %+v: %v", page, err)
	}
	if _, err := e.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id}); err != nil {
		t.Fatal(err)
	}
	before := len(world.RouteCalls(e))
	world.SetOffline(d, true)
	away, err := e.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Equal(fs148MailSubjects(away), fs148MailSubjects(page)) {
		t.Fatalf("E's page with D away %+v: %v", away, err)
	}
	if read, err := e.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id}); err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("E's kept read with D away %+v: %v", read, err)
	}
	place, err = e.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceRemote || place.Online || place.OfflineSince.IsZero() {
		t.Fatalf("E's place with D away %+v: %v", place, err)
	}
	_, err = e.Mail.Read(ctx, &sidecar.MailReadArgs{Month: second.Month, Id: second.Id})
	fs148MailHolderOffline(t, world, "E's read of an uncached message", err)
	gateActions := e.Gate.ActionCount()
	_, err = e.Mail.CreateAlias(ctx, &sidecar.MailAliasCreateArgs{LocalPart: "dz"})
	fs148MailHolderOffline(t, world, "E's alias with D away", err)
	_, err = e.Mail.SetMessageFlags(ctx, []sidecar.MailMessageRef{second}, &sidecar.MailInboxFlags{Seen: &seen})
	fs148MailHolderOffline(t, world, "E's flag with D away", err)
	_, err = e.Mail.Send(ctx, &sidecar.MailSendArgs{From: alias.Address, To: []string{created.Address}, Subject: "Away", Text: "Not queued."})
	fs148MailHolderOffline(t, world, "E's send with D away", err)
	if len(world.RouteCalls(e)) != before {
		t.Fatalf("D's route served E while D was away: %d calls", len(world.RouteCalls(e))-before)
	}
	world.SetOffline(d, false)
	page, err = e.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || slices.Contains(fs148MailSubjects(page), "Away") {
		t.Fatalf("E's page once D is back %+v: %v", page, err)
	}
	place, err = e.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceRemote || !place.Online {
		t.Fatalf("E's place once D is back %+v: %v", place, err)
	}
	if !slices.Equal(fs148MailAliases(t, world), []string{"bo", "cy"}) || world.RouteCallCount(e, sidecar.MailRemoteCallAliasCreate) != 1 ||
		world.RouteCallCount(e, sidecar.MailRemoteCallFlags) != 1 || world.RouteCallCount(e, sidecar.MailRemoteCallSend) != sends+1 {
		t.Fatalf("an act made with D away reached D: aliases %v", fs148MailAliases(t, world))
	}
	if read, err := d.Mail.Read(ctx, &sidecar.MailReadArgs{Month: second.Month, Id: second.Id}); err != nil || (read.Flags != nil && read.Flags.Seen) {
		t.Fatalf("a flag made with D away reached D: %+v, %v", read, err)
	}
	if e.Gate.ActionCount() < gateActions {
		t.Fatalf("E's gate lost actions: %d after %d", e.Gate.ActionCount(), gateActions)
	}

	// U, unpaired: MAIL_ON_RECEIVER naming D for every call, nothing asked of D, no use of its gate reserved, and its
	// stream refused at D's store, its body naming nothing of the mail
	_, err = u.Mail.List(ctx, &sidecar.MailListArgs{})
	fs148MailOnReceiver(t, world, "U's list", err)
	_, err = u.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id})
	fs148MailOnReceiver(t, world, "U's read", err)
	_, err = u.Mail.Aliases(ctx)
	fs148MailOnReceiver(t, world, "U's aliases", err)
	_, err = u.Mail.Status(ctx)
	fs148MailOnReceiver(t, world, "U's status", err)
	_, err = u.Mail.CreateAlias(ctx, &sidecar.MailAliasCreateArgs{LocalPart: "ux"})
	fs148MailOnReceiver(t, world, "U's alias", err)
	_, err = u.Mail.Send(ctx, &sidecar.MailSendArgs{From: alias.Address, To: []string{created.Address}, Subject: "From U", Text: "no"})
	fs148MailOnReceiver(t, world, "U's send", err)
	if len(world.RouteCalls(u)) != 0 || u.Gate.ActionCount() != 0 {
		t.Fatalf("an unpaired device asked D %d calls or reserved %d uses", len(world.RouteCalls(u)), u.Gate.ActionCount())
	}
	if status, body := world.Post(u, sidecar.MailRemoteCallList, "{}"); status != 403 || strings.Contains(string(body), "Welcome") || len(world.RouteCalls(u)) != 0 {
		t.Fatalf("U's stream at D's route: %d %s", status, body)
	}

	// E's ur pair rm D ends remote mail at once: MAIL_ON_RECEIVER, the cache purged and D forgotten; D refuses E from
	// the hand-off on, by its judge while its log still admits E, then at its store once its person answers
	if count, _ := e.CacheFiles(); count == 0 {
		t.Fatal("E's cache held nothing before the unpairing")
	}
	world.Unpair(e, d)
	_, err = e.Mail.List(ctx, &sidecar.MailListArgs{})
	fs148MailOnReceiver(t, world, "E's list once unpaired", err)
	if count, byteCount := e.CacheFiles(); count != 0 || byteCount != 0 {
		t.Fatalf("E's cache kept %d entries, %d bytes past the unpairing", count, byteCount)
	}
	if !slices.Contains(e.Forgotten(), d.SidecarId()) {
		t.Fatalf("E forgot %v", e.Forgotten())
	}
	served := len(world.RouteCalls(e))
	if status, _ := world.Post(e, sidecar.MailRemoteCallList, "{}"); status != 403 {
		t.Fatalf("D answered E's stream after the hand-off: %d", status)
	}
	if calls := world.RouteCalls(e); len(calls) != served+1 || calls[len(calls)-1].Status != 403 {
		t.Fatalf("D's judge did not refuse E after the hand-off: %+v", calls[len(calls)-1])
	}
	if err := d.Island.Pairing().Unpair(ctx, e.SidecarId()); err != nil {
		t.Fatalf("D's person answers the unpairing: %v", err)
	}
	if status, _ := world.Post(e, sidecar.MailRemoteCallList, "{}"); status != 403 || len(world.RouteCalls(e)) != served+1 {
		t.Fatalf("D's store passed E's stream once its log revoked E: %d", status)
	}

	// no call of a device whose island holds no mail repos reached an evs
	if e.EvsRequests() != 0 || u.EvsRequests() != 0 {
		t.Fatalf("E sent %d evs requests and U %d", e.EvsRequests(), u.EvsRequests())
	}
	if others := e.OtherFiles(); len(others) != 0 {
		t.Fatalf("E's mail directory holds %v beside its cache", others)
	}
}

// The twin: see the file header.
func Fs148MailUnpairedPairsAndReads(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, _, welcome := newFs148MailWorld(t, net)
	ctx := world.Context()
	d := world.Receiver
	u := world.Device("U")
	_, err := u.Mail.List(ctx, &sidecar.MailListArgs{})
	fs148MailOnReceiver(t, world, "U's list before it pairs", err)
	world.Pair(u, d)
	place, err := u.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceRemote || !place.Online || place.Receiver.SidecarId != d.SidecarId() {
		t.Fatalf("U's place once paired %+v: %v", place, err)
	}
	page, err := u.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Equal(fs148MailSubjects(page), []string{"Welcome"}) {
		t.Fatalf("U's page once paired %+v: %v", page, err)
	}
	read, err := u.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id})
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("U's read once paired %+v: %v", read, err)
	}
	if world.RouteCallCount(u, sidecar.MailRemoteCallList) != 1 || world.RouteCallCount(u, sidecar.MailRemoteCallRead) != 1 || u.EvsRequests() != 0 {
		t.Fatalf("U's calls at D's route %+v, %d evs requests", world.RouteCalls(u), u.EvsRequests())
	}
}

// The row's twin: see the file header.
func Fs148MailProSharesOneStore(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, _, welcome := newFs148MailWorld(t, net)
	ctx := world.Context()
	e := world.SharedStoreDevice("E")
	place, err := e.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceLocal {
		t.Fatalf("E's place on one shared store %+v: %v", place, err)
	}
	page, err := e.Mail.List(ctx, &sidecar.MailListArgs{})
	if err != nil || !slices.Equal(fs148MailSubjects(page), []string{"Welcome"}) {
		t.Fatalf("E's page on one shared store %+v: %v", page, err)
	}
	read, err := e.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id})
	if err != nil || !strings.Contains(read.Text, "482913") {
		t.Fatalf("E's read on one shared store %+v: %v", read, err)
	}
	if len(world.RouteCalls(e)) != 0 || e.Island != nil {
		t.Fatalf("E asked D's route %+v, or holds an island to pair", world.RouteCalls(e))
	}
	if count, _ := e.CacheFiles(); count != 0 {
		t.Fatalf("E kept %d remote cache entries reading its own store", count)
	}
}
