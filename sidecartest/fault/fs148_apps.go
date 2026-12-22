//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// FS-148's app-host case (§22.8's FS-148 row: a device paired with the receiver making burners through it, an
// unpaired one answering MAIL_ON_RECEIVER; D-SDK-41; owner decision 816's answer 25; STORAGE-814 T63), over the mail
// case's world (fs148_mail.go's newFs148MailWorld on mailworld.MailPairedWorld): D the Community network's mail
// receiver, whose island holds the mail repos, and devices E and U, whose islands hold none, each the host of an app
// whose Burner calls are its MailClient's.
//
//	Fs148AppsPairedMakesABurnerThroughTheReceiver       the main case: E, paired with D, makes a burner through D's
//	                                                     remote mail, written into D's mailcfg under E's gate's use
//	                                                     alone, D's gate asked nothing; lists it, pauses it and
//	                                                     burns it at D; is refused
//	                                                     D's vault, being no consented device of D's member, and
//	                                                     reads the mail's one-time codes alone; with D away answers
//	                                                     EVS_HOLDER_OFFLINE for a burner, nothing reaching D, queued
//	                                                     or made there once D is back, and, once D's listing ends
//	                                                     too, nothing reserved on E's gate; and U, unpaired, answers
//	                                                     MAIL_ON_RECEIVER naming D for every app call, asking D
//	                                                     nothing
//	Fs148AppsUnpairedPairsAndMakesABurner               its twin, the refused act made legal: U pairs with D and
//	                                                     makes its burner through D
//
// Each takes the Net its world stands on, T2's or server's sidecart3's, as the mail case's do, and calls the world
// directly, so no fault.Builder is registered for the app-host case either, nor its explorer and every write's lost
// response. The world's readings and gaps are
// paired.go's. Not here: the SDK's GetMailPlace and its book (sdk's TestSidecarMailPlace*), a consented device's vault
// and TOTP codes and a group address's removal (the sidecar package's TestMailRemoteApps*, whose receiver holds a vault
// and a consent this world's D does not), and a phone receiver's paired desktop. Nothing sleeps: every wait is a
// pairing engine's change or a call's answer.

package fault

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/mailworld"
)

// D's burner at label, nil for none.
func fs148AppsBurner(t testing.TB, world *mailworld.MailPairedWorld, label string) *sidecar.MailBurnerInfo {
	t.Helper()
	burners, err := world.Receiver.Mail.Burners(world.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, burner := range burners {
		if burner.Label == label {
			return burner
		}
	}
	return nil
}

// A burner made through D, its vault entry written or not (D's world holds no vault for it to go to): the answer
// names the burner either way, so the burner is what the row asks.
func fs148AppsCreated(t testing.TB, what string, created *sidecar.MailBurnerCreated, err error) *sidecar.MailBurnerCreated {
	t.Helper()
	if err != nil && !errors.Is(err, sidecar.ErrMailBurnerNoVaultEntry) {
		t.Fatalf("%s: %v", what, err)
	}
	if created == nil || created.Label == "" || created.Address == "" || created.Info == nil {
		t.Fatalf("%s %+v", what, created)
	}
	return created
}

// The main case: see the file header.
func Fs148AppsPairedMakesABurnerThroughTheReceiver(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, _, welcome := newFs148MailWorld(t, net)
	ctx := world.Context()
	d := world.Receiver
	e := world.Device("E")
	u := world.Device("U")
	world.Pair(d, e)

	// E's burner, made through D under E's gate alone, and a retry under the same use making nothing twice
	receiverActions := world.M8.Gate.ActionCount()
	burnersBefore, err := d.Mail.Burners(ctx)
	if err != nil {
		t.Fatal(err)
	}
	burner, err := e.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "shop.example"})
	created := fs148AppsCreated(t, "E's burner", burner, err)
	atD := fs148AppsBurner(t, world, created.Label)
	if atD == nil || atD.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("E's burner at D %+v", atD)
	}
	if world.M8.Gate.ActionCount() != receiverActions || e.Gate.ActionCount() != 1 ||
		world.RouteCallCount(e, sidecar.MailRemoteCallBurnerCreate) != 1 {
		t.Fatalf("the burner's approval: D's gate saw %d, E's %d, D's route served %d creations",
			world.M8.Gate.ActionCount()-receiverActions, e.Gate.ActionCount(), world.RouteCallCount(e, sidecar.MailRemoteCallBurnerCreate))
	}
	if burners, err := d.Mail.Burners(ctx); err != nil || len(burners) != len(burnersBefore)+1 {
		t.Fatalf("D's burners after E's creation %d, before %d: %v", len(burners), len(burnersBefore), err)
	}

	// E lists it at D, pauses it and burns it there
	listed, err := e.Mail.Burners(ctx)
	if err != nil || !slices.ContainsFunc(listed, func(info *sidecar.MailBurnerInfo) bool { return info.Label == created.Label }) {
		t.Fatalf("E's burners %+v: %v", listed, err)
	}
	if err := e.Mail.PauseBurner(ctx, created.Address, true); err != nil {
		t.Fatalf("E's pause: %v", err)
	}
	if atD := fs148AppsBurner(t, world, created.Label); atD == nil || atD.State != protocol.MailBurnerState_MAIL_BURNER_PAUSED {
		t.Fatalf("E's paused burner at D %+v", atD)
	}
	if err := e.Mail.Burn(ctx, created.Address); err != nil {
		t.Fatalf("E's burn: %v", err)
	}
	if atD := fs148AppsBurner(t, world, created.Label); atD == nil || atD.State != protocol.MailBurnerState_MAIL_BURNER_BURNED {
		t.Fatalf("E's burned burner at D %+v", atD)
	}

	// E is no consented device of D's member: D's vault is refused it, and its codes are the mail's alone
	if _, err := e.Mail.VaultEntries(ctx); !errors.Is(err, sidecar.ErrMailVaultNotConsented) {
		t.Fatalf("E's vault at D: %v", err)
	}
	codes, err := e.Mail.OneTimeCodes(ctx, time.UnixMilli(0))
	if err != nil {
		t.Fatalf("E's codes: %v", err)
	}
	mailCode := false
	for _, code := range codes {
		if code.Source != sidecar.MailOneTimeCodeMail {
			t.Fatalf("E's codes hold a %v code", code.Source)
		}
		if code.Code == "482913" {
			mailCode = true
		}
	}
	if !mailCode {
		t.Fatalf("E's codes %+v lack the Welcome message's", codes)
	}

	// D away while still listed: a burner answers EVS_HOLDER_OFFLINE, nothing reaching D's route; E's gate may hold the
	// one use it reserved before the stream failed to open (as the mail case's alias does), and nothing is queued
	served := len(world.RouteCalls(e))
	gateActions := e.Gate.ActionCount()
	burnersAway, err := d.Mail.Burners(ctx)
	if err != nil {
		t.Fatal(err)
	}
	world.SetOffline(d, true)
	_, err = e.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "away.example"})
	fs148MailHolderOffline(t, world, "E's burner with D away", err)
	err = e.Mail.PauseBurner(ctx, created.Address, false)
	fs148MailHolderOffline(t, world, "E's pause with D away", err)
	if len(world.RouteCalls(e)) != served || e.Gate.ActionCount() < gateActions || gateActions+1 < e.Gate.ActionCount() {
		t.Fatalf("E's acts with D away reached D %d times or reserved %d uses", len(world.RouteCalls(e))-served, e.Gate.ActionCount()-gateActions)
	}
	// and once D's listing ends too (§15.4): the place offline, so a burner asks nothing and reserves no use at all
	world.Unlist(d)
	place, err := e.Mail.Place(ctx)
	if err != nil || place.Kind != sidecar.MailPlaceRemote || place.Online || place.Receiver == nil || place.Receiver.SidecarId != d.SidecarId() {
		t.Fatalf("E's place with D away and unlisted %+v: %v", place, err)
	}
	gateActions = e.Gate.ActionCount()
	_, err = e.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "unlisted.example"})
	fs148MailHolderOffline(t, world, "E's burner with D unlisted", err)
	if len(world.RouteCalls(e)) != served || e.Gate.ActionCount() != gateActions {
		t.Fatalf("E's burner with D unlisted reached D %d times or reserved %d uses", len(world.RouteCalls(e))-served, e.Gate.ActionCount()-gateActions)
	}
	world.List(d, true)
	world.SetOffline(d, false)
	if burners, err := d.Mail.Burners(ctx); err != nil || len(burners) != len(burnersAway) {
		t.Fatalf("a burner made with D away reached D: %d burners, %d before: %v", len(burners), len(burnersAway), err)
	}
	if listed, err := e.Mail.Burners(ctx); err != nil || len(listed) != len(burnersAway) ||
		world.RouteCallCount(e, sidecar.MailRemoteCallBurnerCreate) != 1 {
		t.Fatalf("E's burners once D is back %d, %d before, %d creations served: %v", len(listed), len(burnersAway),
			world.RouteCallCount(e, sidecar.MailRemoteCallBurnerCreate), err)
	}

	// U, unpaired: MAIL_ON_RECEIVER naming D for every app call, nothing asked of D and no use reserved
	_, err = u.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "unpaired.example"})
	fs148MailOnReceiver(t, world, "U's burner", err)
	_, err = u.Mail.Burners(ctx)
	fs148MailOnReceiver(t, world, "U's burners", err)
	err = u.Mail.Burn(ctx, created.Address)
	fs148MailOnReceiver(t, world, "U's burn", err)
	_, err = u.Mail.VaultEntries(ctx)
	fs148MailOnReceiver(t, world, "U's vault", err)
	_, err = u.Mail.OneTimeCodes(ctx, time.UnixMilli(0))
	fs148MailOnReceiver(t, world, "U's codes", err)
	_, err = u.Mail.Groups(ctx)
	fs148MailOnReceiver(t, world, "U's groups", err)
	_, err = u.Mail.People(ctx)
	fs148MailOnReceiver(t, world, "U's people", err)
	if len(world.RouteCalls(u)) != 0 || u.Gate.ActionCount() != 0 {
		t.Fatalf("an unpaired device asked D %d calls or reserved %d uses", len(world.RouteCalls(u)), u.Gate.ActionCount())
	}

	// no app call of a device whose island holds no mail repos reached an evs, and D's message is untouched by them
	if e.EvsRequests() != 0 || u.EvsRequests() != 0 {
		t.Fatalf("E sent %d evs requests and U %d", e.EvsRequests(), u.EvsRequests())
	}
	if read, err := d.Mail.Read(ctx, &sidecar.MailReadArgs{Month: welcome.Month, Id: welcome.Id}); err != nil || read == nil {
		t.Fatalf("D's Welcome after the app calls: %v", err)
	}
	if aliases := fs148MailAliases(t, world); !slices.Contains(aliases, "bo") {
		t.Fatalf("D's aliases after the app calls %v", aliases)
	}
}

// The twin: see the file header.
func Fs148AppsUnpairedPairsAndMakesABurner(t testing.TB, net *sidecartest.Net) {
	t.Helper()
	world, _, _ := newFs148MailWorld(t, net)
	ctx := world.Context()
	d := world.Receiver
	u := world.Device("U")
	_, err := u.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "shop.example"})
	fs148MailOnReceiver(t, world, "U's burner before it pairs", err)
	world.Pair(u, d)
	burner, err := u.Mail.CreateBurner(ctx, &sidecar.MailBurnerCreateArgs{Site: "shop.example"})
	created := fs148AppsCreated(t, "U's burner once paired", burner, err)
	if atD := fs148AppsBurner(t, world, created.Label); atD == nil || atD.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("U's burner at D %+v", atD)
	}
	if world.RouteCallCount(u, sidecar.MailRemoteCallBurnerCreate) != 1 || u.Gate.ActionCount() != 1 || u.EvsRequests() != 0 {
		t.Fatalf("U's creation at D's route %+v, %d uses, %d evs requests", world.RouteCalls(u), u.Gate.ActionCount(), u.EvsRequests())
	}
}
