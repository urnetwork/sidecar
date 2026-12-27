//go:build !sidecar_http && !js && !ios_extension

// §15.9's Rotation (AN-10, B13, B14) on MAIL-M8-01's burner world: a rotation keeps the name and draws a new label,
// the old address receiving until its end and answering as a burned one from then on before any burn, then burned
// once by the first owner device past it with the category's vault entry and mail kept; a stop now that burns in the
// rotation's own push; a retry that finds its own label, and the same rotation asked again answered as it stands; a
// burned label never drawn again; two devices racing one rotation leaving one successor; and the category's list and
// unread count going by every address it has had, each message naming the address it reached. Every name is
// synthetic.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The zone the burner world's addresses sit in.
const testMailRotateZone = "acme.root.example"

// The gate forgets the uses it recorded, as each person's act in production is a use of its own: the next action
// with the same bytes runs its effect again.
func (self *mailConfigTestGate) forgetUses() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.outcomes = map[string]*SidecarOutcome{}
}

// The category at address, rotated, over a gate that keeps every use it recorded and answers an action it has done before
// by that use's outcome, as the installed gate does: a rotation names the label it replaces, so it is neither its
// category's creation nor an earlier rotation by its bytes.
func testMailRotate(t *testing.T, world *mailBurnerTestWorld, address string, stopNow bool) *MailBurnerRotated {
	t.Helper()
	rotated, err := world.client.RotateBurner(context.Background(), &MailBurnerRotateArgs{Address: address, StopNow: stopNow})
	if err != nil {
		t.Fatal(err)
	}
	return rotated
}

// The world's burner by label.
func testMailRotateBurner(t *testing.T, world *mailBurnerTestWorld, label string) *MailBurnerInfo {
	t.Helper()
	burners, err := world.client.Burners(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, burner := range burners {
		if burner.Label == label {
			return burner
		}
	}
	t.Fatalf("no burner %s", label)
	return nil
}

// The kept mode: the name is kept and the label redrawn; the old address receives for the keep and answers as a
// burned one from its end on before any device burns it; the first pass past the end burns it once, a second writes
// nothing; the category's vault entry stays live and its mail stays listed.
func TestMailRotateKeepsTheNameAndTheOldAddressUntilItsEnd(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "https://shop.example.org/signup"})
	if err != nil {
		t.Fatal(err)
	}
	start := world.clock.now
	rotated := testMailRotate(t, world, created.Address, false)
	keep := DefaultMailBurnerSettings().RotationKeep
	if rotated.Label == created.Label || !testMailBurnerLabelPattern.MatchString(rotated.Label) ||
		rotated.Address != "example@"+rotated.Label+"."+testMailRotateZone || rotated.PreviousAddress != created.Address ||
		rotated.PreviousLabel != created.Label || rotated.EndsMillis != uint64(start.Add(keep).UnixMilli()) {
		t.Fatalf("the rotation %+v", rotated)
	}
	if !world.resolve(created.Address).Known || !world.resolve(rotated.Address).Known {
		t.Fatal("both addresses receive while the old one's keep runs")
	}
	previous := testMailRotateBurner(t, world, created.Label)
	current := testMailRotateBurner(t, world, rotated.Label)
	if previous.Successor != rotated.Label || previous.RotatedMillis != uint64(start.UnixMilli()) || previous.Name != "example" ||
		previous.State != protocol.MailBurnerState_MAIL_BURNER_LIVE || current.Predecessor != created.Label || current.Name != "example" ||
		current.Successor != "" || current.State != protocol.MailBurnerState_MAIL_BURNER_LIVE {
		t.Fatalf("the chain %+v then %+v", previous, current)
	}
	categories, err := world.client.BurnerCategories(ctx)
	if err != nil || categories[created.Label] != rotated.Label || categories[rotated.Label] != rotated.Label {
		t.Fatalf("categories %v: %v", categories, err)
	}

	// a pass before the end burns nothing
	world.clock.now = start.Add(keep - time.Millisecond)
	if burned, err := world.client.EndRotatedBurners(ctx); err != nil || burned != 0 {
		t.Fatalf("a pass before the end burned %d: %v", burned, err)
	}
	if !world.resolve(created.Address).Known {
		t.Fatal("the old address stopped before its end")
	}
	// at the end it answers as a burned one before any device burns it
	world.clock.now = start.Add(keep)
	if world.resolve(created.Address).Known {
		t.Fatal("the old address receives past its end")
	}
	if testMailRotateBurner(t, world, created.Label).State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
		t.Fatal("burned before any pass")
	}
	writes := world.configRepo.writeCount
	if burned, err := world.client.EndRotatedBurners(ctx); err != nil || burned != 1 {
		t.Fatalf("the pass past the end burned %d: %v", burned, err)
	}
	if world.configRepo.writeCount != writes+1 {
		t.Fatalf("the burn wrote %d times", world.configRepo.writeCount-writes)
	}
	// once: the next pass finds it burned and writes nothing
	if burned, err := world.client.EndRotatedBurners(ctx); err != nil || burned != 0 || world.configRepo.writeCount != writes+1 {
		t.Fatalf("a second pass burned %d, writes %d: %v", burned, world.configRepo.writeCount-writes, err)
	}
	if testMailRotateBurner(t, world, created.Label).State != protocol.MailBurnerState_MAIL_BURNER_BURNED || !world.resolve(rotated.Address).Known {
		t.Fatal("the end burned the wrong label")
	}
	// the category lives on: its site's entry is not burned with the old label
	entries, err := world.client.VaultEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0].GetState() != protocol.VaultEntryState_VAULT_ENTRY_LIVE {
		t.Fatalf("the category's entry %+v: %v", entries, err)
	}
}

// Under a gate that answers an action done before by its own outcome, as the installed one does, each act is its own:
// two sites that share a name get an address each, their login entries apart, a rotation is not the creation of the
// address it replaces, and a second rotation is not the first. The approver reads the site and the address replaced.
func TestMailRotateAndCreateAreEachAnActionOfTheirOwn(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	labels := []string{}
	for _, site := range []string{"https://shop.example.org/signup", "https://shop.example.net/signup"} {
		created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: site})
		if err != nil || created.Info.Name != "example" || slices.Contains(labels, created.Label) {
			t.Fatalf("the address for %s: %+v, %v", site, created, err)
		}
		labels = append(labels, created.Label)
		stored, err := ParseStoredCanonicalAction(world.gate.lastAction().Canonical)
		if err != nil || stored.Action.GetAlias() != "example" || stored.Action.GetCategorySite() != mailBurnerSite(site) || stored.Action.GetFollowsLabel() != "" {
			t.Fatalf("the approver reads %v: %v", stored, err)
		}
	}
	entries, err := world.client.VaultEntries(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%d login entries for two sites: %v", len(entries), err)
	}
	current := labels[0]
	for range 2 {
		rotated := testMailRotate(t, world, "example@"+current+"."+testMailRotateZone, false)
		if rotated.PreviousLabel != current || slices.Contains(labels, rotated.Label) {
			t.Fatalf("the rotation of %s: %+v", current, rotated)
		}
		stored, err := ParseStoredCanonicalAction(world.gate.lastAction().Canonical)
		if err != nil || stored.Action.GetAlias() != "example" || stored.Action.GetFollowsLabel() != current || stored.Action.GetCategorySite() != "" {
			t.Fatalf("the approver reads %v: %v", stored, err)
		}
		labels = append(labels, rotated.Label)
		current = rotated.Label
	}
	// a site that names no domain is asked for by its name alone
	if site := mailBurnerSite("my reading club"); site != "my reading club" {
		t.Fatalf("a site with no domain is asked for as %q", site)
	}
}

// Stop now: the old address answers as a burned one at once, burned in the rotation's own push, and the end's pass
// has nothing left to burn.
func TestMailRotateStopNowBurnsTheOldAddressInTheSamePush(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "news.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	writes := world.configRepo.writeCount
	rotated := testMailRotate(t, world, created.Address, true)
	if world.configRepo.writeCount != writes+1 {
		t.Fatalf("the rotation took %d pushes", world.configRepo.writeCount-writes)
	}
	if world.resolve(created.Address).Known || !world.resolve(rotated.Address).Known {
		t.Fatal("stop now left the old address receiving")
	}
	previous := testMailRotateBurner(t, world, created.Label)
	if previous.State != protocol.MailBurnerState_MAIL_BURNER_BURNED || previous.EndsMillis != previous.RotatedMillis ||
		rotated.EndsMillis != previous.RotatedMillis {
		t.Fatalf("the stopped address %+v, the answer %+v", previous, rotated)
	}
	if burned, err := world.client.EndRotatedBurners(ctx); err != nil || burned != 0 {
		t.Fatalf("the end's pass burned %d again: %v", burned, err)
	}
	// the old address rotates no more, and a burned label is no category's current one
	if _, err := world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address}); !errors.Is(err, ErrMailBurnerRotated) {
		t.Fatalf("a second rotation of an old address: %v", err)
	}
}

// A lost answer leaves the use uncertain; the same use run again finds its own label rather than drawing a second,
// the gate's lookup finds it done, and the same rotation asked again answers it as it stands. A key's label made
// for another use, here the burner's own creation's, is passed over: its use is not its category's creation's.
func TestMailRotateARetryFindsItsOwnLabel(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	creationKey := mailConfigTestEffectKey(world.gate.lastAction().Canonical)
	world.configRepo.loseAnswer = errors.New("the answer was lost")
	if _, err := world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address}); err == nil {
		t.Fatal("a lost answer answered a rotation")
	}
	config, err := world.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	action := world.gate.lastAction()
	effectKey := mailConfigTestEffectKey(action.Canonical)
	if bytes.Equal(effectKey, creationKey) {
		t.Fatal("a rotation has its category's creation's use")
	}
	oldName, _ := mailConfigBurnerName(created.Label)
	effect := &mailConfigRotateBurnerEffect{config: config, old: oldName, name: "example", keep: DefaultMailBurnerSettings().RotationKeep}
	writes := world.configRepo.writeCount
	effectRef, err := effect.Run(ctx, effectKey)
	_, label, ok := parseMailConfigEffectRef(effectRef)
	if err != nil || !ok || label == created.Label || world.configRepo.writeCount != writes {
		t.Fatalf("the run again %q, %d writes: %v", label, world.configRepo.writeCount-writes, err)
	}
	outcome, err := config.Lookup(ctx, action.Canonical, effectKey)
	if err != nil || outcome.State != ApprovalOutcomeDone {
		t.Fatalf("the lookup %+v: %v", outcome, err)
	}
	if ref, err := effect.Run(ctx, creationKey); !errors.Is(err, ErrSidecarEffectNotDone) || ref != nil {
		t.Fatalf("a run under the creation's key took its label %q: %v", ref, err)
	}
	if current, err := config.Burner(ctx, label); err != nil || current.Predecessor != created.Label {
		t.Fatalf("the rotation's label %+v: %v", current, err)
	}
	again, err := world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address})
	if err != nil || again.Label != label || again.PreviousLabel != created.Label {
		t.Fatalf("the same rotation again %+v: %v", again, err)
	}
	// asked in the other mode it is a second rotation of an old address
	if _, err := world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address, StopNow: true}); !errors.Is(err, ErrMailBurnerRotated) {
		t.Fatalf("a rotation in the other mode: %v", err)
	}
	if burners, err := world.client.Burners(ctx); err != nil || len(burners) != 2 {
		t.Fatalf("burners after the retries %d: %v", len(burners), err)
	}
}

// A burned label is never drawn again: a rotation whose drawer offers it first takes the next; and the old label
// itself is never its own successor.
func TestMailRotateABurnedLabelIsNeverReused(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	config, err := world.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"heron-0007"} })
	burnedOne, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "old.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := world.client.Burn(ctx, burnedOne.Address); err != nil {
		t.Fatal(err)
	}
	config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"otter-4821"} })
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil || created.Label != "otter-4821" {
		t.Fatalf("the category %+v: %v", created, err)
	}
	config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"otter-4821", "heron-0007", "kite-0042"} })
	rotated := testMailRotate(t, world, created.Address, false)
	if rotated.Label != "kite-0042" {
		t.Fatalf("the rotation drew %s", rotated.Label)
	}
	config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"heron-0007", "otter-4821", "kite-0042"} })
	if _, err := world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: rotated.Address}); !errors.Is(err, ErrMailConfigAddressTaken) {
		t.Fatalf("a rotation with only used labels to draw: %v", err)
	}
	if testMailRotateBurner(t, world, rotated.Label).Successor != "" {
		t.Fatal("a refused rotation wrote a successor")
	}
}

// Two devices rotating one address at once leave one successor: the loser's push writes nothing, so its label never
// stood, and it answers that the address was rotated.
func TestMailRotateTwoDevicesLeaveOneSuccessor(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	config, err := world.client.syncedConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"kite-0042"} })
	// the other device's rotation lands between this one's read of the old label and its push
	var raced *MailBurnerRotation
	var raceErr error
	world.configRepo.beforeWrite = func() {
		config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"wren-0101"} })
		raced, raceErr = config.RotateBurnerRecord(ctx, &MailRotateBurnerArgs{Label: created.Label, Name: "example", Keep: time.Hour})
		config.SetBurnerLabels(func(effectKey []byte) []string { return []string{"kite-0042"} })
	}
	_, err = world.client.RotateBurner(ctx, &MailBurnerRotateArgs{Address: created.Address})
	if raceErr != nil || raced == nil || raced.Current.Label != "wren-0101" {
		t.Fatalf("the winning rotation %+v: %v", raced, raceErr)
	}
	if !errors.Is(err, ErrMailConfigRotated) {
		t.Fatalf("the losing rotation: %v", err)
	}
	burners, err := world.client.Burners(ctx)
	if err != nil {
		t.Fatal(err)
	}
	labels := []string{}
	for _, burner := range burners {
		labels = append(labels, burner.Label)
	}
	slices.Sort(labels)
	if !slices.Equal(labels, []string{created.Label, "wren-0101"}) || testMailRotateBurner(t, world, created.Label).Successor != "wren-0101" {
		t.Fatalf("labels %v", labels)
	}
}

// B14: a category's list takes every address it has had, by its current label or an earlier one, each message naming
// the address it reached and the category's current label; its unread mail counts under the current label. (A read's
// reply_from at the current label is mailBurnerAddressAt's, held in TestMailRotateRecordRules.)
func TestMailRotateTheCategoryListsEveryAddressItHad(t *testing.T) {
	world := newMailBurnerTestWorld(t)
	ctx := context.Background()
	created, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "shop.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	// another name, so another use under the test gate, which keys a use by the action's bytes
	other, err := world.client.CreateBurner(ctx, &MailBurnerCreateArgs{Site: "news.sample.test"})
	if err != nil {
		t.Fatal(err)
	}
	rotated := testMailRotate(t, world, created.Address, false)
	testMailAppend(t, world.ingest.store,
		testMailInboxEntry(1, created.Address, 10),
		testMailInboxEntry(2, rotated.Address, 20),
		testMailInboxEntry(3, other.Address, 30),
	)
	for _, label := range []string{rotated.Label, created.Label} {
		page, err := world.client.ListSelected(ctx, &MailInboxSelect{BurnerLabels: []string{label}}, &MailListArgs{Folder: MailFolderInbox})
		if err != nil {
			t.Fatal(err)
		}
		if ids := testMailInboxIds(page.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(2), testMailInboxIdOf(1)}) {
			t.Fatalf("the category by %s: %v", label, ids)
		}
		if page.Messages[0].Address != rotated.Address || page.Messages[1].Address != created.Address ||
			page.Messages[0].CategoryLabel != rotated.Label || page.Messages[1].CategoryLabel != rotated.Label ||
			page.Messages[1].BurnerLabel != created.Label {
			t.Fatalf("the messages %+v, %+v", page.Messages[0], page.Messages[1])
		}
	}
	counts, err := world.client.Unread(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unread := map[string]int{}
	for _, burner := range counts.Burners {
		unread[burner.Label] = burner.Unread
	}
	if len(unread) != 2 || unread[rotated.Label] != 2 || unread[other.Label] != 1 {
		t.Fatalf("unread %+v", counts.Burners)
	}
}

// The format's rules: rotation fields set together and once, a label never its own neighbor, a name only set where
// it was empty.
func TestMailRotateRecordRules(t *testing.T) {
	live := &protocol.MailBurner{State: protocol.MailBurnerState_MAIL_BURNER_LIVE, Name: "shop", Predecessor: "heron-0007"}
	rotated := &protocol.MailBurner{State: protocol.MailBurnerState_MAIL_BURNER_LIVE, Name: "shop", Predecessor: "heron-0007", Successor: "kite-0042", Rotated: 10, Ends: 20}
	for _, valid := range []*protocol.MailBurner{live, rotated, {}} {
		if !mailBurnerRotationValid("otter-4821", valid) {
			t.Errorf("refused %+v", valid)
		}
	}
	for _, invalid := range []*protocol.MailBurner{
		{Successor: "kite-0042"},
		{Successor: "kite-0042", Rotated: 10},
		{Successor: "kite-0042", Rotated: 20, Ends: 10},
		{Successor: "otter-4821", Rotated: 10, Ends: 10},
		{Predecessor: "otter-4821"},
		{Predecessor: "kite-0042", Successor: "kite-0042", Rotated: 10, Ends: 10},
		{Predecessor: "not a label"},
		{Name: "Not A Name!"},
		{Rotated: 10, Ends: 10},
	} {
		if mailBurnerRotationValid("otter-4821", invalid) {
			t.Errorf("took %+v", invalid)
		}
	}
	if !mailBurnerRotationChangeAllowed(live, rotated) || !mailBurnerRotationChangeAllowed(&protocol.MailBurner{}, &protocol.MailBurner{Name: "shop"}) {
		t.Error("a rotation refused")
	}
	for _, next := range []*protocol.MailBurner{
		{Name: "shop", Predecessor: "heron-0007"},
		{Name: "shop", Predecessor: "heron-0007", Successor: "wren-0101", Rotated: 10, Ends: 20},
		{Name: "shop", Predecessor: "heron-0007", Successor: "kite-0042", Rotated: 10, Ends: 30},
		{Name: "mail", Predecessor: "heron-0007", Successor: "kite-0042", Rotated: 10, Ends: 20},
		{Name: "shop", Successor: "kite-0042", Rotated: 10, Ends: 20},
	} {
		if mailBurnerRotationChangeAllowed(rotated, next) {
			t.Errorf("a rotation changed to %+v", next)
		}
	}
	if got := mailBurnerAddressAt("shop@otter-4821.acme.root.example", "otter-4821", "kite-0042"); got != "shop@kite-0042.acme.root.example" {
		t.Errorf("the address at the current label %q", got)
	}
	categories := mailBurnerCategories([]*MailBurnerInfo{
		{Label: "heron-0007", Successor: "otter-4821"}, {Label: "otter-4821", Successor: "kite-0042"}, {Label: "kite-0042"},
		{Label: "wren-0101", Successor: "lark-0202"}, {Label: "lark-0202", Successor: "wren-0101"},
	})
	if categories["heron-0007"] != "kite-0042" || categories["otter-4821"] != "kite-0042" || categories["kite-0042"] != "kite-0042" ||
		categories["wren-0101"] != "wren-0101" || categories["lark-0202"] != "lark-0202" {
		t.Errorf("categories %v", categories)
	}
}
