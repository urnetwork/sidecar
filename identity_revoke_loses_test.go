//go:build !ios_extension && !sidecar_http && !js

// A removal that would leave files unreadable says so before it is signed, and isn't signed by anybody who wasn't shown it
// (identity_revoke_loses.go; decision 1439). All ids and times are synthetic.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Lands a merge entry of the device's that names a repo of each kind, and answers its position and time.
func (self *revokeTestWorld) bringIn(sidecarId Id, kinds ...protocol.RepoKind) (uint64, time.Time) {
	merge := ConfigHostedMerge{SidecarId: sidecarId, MigrationId: NewId(), At: self.n + 1}
	self.authority.edit(func() {
		for _, kind := range kinds {
			repoId := NewId()
			merge.Repos = append(merge.Repos, ConfigHostedMergeRepo{RepoId: repoId})
			if kind != protocol.RepoKind_REPO_KIND_UNSPECIFIED {
				self.authority.repoKinds[repoId] = kind
			}
		}
		self.authority.merges = append(self.authority.merges, merge)
	})
	entry := self.apply(nil)
	return entry.Pin.GetVersion(), time.UnixMilli(entry.TimeMs)
}

func (self *revokeTestWorld) mustPreview(t *testing.T, sidecarId Id, lostAt time.Time, sinceN uint64) *DeviceRevokePlan {
	t.Helper()
	plan, err := self.sidecar.PreviewDeviceRevoke(t.Context(), sidecarId, DeviceRevokeCompromise, lostAt, sinceN)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func requirePostedTypes(t *testing.T, posts []*bridge.Signed, want ...bridge.SignedType) {
	t.Helper()
	got := []bridge.SignedType{}
	for _, post := range posts {
		got = append(got, bridge.SignedType(post.GetType()))
	}
	if len(got) != len(want) {
		t.Fatalf("posted %v, not %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("posted %v, not %v", got, want)
		}
	}
}

// The day before the move, its very position and the day after: only a removal that reaches the entry loses what it brought.
// What is deleted since isn't counted, nor what another device brought.
func TestDeviceRevokeNamesTheFilesItLoses(t *testing.T) {
	world := newRevokeTestWorld(t)
	general, vault := protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT
	otherDevice := NewId()
	world.admit(otherDevice, world.memberId, 8)
	world.bringIn(otherDevice, general, vault)
	before := world.apply(nil)
	at, movedAt := world.bringIn(world.otherId, general, general, vault, protocol.RepoKind_REPO_KIND_AGENT, protocol.RepoKind_REPO_KIND_UNSPECIFIED)
	after := world.apply(nil)
	world.apply(nil)

	keeps := movedAt.Add(time.Millisecond)
	digests := map[[32]byte]bool{}
	for name, c := range map[string]struct {
		lostAt time.Time
		sinceN uint64
		since  uint64
	}{
		"the entry before":     {lostAt: time.UnixMilli(before.TimeMs), since: before.Pin.GetVersion()},
		"the same moment":      {lostAt: movedAt, since: at},
		"moved to its entry":   {lostAt: world.clock.Now(), sinceN: at, since: at},
		"a position by itself": {sinceN: at - 1, since: at - 1},
	} {
		plan := world.mustPreview(t, world.otherId, c.lostAt, c.sinceN)
		loses := plan.Loses
		if plan.SinceN != c.since || loses == nil || loses.Projects != 2 || loses.Vaults != 1 || loses.Others != 1 {
			t.Fatalf("%s: from %d loses %+v", name, plan.SinceN, loses)
		}
		if loses.KeepsFromN != at+1 || !loses.KeepsFrom.Equal(keeps) {
			t.Fatalf("%s: keeps all from %d, %s", name, loses.KeepsFromN, loses.KeepsFrom)
		}
		digests[loses.Digest] = true
	}
	if len(digests) != 2 {
		t.Fatalf("%d digests for two positions", len(digests))
	}
	for name, lostAt := range map[string]time.Time{"the first time that keeps all": keeps, "the entry after": time.UnixMilli(after.TimeMs)} {
		if plan := world.mustPreview(t, world.otherId, lostAt, 0); plan.Loses != nil || plan.SinceN != after.Pin.GetVersion() {
			t.Fatalf("%s: from %d loses %+v", name, plan.SinceN, plan.Loses)
		}
	}
	if plan, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeLost, time.Time{}, 0); err != nil || plan.Loses != nil {
		t.Fatalf("an ordinary removal: %+v, %v", plan, err)
	}
	devices, err := world.sidecar.Devices()
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range devices {
		if device.SidecarId == world.otherId && !device.KeepsFilesFrom.Equal(keeps) || device.This && !device.KeepsFilesFrom.IsZero() {
			t.Fatalf("device %s keeps its files from %s", device.SidecarId, device.KeepsFilesFrom)
		}
	}

	// what a removal that stands took isn't lost again
	world.editRow(world.otherId, func(row *bridge.SidecarRow) {
		row.RevokedAt, row.Cascades = world.n, []*bridge.CascadeSpanRow{{From: at, Until: world.n}}
	})
	if plan := world.mustPreview(t, world.otherId, time.Time{}, at-1); plan.Loses != nil {
		t.Fatalf("lost twice: %+v", plan.Loses)
	}
}

// Nobody signs it who wasn't shown what it loses: an app that knows nothing of it is refused with the reason, and nothing
// goes out.
func TestDeviceRevokeThatLosesFilesNeedsItsOwnDigest(t *testing.T) {
	world := newRevokeTestWorld(t)
	at, _ := world.bringIn(world.otherId, protocol.RepoKind_REPO_KIND_GENERAL)
	world.apply(nil)
	plan := world.mustPreview(t, world.otherId, time.Time{}, at)
	refused := func(name string, code string, err error) {
		t.Helper()
		var refusal *DeviceRevokeError
		if !errors.As(err, &refusal) || refusal.Code != code || code == DeviceRevokeCodeLosesFiles && refusal.Position != at+1 {
			t.Fatalf("%s: %v", name, err)
		}
		if posts := world.posted(t); len(posts) != 0 {
			t.Fatalf("%s: %d statements went out", name, len(posts))
		}
	}
	_, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	refused("an app that doesn't know of it", DeviceRevokeCodeLosesFiles, err)
	_, err = world.sidecar.RevokeDeviceKeeping(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
	refused("the same, keeping the notes", DeviceRevokeCodeLosesFiles, err)
	another := bytes.Repeat([]byte{7}, 32)
	_, err = world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{Loses: another}, SidecarActConfirmed, nil)
	refused("shown something else", DeviceRevokeCodeLosesFiles, err)
	keeping := world.mustPreview(t, world.otherId, time.Time{}, at+1)
	_, err = world.sidecar.RevokeDeviceChosen(t.Context(), keeping.PlanId, &DeviceRevokeChoice{Loses: plan.Loses.Digest[:]}, SidecarActConfirmed, nil)
	refused("a plan that loses nothing", DeviceRevokeCodeStale, err)

	if _, err := world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{Loses: plan.Loses.Digest[:]}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posts := world.posted(t)
	requirePostedTypes(t, posts, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	revoke := &bridge.SidecarRevoke{}
	postedBody(t, posts[0], revoke)
	if revoke.GetSinceN() != at {
		t.Fatalf("signed from %d", revoke.GetSinceN())
	}
}

// In a browser the page's word is no proof that anybody was shown it: the passkey is asked for where the log wants none, and
// its sheet names the device and counts what is lost as the log has it, whatever the page showed. Nothing is signed without.
func TestDeviceRevokeThatLosesFilesAsksInABrowser(t *testing.T) {
	world := newRevokeTestWorld(t)
	general, vault := protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT
	at, movedAt := world.bringIn(world.otherId, general, general, vault, protocol.RepoKind_REPO_KIND_AGENT)
	world.apply(nil)
	if plan := world.mustPreview(t, world.otherId, time.Time{}, at); plan.Presence {
		t.Fatal("an app that asked the person itself asks for a key that the log doesn't want")
	}
	world.sidecar.SetHarnessSavePresence(func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck { return nil })
	if plan := world.mustPreview(t, world.otherId, time.Time{}, at+1); plan.Presence || plan.Loses != nil {
		t.Fatalf("a removal that loses nothing: %+v", plan)
	}
	plan := world.mustPreview(t, world.otherId, time.Time{}, at)
	if !plan.Presence {
		t.Fatal("the plan asks for no passkey")
	}
	said := [][]string{}
	refuses := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		said = append(said, testFactTexts(world.sidecar.presenceSigns.factsOf(message)))
		return nil, errors.New("the person refused")
	}
	for name, check := range map[string]SidecarPresenceCheck{"nobody to ask": nil, "the person's no": refuses} {
		_, err := world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{Loses: plan.Loses.Digest[:]}, SidecarActConfirmed, check)
		if revokeCode(err) != DeviceRevokeCodeCancelled || len(world.posted(t)) != 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	undone := func(at time.Time) []string {
		return []string{"act: device_revoked", "device: " + world.otherId.String(), "details: undone", "undone_from: " + strconv.FormatInt(at.UnixMilli(), 10)}
	}
	want := append(undone(movedAt), "files_lost: files_lost", "lost_projects: 2", "lost_vaults: 1", "lost_others: 1")
	if len(said) != 1 || !slices.Equal(said[0], want) {
		t.Fatalf("the sheet said %q, not %q", said, want)
	}
	// one that may have been used says from when nothing of it counts, where no file goes with it either. A lost one doesn't
	laterAt, _ := world.authority.EntryTime(at + 1)
	for reason, want := range map[bridge.SidecarRevokeReason][]string{
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE: undone(laterAt),
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST:       undone(laterAt)[:2],
	} {
		body, err := proto.Marshal(&bridge.SidecarRevoke{SidecarId: world.otherId.Bytes(), Reason: reason, SinceN: at + 1})
		if err != nil {
			t.Fatal(err)
		}
		facts := testFactTexts(world.sidecar.signedActFacts([]*sidecarActStatement{{signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE, purpose: bridge.SignedPurposeAuthority, body: body}}))
		if !slices.Equal(facts, want) {
			t.Fatalf("%s: the sheet says %q, not %q", reason, facts, want)
		}
	}

	// one that another admin has to sign too can't be said without the network's policy, so nobody is asked
	world.authority.edit(func() { world.authority.signatures[world.otherId] = 2 })
	plan = world.mustPreview(t, world.otherId, time.Time{}, at)
	_, err := world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{Loses: plan.Loses.Digest[:]}, SidecarActConfirmed, refuses)
	if revokeCode(err) != DeviceRevokeCodeCancelled || len(said) != 1 || len(world.posted(t)) != 0 {
		t.Fatalf("a removal that can't be said: %v, asked %d times", err, len(said))
	}
}

// A plan shown before the entry landed is stale after it, so the person sees what the removal loses now.
func TestDeviceRevokePlanFromBeforeTheMoveIsStale(t *testing.T) {
	world := newRevokeTestWorld(t)
	since := world.apply(nil).Pin.GetVersion()
	plan := world.mustPreview(t, world.otherId, time.Time{}, since)
	if plan.Loses != nil {
		t.Fatalf("lost before the move: %+v", plan.Loses)
	}
	world.bringIn(world.otherId, protocol.RepoKind_REPO_KIND_VAULT)
	if _, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil); revokeCode(err) != DeviceRevokeCodeStale {
		t.Fatalf("the plan from before: %v", err)
	}
	if posts := world.posted(t); len(posts) != 0 {
		t.Fatalf("%d statements went out", len(posts))
	}
	if now := world.mustPreview(t, world.otherId, time.Time{}, since); now.Loses == nil || now.Loses.Vaults != 1 || now.PlanId == plan.PlanId {
		t.Fatalf("the plan now: %+v", now.Loses)
	}
}

// A device lost after its move, with the move's entry the newest of all: the removal starts after it. The device is held back
// first, whose entry is the one the revocation starts from.
func TestDeviceRevokeAfterAMoveThatIsTheNewestEntryKeepsItsFiles(t *testing.T) {
	for name, admins := range map[string]int{"one signature": 1, "with another admin": 2} {
		func() {
			t.Log(name)
			world := newRevokeTestWorld(t)
			at, movedAt := world.bringIn(world.otherId, protocol.RepoKind_REPO_KIND_GENERAL)
			world.clock.advance(24 * time.Hour)
			world.authority.edit(func() { world.authority.signatures[world.otherId] = admins })
			plan := world.mustPreview(t, world.otherId, movedAt.Add(time.Hour), 0)
			if plan.SinceN != at+1 || plan.Loses != nil || !plan.SinceTime.Equal(movedAt.Add(time.Millisecond)) {
				t.Fatalf("from %d, %s, loses %+v", plan.SinceN, plan.SinceTime, plan.Loses)
			}
			if reaching := world.mustPreview(t, world.otherId, movedAt, 0); reaching.SinceN != at || reaching.Loses == nil {
				t.Fatalf("lost at the move: from %d loses %+v", reaching.SinceN, reaching.Loses)
			}
			if _, err := world.sidecar.PreviewDeviceRevoke(t.Context(), world.otherId, DeviceRevokeCompromise, time.Time{}, at+2); revokeCode(err) != DeviceRevokeCodeSince {
				t.Fatalf("two positions past the newest entry: %v", err)
			}
			revocation, err := world.sidecar.RevokeDevicePlan(t.Context(), plan.PlanId, nil, SidecarActConfirmed, nil)
			if err != nil {
				t.Fatal(err)
			}
			posts := world.posted(t)
			revoke := &bridge.SidecarRevoke{}
			if admins == 1 {
				requirePostedTypes(t, posts, bridge.SignedType_SIGNED_SUSPEND, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
				postedBody(t, posts[1], revoke)
			} else {
				requirePostedTypes(t, posts, bridge.SignedType_SIGNED_SUSPEND, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL)
				proposal := &protocol.AuthorityProposal{}
				postedBody(t, posts[1], proposal)
				if err := proto.Unmarshal(proposal.GetStatement(), revoke); err != nil {
					t.Fatal(err)
				}
				want := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, posts[1].GetBody())
				if revocation.Entry != nil || len(revocation.ProposalId) == 0 || !bytes.Equal(revocation.ProposalId, want[:]) {
					t.Fatalf("the proposal's id: %x", revocation.ProposalId)
				}
			}
			suspend := &bridge.Suspend{}
			postedBody(t, posts[0], suspend)
			if !bytes.Equal(suspend.GetSubject(), world.otherId.Bytes()) || revoke.GetSinceN() != at+1 {
				t.Fatalf("held back %x, revoked from %d", suspend.GetSubject(), revoke.GetSinceN())
			}
		}()
	}
}

// The answer to an alarm starts at the alarm, though the device brought its storage in later: what it did before the move
// goes too, and signing a merge shields nothing of it. The plan names what that loses, one press alone signs nothing, and
// the plan itself decides the alarm.
func TestAlarmRevokeAnswerStartsAtTheAlarmThoughFilesAreLost(t *testing.T) {
	world := newRevokeTestWorld(t)
	byAdmin, hiddenId := NewId(), NewId()
	world.admit(byAdmin, world.memberId, world.n+1)
	world.editRow(byAdmin, func(row *bridge.SidecarRow) { row.IdentityKeySha256 = testSigningKeyHash(bytes.Repeat([]byte{7}, 32)) })
	world.authority.edit(func() { world.authority.sidecars[byAdmin].IdentityKey = bytes.Repeat([]byte{7}, 32) })
	alarmed := world.apply(func(entry *SidecarAuthorityEntry) {
		entry.Effects = []*SidecarAuthorityEffect{alarmTestAdmit(t, byAdmin, world.memberId, alarmTestSigner(NewId()))}
	}).Pin.GetVersion()
	between := world.apply(nil).Pin.GetVersion()
	world.authority.edit(func() {
		world.authority.cascades[revokeTestCascadeKey{targetId: byAdmin, sinceN: alarmed}] = []DeviceRevokeItem{
			{Effect: DeviceRevokeEffectPark, Kind: DeviceRevokeKindDevice, Id: hiddenId.Bytes(), Position: between},
		}
	})
	world.bringIn(byAdmin, protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_VAULT)
	alarm := func() *SidecarApprovalItem {
		t.Helper()
		items, err := world.sidecar.PendingApprovals()
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.Kind == SidecarApprovalAdmissionAlarm && item.SidecarId != nil && *item.SidecarId == byAdmin {
				return item
			}
		}
		return nil
	}
	item := alarm()
	if item == nil {
		t.Fatal("no admission alarm")
	}
	err := world.sidecar.DecideApproval(t.Context(), item.ApprovalId, SidecarDecisionRevoke, SidecarActConfirmed, nil)
	if revokeCode(err) != DeviceRevokeCodeLosesFiles || len(world.posted(t)) != 0 || alarm() == nil {
		t.Fatalf("one press: %v, %d statements", err, len(world.posted(t)))
	}
	plan, err := world.sidecar.PreviewApprovalRevoke(t.Context(), item.ApprovalId)
	if err != nil || plan.SinceN != alarmed || plan.Loses == nil || plan.Loses.Projects != 1 || plan.Loses.Vaults != 1 {
		t.Fatalf("the alarm's plan: %+v, %v", plan, err)
	}
	if len(plan.Items) == 0 || !bytes.Equal(plan.Items[0].Id, hiddenId.Bytes()) {
		t.Fatalf("the device let in between goes unsaid: %+v", plan.Items)
	}
	if _, err := world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{}, SidecarActConfirmed, nil); revokeCode(err) != DeviceRevokeCodeLosesFiles || alarm() == nil {
		t.Fatalf("the plan without its digest: %v", err)
	}
	if _, err := world.sidecar.RevokeDeviceChosen(t.Context(), plan.PlanId, &DeviceRevokeChoice{Loses: plan.Loses.Digest[:]}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posts := world.posted(t)
	requirePostedTypes(t, posts, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	revoke := &bridge.SidecarRevoke{}
	postedBody(t, posts[0], revoke)
	if revoke.GetSinceN() != alarmed || alarm() != nil {
		t.Fatalf("revoked from %d, the alarm still open: %v", revoke.GetSinceN(), alarm() != nil)
	}
}

// In the log a foreign device's merge changes nothing of its removal: whoever it let in before is held back as without one.
func TestDeviceRevokeFromItsAdmissionHoldsBackWhomItLetInBeforeItsMove(t *testing.T) {
	for _, merges := range []bool{true, false} {
		net := newTestConfigNet(t)
		foreign := net.device("foreign", net.ownerMemberId)
		since := net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(foreign, nil, false, 0, 0)).Pin.GetVersion()
		hidden := net.device("hidden", net.ownerMemberId)
		net.admitDevice(foreign, hidden, 0)
		if merges {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedIndexerSet(foreign, false))
			net.mustPost(foreign, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedMergeSet(foreign, "foreign"))
		}
		if net.log.State().Parked(hidden.sidecarId) {
			t.Fatal("held back before the removal")
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(foreign, since))
		if state := net.log.State(); !state.Parked(hidden.sidecarId) {
			t.Errorf("merged %v: the device it let in stands", merges)
		}
	}
}

// The log itself: a removal from the entry that held the device back leaves the merge entry's word standing, and one from the
// merge entry on takes it.
func TestDeviceRevokeFromItsSuspensionLeavesTheMoveStanding(t *testing.T) {
	for _, keeps := range []bool{true, false} {
		net := newTestConfigNet(t)
		laptop := net.designated("laptop")
		repoId := testConfigId("a repo")
		digest := testSigningKeyHash([]byte("a digest"))
		entry := net.hostedMergeSet(laptop, "laptop")
		entry.Merge.Repos = []*protocol.HostedMergeRepo{{RepoId: repoId.Bytes(), RefsSha256: digest, GroupFormSha256: digest}}
		at := net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, entry).Pin.GetVersion()
		since := at
		if keeps {
			since = net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
				Header: net.header(), Subject: laptop.sidecarId.Bytes(), SuspendId: testConfigId("held back").Bytes(),
			}).Pin.GetVersion()
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(laptop, since))
		state := net.log.State()
		merges := state.HostedStoreMerges()
		if len(merges) != 1 || merges[0].At != at || keeps && since != at+1 {
			t.Fatalf("the merge entries: %+v, removed from %d", merges, since)
		}
		_, err := hostedMergeBrought(state, merges[0], repoId, laptop.sidecarId, merges[0].MigrationId)
		if (err == nil) != keeps {
			t.Fatalf("removed from %d, moved at %d: %v", since, at, err)
		}
	}
}
