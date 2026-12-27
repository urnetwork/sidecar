package gkmschedule

// Team scale on gkmservice (KEYS-M6-03; R-KEYS-11, D-KEYS-2, D-KEYS-23, R-CTX-12; owner decisions 144, 182): the
// team directory's group, kind directory, with gkm's group client against gkmservice's engine, each schedule one
// builder a T2 test and server's T3 test run.
//
//   - FsKeysScheduleDirectoryMemberRemoval: FS-87's key legs and the key part of S4b, F9's member form. A
//     MemberRevoke drops every device of a member at one position. The revocation's signer rotates once for all of
//     them, cause REMOVE, by a ReaderWrap to every remaining holder; no device of the removed member is wrapped to,
//     and each, keeping every ReaderKey it signed, opens nothing of that generation or of the next one however much of
//     the store it reads.
//   - FsKeysScheduleDirectoryMemberAdd: the key part of S3b, F3's member form. A MemberAdmit's devices come in at
//     one position, signed by one device: that device is the granting device and writes each one's first wrap of the
//     generation that stands at once, where every other writer waits; a device of a member the directory's readers do
//     not hold gets none.
//   - FsKeysScheduleTeamHolders: §22.7's Team scale row at settings' admissions, 5,000 at full scale: past a Team of
//     1,000 no holder is any less one. Every member device and agent reads the directory by its ReaderWrap at once; one
//     that signed an admission writes the new device's first wrap; one that signed a revocation rotates, by wraps to
//     every other holder, and the revoked device reaches nothing of it; nothing else shrinks, so the next writer rotates
//     nothing; and a later rotation wraps to every holder again.
//
// A device of the bulk holds a row and a ReaderKey and runs no flow: what a Team's other admissions are to the
// devices a schedule drives. The rank is set by each row's live_since, which a schedule numbers.
//
// Not here: the scenario registry's S3b and S4b rows (sidecartest/scenario.go), which TEAM-M6-12 composes with its
// own MemberAdmit and MemberRevoke statements; §16's directory legs of FS-87, its plan's.

import (
	"fmt"
	"net/http"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// How many admissions a Team-scale schedule holds.
type FsKeysTeamSettings struct {
	// The live member devices reading the directory, five of them driven by the schedule.
	MemberDeviceCount int
	// The tagged agents reading it.
	AgentCount int
}

// Full scale: §20.4's 5,000 Team admissions.
func DefaultFsKeysTeamSettings() *FsKeysTeamSettings {
	return &FsKeysTeamSettings{MemberDeviceCount: 4900, AgentCount: 100}
}

// Reduced scale, which every test run takes: just past a Team of 1,000 devices.
func ReducedFsKeysTeamSettings() *FsKeysTeamSettings {
	return &FsKeysTeamSettings{MemberDeviceCount: 1003, AgentCount: 2}
}

// Every device named holds the generation's key now, fetched from gkm at the newest state.
func (self *FsKeysWorld) holdGeneration(generation uint64, devices ...*FsKeysDevice) {
	self.t.Helper()
	for _, device := range devices {
		if device.Offline {
			// a device of the bulk takes the newest state for this read alone
			device.Take(self.Log.Tip())
		}
		if err := self.holdsGeneration(device, generation); err != nil {
			self.t.Fatalf("%s does not hold generation %d: %v", device.Label, generation, err)
		}
	}
}

// FS-87's key legs, and S4b's: see the file header.
func FsKeysScheduleDirectoryMemberRemoval(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_DIRECTORY)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	w := world.AddMember("w", false)
	g := world.AddAgent("g")
	leaving := world.NewMember()
	x := world.AddMemberOf(leaving, "x")
	y := world.AddMemberOf(leaving, "y")
	z := world.AddMemberOf(leaving, "z")
	// every sidecar of the team but a read_only one writes the directory
	world.Grant(true, a, b, w, g, x, y, z)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.holdGeneration(1, a, b, w, g, x, y, z)

	// the MemberRevoke, which a signed: every device of the member at one position
	world.RevokeMember(leaving)
	for _, device := range []*FsKeysDevice{x, y, z} {
		world.VoidTokens(device)
	}
	view := world.Advance()
	world.Again("the signer's pending run", func() error { return a.Client.RunPending(world.Ctx, world.RepoId) })
	if count := world.GenerationCount(); count != 2 {
		t.Fatalf("%d generations after the MemberRevoke", count)
	}
	generation2 := world.Generation(2)
	if sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove || generation2.SignerId != a.SidecarId() {
		t.Errorf("generation 2: cause %d, signed by %s", generation2.Rotate.GetCause(), generation2.SignerId)
	}
	if !sidecar.GkmGatePasses(view, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("the gate does not reopen at the REMOVE generation")
	}
	recipients := world.WrapRecipients(2)
	for _, device := range []*FsKeysDevice{b, w, g} {
		if !recipients[device.SidecarId()] {
			t.Errorf("no ReaderWrap of generation 2 to %s", device.Label)
		}
	}
	for _, device := range []*FsKeysDevice{x, y, z} {
		if recipients[device.SidecarId()] {
			t.Errorf("a ReaderWrap of generation 2 to %s, a device of the removed member", device.Label)
		}
	}
	world.holdGeneration(2, a, b, w, g)

	// a later generation, with the removed member's devices long gone from the state
	if _, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil {
		t.Fatalf("a later rotation: %v", err)
	}
	if count := world.GenerationCount(); count != 3 {
		t.Fatalf("%d generations after the later rotation", count)
	}
	recipients = world.WrapRecipients(3)
	for _, device := range []*FsKeysDevice{x, y, z} {
		if recipients[device.SidecarId()] {
			t.Errorf("a ReaderWrap of generation 3 to %s", device.Label)
		}
		// keeping every ReaderKey it signed, it opens nothing past the generation it held
		if reached := world.RemovedReach(device); reached != 1 {
			t.Errorf("%s reaches generation %d", device.Label, reached)
		}
		if status := world.RawStatus(device, http.MethodGet, world.groupPath("gen"), nil, world.repoScope("r")); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("gkm answers %s's read of the generations with %d", device.Label, status)
		}
	}
	world.holdGeneration(3, a, b, w, g)
}

// S3b's key part: see the file header.
func FsKeysScheduleDirectoryMemberAdd(t FsKeysT, newWorld FsKeysNewWorld) {
	world := newWorld(protocol.RepoKind_REPO_KIND_DIRECTORY)
	a := world.AddMember("a", false)
	b := world.AddMember("b", false)
	world.Grant(true, a, b)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	world.holdGeneration(1, b)

	// the MemberAdmit, which b signed: two devices of the member; and a device of a member the directory's readers do
	// not hold
	joining := world.NewMember()
	p := world.AddMemberOf(joining, "p")
	q := world.AddMemberOf(joining, "q")
	outsider := world.AddMemberOf(world.NewMember(), "o")
	for _, device := range []*FsKeysDevice{p, q, outsider} {
		device.row.AdmissionSigners = [][]byte{b.SidecarId().Bytes()}
	}
	world.Grant(true, p, q)
	world.Advance()
	// the outsider's ReaderKey stands at gkm too, so only the reader list keeps a wrap from it
	outsider.PublishReaderKey()
	world.Publish()

	// b signed the admission: it is the granting device and acts at once, where a waits
	if pending, granting, err := b.Client.KeyDeliveryPending(world.Ctx, world.RepoId); err != nil || !pending || !granting || b.Client.PendingCommitWait(granting) != 0 {
		t.Fatalf("the admission's signer is not the granting device: %v", err)
	}
	if pending, granting, err := a.Client.KeyDeliveryPending(world.Ctx, world.RepoId); err != nil || !pending || granting || a.Client.PendingCommitWait(granting) <= 0 {
		t.Fatalf("a writer that signed nothing does not wait: %v", err)
	}
	// the first wrap named for one device reaches that device alone, and the signer's pending work the other
	if err := b.Client.DeliverFirstWrap(world.Ctx, world.RepoId, p.SidecarId()); err != nil {
		t.Fatalf("the signer's first wrap: %v", err)
	}
	if recipients := world.WrapRecipients(1); !recipients[p.SidecarId()] || recipients[q.SidecarId()] {
		t.Errorf("the first wrap to p: gkm holds one to p %v, to q %v", recipients[p.SidecarId()], recipients[q.SidecarId()])
	}
	world.DeliverPending(b)
	for _, device := range []*FsKeysDevice{p, q} {
		if deliveries := world.Deliveries(1, device); len(deliveries) != 1 {
			t.Errorf("gkm holds %d deliveries of generation 1 to %s", len(deliveries), device.Label)
		}
	}
	world.holdGeneration(1, a, b, p, q)
	if count := world.GenerationCount(); count != 1 {
		t.Errorf("a MemberAdmit rotated: %d generations", count)
	}
	// the signer's own pending work is done, and nobody waits to do it again
	if pending, _, err := b.Client.KeyDeliveryPending(world.Ctx, world.RepoId); err != nil || pending {
		t.Errorf("the signer still finds work pending: %v", err)
	}
	// wraps only for readers
	if recipients := world.WrapRecipients(1); recipients[outsider.SidecarId()] {
		t.Errorf("a ReaderWrap to a device that does not read the directory")
	}
	// the signer's own check wraps to no device its state does not show reading, whatever the flow answers
	b.Client.DeliverFirstWrap(world.Ctx, world.RepoId, outsider.SidecarId())
	if recipients := world.WrapRecipients(1); recipients[outsider.SidecarId()] {
		t.Errorf("gkm holds a ReaderWrap to a device that does not read the directory")
	}
	if _, err := outsider.Client.CurrentRepoKey(world.Ctx, world.RepoId); err == nil {
		t.Errorf("a device that does not read the directory holds its key")
	}
}

// §22.7's Team scale row at settings' scale: see the file header.
func FsKeysScheduleTeamHolders(t FsKeysT, newWorld FsKeysNewWorld, settings *FsKeysTeamSettings) {
	if settings.MemberDeviceCount < 6 || settings.AgentCount < 1 {
		t.Fatalf("%d member devices and %d agents hold no bulk beside the schedule's five", settings.MemberDeviceCount, settings.AgentCount)
	}
	world := newWorld(protocol.RepoKind_REPO_KIND_DIRECTORY)
	// the rank: a, b and c first, then the bulk, then w
	rank := uint64(0)
	ranked := func(device *FsKeysDevice) *FsKeysDevice {
		rank += 1
		device.row.LiveSince = rank
		return device
	}
	a := ranked(world.AddMember("a", false))
	b := ranked(world.AddMember("b", false))
	c := ranked(world.AddMember("c", false))
	bulk := []*FsKeysDevice{}
	// w is the last of the first admissions, and v, which w admits, comes later
	for index := range settings.MemberDeviceCount - 5 {
		device := ranked(world.AddMember(fmt.Sprintf("m%d", index), false))
		// it runs no flow, and takes no state
		device.Offline = true
		bulk = append(bulk, device)
	}
	w := ranked(world.AddMember("w", false))
	agents := []*FsKeysDevice{}
	for index := range settings.AgentCount {
		agent := world.AddAgent(fmt.Sprintf("g%d", index))
		agent.Offline = true
		agents = append(agents, agent)
	}
	everyone := append(append([]*FsKeysDevice{a, b, c, w}, bulk...), agents...)
	world.Grant(true, everyone...)
	world.Admin(a)
	world.Advance()
	world.Publish()
	world.Create(a)
	holderCount := len(everyone)

	// every holder reads the directory by its ReaderWrap at once, the last admitted and an agent among them
	recipients := world.WrapRecipients(1)
	if len(recipients) != holderCount-1 {
		t.Errorf("generation 1 holds %d ReaderWraps for %d holders beside its creator", len(recipients), holderCount-1)
	}
	world.holdGeneration(1, b, c, w, bulk[len(bulk)-1], agents[0])

	// a device that signed an admission writes the new device's first wrap
	v := ranked(world.AddMember("v", false))
	v.row.AdmissionSigners = [][]byte{w.SidecarId().Bytes()}
	world.Grant(true, v)
	world.Advance()
	world.Publish()
	if err := w.Client.DeliverFirstWrap(world.Ctx, world.RepoId, v.SidecarId()); err != nil {
		t.Fatalf("the signer's first wrap: %v", err)
	}
	world.holdGeneration(1, v)
	if count := world.GenerationCount(); count != 1 {
		t.Errorf("a signer's first wrap rotated: %d generations", count)
	}
	holderCount += 1

	// a device that signed a revocation rotates, by a wrap to every holder but itself
	world.Revoke(c)
	world.VoidTokens(c)
	revoked := world.Advance()
	holderCount -= 1
	key2, err := w.Client.EnsureWritable(world.Ctx, world.RepoId)
	if err != nil {
		t.Fatalf("the revoker's rotation: %v", err)
	}
	generation2 := world.Generation(2)
	if key2.Generation() != 2 || sidecar.GkmCause(generation2.Rotate.GetCause()) != sidecar.GkmCauseRemove || generation2.SignerId != w.SidecarId() {
		t.Fatalf("the revoker's rotation is generation %d, cause %d", key2.Generation(), generation2.Rotate.GetCause())
	}
	if !sidecar.GkmGatePasses(revoked, world.RepoId, generation2.Rotate.GetAuth(), world.GenerationTime(generation2), world.Clock.Now()) {
		t.Errorf("the gate does not reopen at the revoker's generation")
	}
	recipients = world.WrapRecipients(2)
	if recipients[c.SidecarId()] {
		t.Fatalf("a ReaderWrap of generation 2 to the revoked device")
	}
	if len(recipients) != holderCount-1 {
		t.Errorf("the revoker's generation holds %d ReaderWraps for %d holders beside it", len(recipients), holderCount-1)
	}
	for _, device := range []*FsKeysDevice{a, b, v, bulk[0], agents[0]} {
		if !recipients[device.SidecarId()] {
			t.Errorf("no ReaderWrap of generation 2 to %s", device.Label)
		}
	}
	if reached := world.RemovedReach(c); reached != 1 {
		t.Errorf("the revoked device reaches generation %d", reached)
	}

	// the revocation moves every rank below it, and nothing shrinks by that: the next writer rotates nothing
	if key, err := b.Client.EnsureWritable(world.Ctx, world.RepoId); err != nil || key.Generation() != 2 {
		t.Fatalf("the next writer's write: %v", err)
	}
	if count := world.GenerationCount(); count != 2 {
		t.Errorf("the next writer's write closed the gate: %d generations", count)
	}
	// a later rotation wraps to every holder again
	if _, err := b.Client.RotateRepo(world.Ctx, world.RepoId); err != nil {
		t.Fatalf("a later rotation: %v", err)
	}
	recipients = world.WrapRecipients(3)
	if recipients[b.SidecarId()] || recipients[c.SidecarId()] || !recipients[w.SidecarId()] || len(recipients) != holderCount-1 {
		t.Errorf("generation 3 holds %d ReaderWraps for %d holders beside its signer, to the revoked device %v", len(recipients), holderCount-1, recipients[c.SidecarId()])
	}
	world.holdGeneration(3, a, b, w, v, bulk[len(bulk)-1], agents[len(agents)-1])
	if count := fsKeysAlarmCount(world.Devices...); count != 0 {
		t.Errorf("the Team's flows raised %d alarms", count)
	}
}
