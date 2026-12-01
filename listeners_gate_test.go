//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The gate's order (listeners_gate.go): the acts that open publishing first, the person's acknowledgment then a desktop's
// own confirmation, or on a tagged sidecar the network's acknowledgment; then the person's hide; then the document's
// narrowing; and a device that passes them all publishes.
func TestListenersGateWithholdsInOrder(t *testing.T) {
	now := time.UnixMilli(testConfigStartMs)
	person := &ListenersAck{Stands: true}
	network := &ListenersAck{Network: true, Stands: true}
	cases := []struct {
		name  string
		input *listenersGateInput
		want  protocol.ListenersWithheld
	}{
		{name: "no acknowledgment read", input: &listenersGateInput{publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE},
		{name: "the person's not acknowledged", input: &listenersGateInput{ack: &ListenersAck{}, confirmed: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE},
		{name: "a hidden desktop with no acknowledgment names the missing act", input: &listenersGateInput{ack: &ListenersAck{}, listsSockets: true, hiddenDevice: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE},
		{name: "a desktop not confirmed", input: &listenersGateInput{ack: person, listsSockets: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE},
		{name: "a phone needs no confirmation", input: &listenersGateInput{ack: person, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED},
		{name: "a confirmed desktop", input: &listenersGateInput{ack: person, listsSockets: true, confirmed: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED},
		{name: "a tagged sidecar before the network's acknowledgment", input: &listenersGateInput{ack: &ListenersAck{Network: true}, listsSockets: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK},
		{name: "a tagged sidecar needs no person's confirmation", input: &listenersGateInput{ack: network, listsSockets: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED},
		{name: "a hidden device", input: &listenersGateInput{ack: person, hiddenDevice: true, publishes: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN},
		{name: "a hidden tagged sidecar", input: &listenersGateInput{ack: network, hiddenDevice: true},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN},
		{name: "left out by the listeners block", input: &listenersGateInput{ack: person, publishes: false},
			want: protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK},
	}
	for _, c := range cases {
		c.input.now = now
		if got := listenersGate(c.input); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// A new version's grace (§2.8): an acknowledgment of the previous version publishes until the grace's end and withholds
// from that instant, disclosure on a person's device and network_ack on a tagged one.
func TestListenersGateStopsAtTheGracesEnd(t *testing.T) {
	now := time.UnixMilli(testConfigStartMs)
	graceEnd := now.Add(14 * 24 * time.Hour)
	for _, network := range []bool{false, true} {
		ack := &ListenersAck{Network: network, Stands: true, GraceEnd: graceEnd}
		input := &listenersGateInput{ack: ack, now: graceEnd.Add(-time.Millisecond), confirmed: true, publishes: true}
		if got := listenersGate(input); got != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
			t.Errorf("network %t within the grace: %s", network, got)
		}
		input.now = graceEnd
		want := protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE
		if network {
			want = protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK
		}
		if got := listenersGate(input); got != want {
			t.Errorf("network %t at the grace's end: %s, want %s", network, got, want)
		}
	}
}

// A withheld file carries no entries and is not truncated, so viewers read waiting and why; a file that publishes is
// kept as it is.
func TestListenersWithheldFileCarriesNoEntries(t *testing.T) {
	file := &protocol.ListenersFile{
		V: ListenersFileVersion, Sidecar: testConfigId("withheld").Bytes(), Updated: testConfigStartMs, Truncated: true,
		Entries: []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5432, Bind: "0.0.0.0"}},
	}
	if kept := listenersWithheldFile(file, protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED); kept != file {
		t.Error("a file that publishes changed")
	}
	withheld := listenersWithheldFile(file, protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE)
	if len(withheld.GetEntries()) != 0 || withheld.GetTruncated() || withheld.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE ||
		withheld.GetUpdated() != file.GetUpdated() || string(withheld.GetSidecar()) != string(file.GetSidecar()) {
		t.Errorf("withheld: %v", withheld)
	}
	if _, err := MarshalListenersFile(withheld, DefaultListenersSettings()); err != nil {
		t.Errorf("a withheld file does not write: %v", err)
	}
}

// The confirmation is kept in the sealed store and read back after a restart; before one, and from a file that does not
// read, nothing is confirmed.
func TestListenersConfirmationSurvivesARestart(t *testing.T) {
	store := testListenersLabelsStore(t)
	open := func() (SidecarStore, error) { return store, nil }
	confirmation := &listenersConfirmation{store: open}
	if confirmation.Confirmed() {
		t.Fatal("confirmed before the person's act")
	}
	if err := confirmation.Confirm(time.UnixMilli(testConfigStartMs)); err != nil {
		t.Fatal(err)
	}
	if !confirmation.Confirmed() {
		t.Fatal("not confirmed after the act")
	}
	if restarted := (&listenersConfirmation{store: open}); !restarted.Confirmed() {
		t.Error("the confirmation did not survive a restart")
	}

	writer, err := store.Create(listenersConfirmationName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(`{"version":9,"confirmed_ms":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if unread := (&listenersConfirmation{store: open}); unread.Confirmed() {
		t.Error("a file of another version confirms")
	}
	if none := (&listenersConfirmation{store: func() (SidecarStore, error) { return nil, ErrSidecarStoreLocked }}); none.Confirmed() {
		t.Error("a store that does not open confirms")
	}
}

// Only the person's own confirmed act, with no harness process among the caller's ancestors, confirms, labels or
// unhides (§26.6).
func TestListenersPersonActRefusesEveryOtherOrigin(t *testing.T) {
	if err := listenersCheckPersonAct(SidecarActConfirmed, false); err != nil {
		t.Errorf("the person's act: %v", err)
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, 0} {
		if err := listenersCheckPersonAct(origin, false); !errors.Is(err, ErrListenersActRefused) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	if err := listenersCheckPersonAct(SidecarActConfirmed, true); !errors.Is(err, ErrListenersActRefused) {
		t.Errorf("a harness ancestor: %v", err)
	}
}

// listeners:publish as the gate reads it over CTRUST's check (listenersAckOf): a tagged runner's is the network's, which
// stands only on a statement the verifier takes, so none, a Network admin's and an Owner's whose signature fails stand
// for nothing, and an Owner's stands until its new version's grace ends; a member's device takes the person's own alone,
// an acknowledgment made on the phone covering it, whatever the network's entry says.
func TestListenersAckTakesOnlyAVerifiedOwnersStatement(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	state := newTestNetworkDisclosureState()
	owner := state.add("owner", bridge.MemberRole_MEMBER_ROLE_OWNER, true, false)
	networkAdmin := state.add("network admin", bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, true, false)
	disclosure, err := world.registry.Disclosure(ListenersDisclosureId)
	if err != nil {
		t.Fatal(err)
	}
	version := disclosure.Version()
	entries := []AclComputeDisclosure{}
	network := testNetworkDisclosures(world, state, &entries)
	networkOf := func() (*ComputeNetworkDisclosures, error) { return network, nil }
	checkOf := func(acks *ComputeDisclosureAcks) *ComputeDisclosureCheck {
		check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{Registry: world.registry, Acks: acks, Network: network, Now: world.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		return check
	}
	runner := checkOf(world.acksOf(t, world.config.storeOf(t, world.config.tagged)))

	if ack, err := listenersAckOf(t.Context(), runner, networkOf, false); err != nil || !ack.Network || ack.Stands {
		t.Fatalf("no statement: %+v, %v", ack, err)
	}
	refused := map[string]AclComputeDisclosure{
		"a Network admin's": state.statement(t, networkAdmin, ListenersDisclosureId, version, ComputeDisclosureAckPurpose, nil),
		"an Owner's with a bad signature": state.statement(t, owner, ListenersDisclosureId, version, ComputeDisclosureAckPurpose,
			func(ack *protocol.DisclosureAck, signed *bridge.Signed) {
				if signed != nil {
					signed.Signature[0] ^= 0x01
				}
			}),
	}
	for name, entry := range refused {
		entries = []AclComputeDisclosure{entry}
		if ack, err := listenersAckOf(t.Context(), runner, networkOf, false); err != nil || !ack.Network || ack.Stands {
			t.Errorf("%s: %+v, %v", name, ack, err)
		}
	}
	entries = []AclComputeDisclosure{state.statement(t, owner, ListenersDisclosureId, version, ComputeDisclosureAckPurpose, nil)}
	if ack, err := listenersAckOf(t.Context(), runner, networkOf, false); err != nil || !ack.Network || !ack.Stands || !ack.GraceEnd.IsZero() {
		t.Fatalf("an Owner's: %+v, %v", ack, err)
	}

	// the member's phone: the person's alone, though the Owner's entry stands for the network
	phone := checkOf(world.acks)
	if ack, err := listenersAckOf(t.Context(), phone, networkOf, false); err != nil || ack.Network || ack.Stands {
		t.Fatalf("the phone before the person's act: %+v, %v", ack, err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(ListenersDisclosureId, version)); err != nil {
		t.Fatal(err)
	}
	if ack, err := listenersAckOf(t.Context(), phone, networkOf, false); err != nil || ack.Network || !ack.Stands {
		t.Fatalf("the phone after the person's act: %+v, %v", ack, err)
	}

	// a new version: both stand through its grace, which ends them
	since := world.clock.Now().Add(-time.Hour)
	testDisclosureSetVersion(world.source.policy, ListenersDisclosureId, version+1, since, 14)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	graceEnd := since.Add(14 * 24 * time.Hour)
	for name, check := range map[string]*ComputeDisclosureCheck{"the runner": runner, "the phone": phone} {
		if ack, err := listenersAckOf(t.Context(), check, networkOf, false); err != nil || !ack.Stands || !ack.GraceEnd.Equal(graceEnd) {
			t.Errorf("%s in the grace: %+v, %v", name, ack, err)
		}
	}
	world.clock.Advance(graceEnd.Sub(world.clock.Now()))
	for name, check := range map[string]*ComputeDisclosureCheck{"the runner": runner, "the phone": phone} {
		if ack, err := listenersAckOf(t.Context(), check, networkOf, false); err != nil || ack.Stands {
			t.Errorf("%s past the grace: %+v, %v", name, ack, err)
		}
	}
}

// The network's acknowledgment as a bridge compile takes it, the host's own and a viewer's of each host: none where the
// network's entry is absent or stands for nothing, present where it stands, and held to its grace's end where it stands
// only by a new version's grace.
func TestListenersNetworkAckOfTheNetworksEntry(t *testing.T) {
	graceEnd := time.UnixMilli(1_700_000_000_000)
	cases := []struct {
		name  string
		entry *ComputeNetworkDisclosure
		want  *BridgeListenersNetworkAck
	}{
		{name: "none", entry: nil},
		{name: "refused", entry: &ComputeNetworkDisclosure{Id: ListenersDisclosureId, Refusal: "signature"}},
		{name: "taken, not standing", entry: &ComputeNetworkDisclosure{Id: ListenersDisclosureId, Taken: true}},
		{name: "standing", entry: &ComputeNetworkDisclosure{Id: ListenersDisclosureId, Taken: true, Stands: true},
			want: &BridgeListenersNetworkAck{}},
		{name: "in a grace", entry: &ComputeNetworkDisclosure{Id: ListenersDisclosureId, Taken: true, Stands: true, InGrace: true,
			GraceEndMs: graceEnd.UnixMilli()}, want: &BridgeListenersNetworkAck{Until: graceEnd}},
	}
	for _, c := range cases {
		got := listenersNetworkAckOf(c.entry)
		switch {
		case c.want == nil && got != nil:
			t.Errorf("%s: %+v, want none", c.name, got)
		case c.want != nil && (got == nil || !got.Until.Equal(c.want.Until)):
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}
