//go:build !ios_extension && !sidecar_http

// The publisher's gate (DESIGN-COMPUTE §26.6; R-LSTN-4, D-LSTN-4, IC-21, CF-20, R-CCTX-27; Q-LSTN-1, Q-LSTN-9,
// Q-LSTN-10; LSTN-M13-10): whether this device's list goes out, and where it does not, the reason its file carries in
// place of its entries, so every viewer reads waiting and why. The first of these that holds:
//
//	disclosure   a device the person's acknowledgments cover, an untagged member device, until the person's
//	             acknowledgment of listeners:publish stands at the text's current version, or at the previous one
//	             within the new version's grace (CTRUST's check, ComputeDisclosureCheck); at the grace's end it stands
//	             no more, so the publisher withholds at that instant (ListenersAck.GraceEnd)
//	device       such a device that lists its sockets, a desktop's ur daemon or desktop app (§26.4), until the person has
//	             confirmed this device's own first list on it (ListenersComponent.Confirm), once a network: the
//	             person's act alone, kept in this device's sealed store, so an acknowledgment made on a phone starts no
//	             desktop publishing a list its person has not seen there
//	network_ack  a tagged or cloud sidecar, which reads no vault, until the network's acknowledgment stands: an Owner's
//	             or Admin's signed disclosure-ack in the compute block, which CTRUST's verifier takes only from an
//	             approval-capable device of the AdminSet's Owner or Admin when it signed (ComputeNetworkDisclosures,
//	             Q-LSTN-9); a Network admin's, or one that does not verify, stands for nothing
//	hidden       a device its person hid (ListenersLabelSet.HidesDevice)
//	network      a device the document's listeners block leaves out (AclState.ListenersPublish), and one whose verified
//	             state, or whose document's compiled policy, does not read here, the closed direction
//
// The acts that open publishing come first, then what the person and the network narrow, so a viewer's waiting names
// the act still missing. Whose acknowledgment covers a device is CTRUST's word (ComputeDisclosureVerdict.Scope); where
// that does not read, the device's own row says, a tagged row being the network's, and nothing stands. With no
// acknowledgments wired at all a device withholds disclosure, a tagged one network_ack.
//
// Nothing publishes before these acts (Q-LSTN-1), and a new entry needs none of its own once they stand (Q-LSTN-10):
// the person sees it with its program's name and hides what should stay theirs. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The disclosure listeners publish under (§2.8, §26.6).
const ListenersDisclosureId = "listeners:publish"

// The confirmation's file in the listeners' sealed store, and its format.
const (
	listenersConfirmationName    = "confirmed.json"
	listenersConfirmationVersion = 1
)

var (
	// Only the person's own confirmed act confirms a desktop's first list, labels an entry or opens one again: never
	// MCP, a hook, a run or a caller with a harness process among its ancestors (§26.6). Nothing was recorded.
	ErrListenersActRefused = errors.New("listeners: only the person's own confirmed act, on this device and with no harness process among the caller's ancestors, does that")
	// The network's verified state, or the compiled policy of its document, does not read here, so nothing publishes.
	ErrListenersNoState = errors.New("listeners: no verified state of the network to publish at")
)

// listeners:publish's acknowledgment that covers this sidecar, as the gate reads it.
type ListenersAck struct {
	// The network's, an Owner's or Admin's, on a tagged or cloud sidecar; else the person's.
	Network bool
	// It stands now: at the text's current version, or at the previous one within the new version's grace.
	Stands bool
	// Where it stands only by the previous version's grace, the grace's end, at which it stands no more; zero where it
	// stands at the current version.
	GraceEnd time.Time
}

// Whether the acknowledgment stands at now: Stands, and before GraceEnd where one is set.
func (self *ListenersAck) standsAt(now time.Time) bool {
	return self != nil && self.Stands && (self.GraceEnd.IsZero() || now.Before(self.GraceEnd))
}

// What the gate reads of listeners:publish's acknowledgments (the file's comment): CTRUST's check over the person's,
// and the network's as its verifier judges them. Implementations are safe for concurrent use and may read storage, so
// the publisher reads them off its own loop, within AcknowledgmentReadTimeout.
type ListenersAcknowledgments interface {
	// The acknowledgment that covers this sidecar now. An error reads as none standing, Network still saying whose would
	// cover it.
	Publish(ctx context.Context) (*ListenersAck, error)
}

// What the gate reads of the network's verified state (the file's network row).
type ListenersNetworkPolicy interface {
	// Whether the document's listeners block leaves this sidecar publishing at now; ErrListenersNoState where the
	// verified state, or a document's compiled policy, does not read here, which publishes nothing.
	Publishes(now time.Time) (bool, error)
}

// One evaluation's inputs.
type listenersGateInput struct {
	// nil reads as the person's, standing nowhere
	ack *ListenersAck
	now time.Time
	// this device lists its sockets: a desktop (§26.4)
	listsSockets bool
	// the person confirmed this device's own first list on it
	confirmed    bool
	hiddenDevice bool
	// the listeners block leaves this device publishing; false where the state did not read
	publishes bool
}

// The reason this device withholds its list, LISTENERS_WITHHELD_UNSPECIFIED where it publishes (the file's comment).
// Pure.
func listenersGate(input *listenersGateInput) protocol.ListenersWithheld {
	ack := input.ack
	if ack == nil {
		ack = &ListenersAck{}
	}
	stands := ack.standsAt(input.now)
	switch {
	case !ack.Network && !stands:
		return protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE
	case !ack.Network && input.listsSockets && !input.confirmed:
		return protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE
	case ack.Network && !stands:
		return protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK
	case input.hiddenDevice:
		return protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN
	case !input.publishes:
		return protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK
	}
	return protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED
}

// A whole file withheld for reason: no entries, not truncated, so viewers read waiting and why (§26.6). A file that
// publishes stays as it is.
func listenersWithheldFile(file *protocol.ListenersFile, reason protocol.ListenersWithheld) *protocol.ListenersFile {
	if reason == protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED {
		return file
	}
	return &protocol.ListenersFile{
		V:        file.GetV(),
		Sidecar:  file.GetSidecar(),
		Updated:  file.GetUpdated(),
		Withheld: reason,
	}
}

// The confirmation's file.
type listenersConfirmationFile struct {
	Version     int   `json:"version"`
	ConfirmedMs int64 `json:"confirmed_ms"`
}

// This device's confirmation of its own first list (the file's device row), in the listeners' sealed store, read once
// and kept. A file that does not read is no confirmation, the closed direction; the person's next Confirm replaces it.
// Safe for concurrent use.
type listenersConfirmation struct {
	store func() (SidecarStore, error)

	stateLock sync.Mutex
	read      bool
	confirmed bool
}

// Whether the person has confirmed, read from the store at the first call. A read that fails reads as not confirmed
// and is tried again at the next call.
func (self *listenersConfirmation) Confirmed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.read {
		return self.confirmed
	}
	confirmed, err := self.readWithLock()
	if err != nil {
		return false
	}
	self.read, self.confirmed = true, confirmed
	return confirmed
}

// The store's word, absent reading as not confirmed.
func (self *listenersConfirmation) readWithLock() (bool, error) {
	if self.store == nil {
		return false, nil
	}
	store, err := self.store()
	if err != nil {
		return false, err
	}
	reader, err := store.Open(listenersConfirmationName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	file := &listenersConfirmationFile{}
	if err := json.Unmarshal(data, file); err != nil || file.Version != listenersConfirmationVersion || file.ConfirmedMs <= 0 {
		// a file that does not read confirms nothing, and is not tried again until the person confirms
		return false, nil
	}
	return true, nil
}

// Records the person's confirmation at now, durably before it counts.
func (self *listenersConfirmation) Confirm(now time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.store == nil {
		return fmt.Errorf("%w: no store", ErrListenersActRefused)
	}
	store, err := self.store()
	if err != nil {
		return err
	}
	data, err := json.Marshal(&listenersConfirmationFile{Version: listenersConfirmationVersion, ConfirmedMs: now.UnixMilli()})
	if err != nil {
		return err
	}
	writer, err := store.Create(listenersConfirmationName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	self.read, self.confirmed = true, true
	return nil
}

// Refuses an act only the person's own confirmed act makes (ErrListenersActRefused).
func listenersCheckPersonAct(origin SidecarActOrigin, harnessAncestor bool) error {
	if origin != SidecarActConfirmed {
		return fmt.Errorf("%w: the act's origin is no person's confirmation", ErrListenersActRefused)
	}
	if harnessAncestor {
		return fmt.Errorf("%w: a harness process is among the caller's ancestors", ErrListenersActRefused)
	}
	return nil
}

// ListenersAcknowledgments over a Sidecar: CTRUST's check of listeners:publish, and on a tagged or cloud sidecar the
// network's acknowledgment as CTRUST's verifier judges it too (ComputeNetworkDisclosures.Stands), both read at use.
type listenersSidecarAcknowledgments struct {
	sidecar *Sidecar
}

// See ListenersAcknowledgments.
func (self *listenersSidecarAcknowledgments) Publish(ctx context.Context) (*ListenersAck, error) {
	tagged := listenersSidecarTagged(self.sidecar)
	check, err := self.sidecar.ComputeDisclosureCheck()
	if err != nil {
		return &ListenersAck{Network: tagged}, err
	}
	return listenersAckOf(ctx, check, self.sidecar.ComputeNetworkDisclosures, tagged)
}

// listeners:publish's acknowledgment as check gives it, and on a tagged or cloud sidecar as the network's verifier
// judges it too (network), tagged saying whose covers the sidecar where the check does not read: what
// listenersSidecarAcknowledgments answers.
func listenersAckOf(ctx context.Context, check *ComputeDisclosureCheck, network func() (*ComputeNetworkDisclosures, error), tagged bool) (*ListenersAck, error) {
	ack := &ListenersAck{Network: tagged}
	verdict, err := check.Check(ctx, ListenersDisclosureId)
	if err != nil {
		return ack, err
	}
	ack.Network = verdict.Scope == ComputeDisclosureScopeNetwork
	if !verdict.Covered {
		return ack, nil
	}
	if ack.Network {
		// the verifier's own word on the statement: an Owner's or Admin's approval-capable device in the AdminSet when
		// it signed, at the current version or the previous within its grace
		disclosures, err := network()
		if err != nil {
			return ack, err
		}
		stands, err := disclosures.Stands(ctx, ListenersDisclosureId)
		if err != nil || !stands {
			return ack, err
		}
	}
	ack.Stands = true
	if verdict.InGrace {
		ack.GraceEnd = verdict.GraceEnd
	}
	return ack, nil
}

// The network's acknowledgment of listeners:publish as a bridge compile takes it (BridgeCompileLocal.ListenersNetworkAck,
// bridge_compile_listeners.go), read through CTRUST's verifier: the implicit document's listeners rule admits tagged
// sources under it alone (§26.6's for the network, §26.7, Q-LSTN-8, Q-LSTN-9), so the host's own compile
// (BridgeComponentArgs.ListenersNetworkAck) and a viewer's compile of each host (listeners_view.go) hold the rule to the
// same reading. Nil where none stands, or where it does not read here, the closed direction.
func (self *Sidecar) ListenersNetworkAck(ctx context.Context) *BridgeListenersNetworkAck {
	disclosures, err := self.ComputeNetworkDisclosures()
	if err != nil {
		return nil
	}
	entry, err := disclosures.Entry(ctx, ListenersDisclosureId)
	if err != nil {
		return nil
	}
	return listenersNetworkAckOf(entry)
}

// The compile's acknowledgment of a judged network entry: present where it stands, until its grace's end where it
// stands only within a new version's grace.
func listenersNetworkAckOf(entry *ComputeNetworkDisclosure) *BridgeListenersNetworkAck {
	if entry == nil || !entry.Stands {
		return nil
	}
	ack := &BridgeListenersNetworkAck{}
	if entry.InGrace && entry.GraceEndMs != 0 {
		ack.Until = time.UnixMilli(entry.GraceEndMs)
	}
	return ack
}

// Whether the sidecar's row in its network's standing state is tagged: whose acknowledgment covers it where CTRUST's
// check does not read. False with no state, the person's reading.
func listenersSidecarTagged(sidecar *Sidecar) bool {
	state, sidecarId, ok := listenersSidecarState(sidecar)
	if !ok {
		return false
	}
	return 0 < len(state.SidecarRow(sidecarId).GetTagIds())
}

// The sidecar's standing config state and its own id, false before its follower stands or before it has an identity.
func listenersSidecarState(sidecar *Sidecar) (*ConfigState, Id, bool) {
	identity := sidecar.Identity()
	follower := sidecar.ConfigFollower()
	if identity == nil || follower == nil {
		return nil, Id{}, false
	}
	client := follower.Client()
	if client == nil {
		return nil, Id{}, false
	}
	state := client.State()
	if state == nil {
		return nil, Id{}, false
	}
	return state, identity.SidecarId, true
}

// ListenersNetworkPolicy over a Sidecar's standing config follower: the listeners block of its document's compiled
// policy, held to a document's policy being compiled here, since with none the block's narrowing would read as absent.
type listenersSidecarNetworkPolicy struct {
	sidecar *Sidecar
}

// See ListenersNetworkPolicy.
func (self *listenersSidecarNetworkPolicy) Publishes(now time.Time) (bool, error) {
	state, sidecarId, ok := listenersSidecarState(self.sidecar)
	if !ok {
		return false, ErrListenersNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrListenersNoState, err)
	}
	local := self.sidecar.ConfigFollower().AclLocal()
	if acl.HasDocument() && local == nil {
		return false, fmt.Errorf("%w: the document's policy is not compiled here yet", ErrListenersNoState)
	}
	return acl.ListenersPublish(local, sidecarId, now), nil
}
