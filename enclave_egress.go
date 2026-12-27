//go:build !ios_extension && !sidecar_http

// Default egress for enclaves (DESIGN-COMPUTE §11.8; R-ENC-4, R-CCTX-14, D-ENC-3, IC-8; ENC-M14-12): the modes, the
// default at create, the sponsor's acts on an enclave's mode, and the incarnation's daemon applying it.
//
//	modes      BridgeEgress's three, auto (URnetwork's network), exits (an exit of the network) and none (the overlay
//	           alone), set for the enclave's tag, tag:enclave-<id>, by the sponsor's egress_change (kind 5); and direct,
//	           default egress off, the provider's own network carrying what the overlay does not, which only kind 20,
//	           enclave_egress_direct, sets, its effect a version of the sponsor's enclaves/<id>.json naming its effect
//	           key (EnclaveEgress.Direct)
//	create     the network's mode for tag:enclave where a policy sets one, else auto (Q-ENC-2's answer, QD-1293); a
//	           network that requires default egress for tag:enclave holds it on, so no enclave of it turns direct
//	           (owner decision 607), and neither does one a rule before the sponsor's own holds at none
//	           (enclaveEgressDirectBar)
//	set        EnclaveEgress.Set files the BridgeEgress for tag:enclave-<id> through BridgeFiler.SetEgress, a person's
//	           confirmed act and its approval, the sponsor signing as the tag's claimant (configEnclaveEgressSponsor);
//	           an enclave leaving none after it took tainted input there, its daemon's flag, files version 5's field
//	           49, took_tainted, which its card shows; a move off direct clears the settings file's direct first,
//	           since that narrows; and the file takes the mode once it is filed
//	daemon     the incarnation reads its mode from the config's BridgeEgress for its tag, and direct from the
//	           sponsor's settings file alone, never from the provider (enclaveEgressStateIn); where no BridgeEgress
//	           stands the file's own none or exits holds the enclave closed, since an enclave made with none has a row
//	           nowhere and auto files none; EnclaveEgressPlan applies
//	           it to ur tun's default routes, IPv6's among them, and to the host firewall's table, closing before it
//	           opens: to none, auto or exits the table first, then the routes; to direct the routes off first, then the
//	           table. A mode it cannot apply, or a step that fails, leaves no default route and the table dropping.
//	           The plan is web fetch's WebFetchEnclaveEgress too, so the daemon's fetches leave as its agents' traffic
//	           does (fetch_enclave.go)
//	start      a direct ends with the incarnation its approval named: the write that names the next one takes it, and
//	           its effect key, out of the settings file (endDirect), and a daemon opens one only from a file that names
//	           its own incarnation last, so no machine leaves by its provider's address on an approval given for another
//
// Under auto, connect's providers carry a non-network source only to ports from 1024 up but a few, and below 1024 to a
// few named ones, so git over SSH to port 22 fails while HTTPS works (connect/ip_security_cfaa.go); the disclosure and
// the skill say so (CTRUST, SKILL). direct's bytes are the provider's, charged as enclave_host_egress where it bills
// them (ENC-M14-06); traffic through URnetwork counts as transfer.
//
// What it reads and files is its args': a test's fakes, or the Sidecar's gate, its BridgeFiler and its
// EnclaveSettingsStore. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// An egress request the enclave cannot take: direct where the network requires default egress for tag:enclave,
	// a mode no reader knows, direct through Set (it is Direct's), or a request naming no enclave.
	ErrEnclaveEgressRefused = errors.New("enclave egress refused")
	// The daemon could not apply its mode: it leaves no default route and the table dropping.
	ErrEnclaveEgressNotApplied = errors.New("the enclave's egress mode was not applied")
	// A mode was filed and the enclave's settings did not take it: the enclave opens no further than they allow.
	ErrEnclaveEgressNotRecorded = errors.New("the enclave's egress mode was filed and its settings did not take it; file it again")
)

// Whether the file's newest incarnation is sidecarId's.
func (self *EnclaveSettingsFile) newestIncarnationIs(sidecarId Id) bool {
	if len(self.Incarnations) == 0 {
		return false
	}
	last := self.Incarnations[len(self.Incarnations)-1]
	return last != nil && last.SidecarId != nil && *last.SidecarId == sidecarId
}

// The egress's settings (QD-702).
type EnclaveEgressSettings struct {
	// How long one application of a mode may take, its routes and its table together: 60 s, two of the firewall's runs
	// and a tun's routes with room.
	ApplyTimeout time.Duration
	// How often the daemon reads its enclave's mode again with no change of the config to wake it, for a change of the
	// sponsor's settings file, direct's among them: 30 s; and how long after a read or an application that failed, which
	// left none in force, it tries again: 5 s (enclave_egress_follow.go).
	FollowInterval time.Duration
	RetryInterval  time.Duration
	// How long one read of the mode, the config's rows and the sponsor's file together, may take: 30 s.
	ReadTimeout time.Duration
	// How long after auto's link failed to open, or ended with its client generation, the next is opened: 2 s
	// (enclave_egress_window.go).
	AutoOpenInterval time.Duration
	// How long the sponsor's device waits for an incarnation's word on its offline input before it counts as none given:
	// 15 s (enclave_egress_device.go).
	InputReportTimeout time.Duration
	// Where the kernel's settings live, the tun's forwarding among them, which a container's replies through the tun
	// need (enclave_egress_linux.go).
	ProcSysPath string
	// Where the kernel lists its IPv4 routes, whose default one's interfaces forward under direct: the reading thread's own
	// list. /proc/net is the first thread's, which may be in a container's network just then (enclaveContainerInNetns).
	RoutesPath string
}

// The design's values.
func DefaultEnclaveEgressSettings() *EnclaveEgressSettings {
	return &EnclaveEgressSettings{
		ApplyTimeout:       60 * time.Second,
		FollowInterval:     30 * time.Second,
		RetryInterval:      5 * time.Second,
		ReadTimeout:        30 * time.Second,
		AutoOpenInterval:   2 * time.Second,
		InputReportTimeout: 15 * time.Second,
		ProcSysPath:        "/proc/sys",
		RoutesPath:         "/proc/thread-self/net/route",
	}
}

// The BridgeEgress mode of an enclave mode, false for direct, which is no BridgeEgress mode, and for one no reader knows.
func enclaveEgressBridgeMode(mode EnclaveEgressMode) (bridge.BridgeEgressMode, bool) {
	switch mode {
	case EnclaveEgressAuto:
		return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, true
	case EnclaveEgressExits:
		return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, true
	case EnclaveEgressNone:
		return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, true
	}
	return bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_UNSPECIFIED, false
}

// An enclave's egress as one reading takes it: the mode, and under exits the exit as a selector, tag:<id> or
// sidecar:<id>, as web fetch's egress session takes it.
type EnclaveEgressState struct {
	Mode EnclaveEgressMode
	Exit string
	// Whether the spec in force requires default egress on, which keeps an enclave from direct (owner decision 607).
	RequireDefaultEgress bool
}

// The spec in force for an enclave among specs, the ledger's (BridgeLedger.Egress): the incarnation's own row where one
// names its sidecar, as every reader takes a subject's own row first; else the network's policy for tag:enclave, which
// overrides the enclave's own (ENC.md's reading of Q-ENC-2's answer); else the sponsor's row for tag:enclave-<id>; nil
// where none stands, and auto applies. AclState.EgressMode and the bridge compiler take the same order (QD-1704).
func enclaveEgressSpecOf(specs []*BridgeLedgerEgress, enclaveId Id, incarnationId Id) *BridgeLedgerEgress {
	var network, own *BridgeLedgerEgress
	for _, spec := range specs {
		switch spec.Subject {
		case incarnationId:
			if incarnationId != (Id{}) {
				return spec
			}
		case EnclaveTagAtom():
			network = spec
		case EnclaveIdTagAtom(enclaveId):
			own = spec
		}
	}
	if network != nil {
		return network
	}
	return own
}

// Why specs keep an enclave from direct whatever its sponsor's file holds, nil where they do not (§11.8): the row of the
// incarnation's own sidecar or the network's for tag:enclave requires default egress or leaves none, either of them,
// since a sidecar's own row, which its sponsor may file, lifts no rule of the network's here, and one whose body does not
// read yet leaves none and hides what it requires; or the sponsor's own row, where it is the one in force, requires
// default egress. incarnationId is the zero id where the caller knows no incarnation.
func enclaveEgressDirectBar(specs []*BridgeLedgerEgress, enclaveId Id, incarnationId Id) error {
	for _, spec := range []*BridgeLedgerEgress{enclaveEgressSpecOf(specs, enclaveId, incarnationId), enclaveEgressSpecOf(specs, enclaveId, Id{})} {
		switch {
		case spec == nil:
		case spec.RequireDefaultEgress:
			return fmt.Errorf("%w: the network requires default egress for its enclaves", ErrEnclaveEgressRefused)
		case spec.Subject != EnclaveIdTagAtom(enclaveId) && EnclaveEgressStateOf(spec, nil).Mode == EnclaveEgressNone:
			return enclaveEgressOverridden(spec)
		}
	}
	return nil
}

// The refusal of a choice that spec, a rule before the sponsor's own, decides: whose rule it is and who removes it.
func enclaveEgressOverridden(spec *BridgeLedgerEgress) error {
	if spec.Subject == EnclaveTagAtom() {
		return fmt.Errorf("%w: the network's egress rule for all its enclaves overrides this enclave's own; ask a network admin to remove that rule first", ErrEnclaveEgressRefused)
	}
	return fmt.Errorf("%w: an egress rule for this enclave's device overrides the enclave's own; ask who set it, or a network admin, to remove that rule first", ErrEnclaveEgressRefused)
}

// The enclave's egress among specs, the ledger's, with file, the sponsor's settings (nil for none): EnclaveEgressStateOf
// of the spec in force, a direct that the specs bar read as if the file held none, and default egress required where the
// spec in force or the one before any incarnation's requires it. A none that the sponsor chose stands before every row but
// the enclave's own, which its sponsor's own later approval filed. What the incarnation's daemon applies and the sponsor's
// device shows alike.
func enclaveEgressStateIn(specs []*BridgeLedgerEgress, enclaveId Id, incarnationId Id, file *EnclaveSettingsFile) *EnclaveEgressState {
	inForce := enclaveEgressSpecOf(specs, enclaveId, incarnationId)
	closed := file != nil && EnclaveEgressMode(file.Egress) == EnclaveEgressNone && (inForce == nil || inForce.Subject != EnclaveIdTagAtom(enclaveId))
	if enclaveEgressDirectBar(specs, enclaveId, incarnationId) != nil {
		// a bar is a row's, and the mode is the row's then
		file = nil
	}
	state := EnclaveEgressStateOf(inForce, file)
	if closed {
		state.Mode, state.Exit = EnclaveEgressNone, ""
	}
	if spec := enclaveEgressSpecOf(specs, enclaveId, Id{}); spec != nil && spec.RequireDefaultEgress {
		state.RequireDefaultEgress = true
	}
	return state
}

// The mode a next incarnation of an enclave whose settings hold mode is started with (§11.8, §11.11): the same one, but
// auto, every subject's default, for direct, whose approval named the incarnation before it. The start's own approval
// names the mode it answers.
func enclaveEgressAtStart(mode string) string {
	if EnclaveEgressMode(mode) == EnclaveEgressDirect {
		return string(EnclaveEgressAuto)
	}
	return mode
}

// Takes a direct and its approval's effect key out of the file, as the write that records a next incarnation does. The
// one before it, where it still runs, leaves direct with it, which narrows.
func (self *EnclaveSettingsFile) endDirect() {
	if EnclaveEgressMode(self.Egress) == EnclaveEgressDirect {
		self.Egress, self.EgressOffEffectKey = enclaveEgressAtStart(self.Egress), ""
	}
}

// The enclave's egress from spec, the one in force (enclaveEgressSpecOf, nil for none), and file, the sponsor's
// settings as a reader took them (nil for none): direct where the file names kind 20's effect key and no spec requires
// default egress; else the spec's mode; else, where no spec stands, the mode the file holds, as the enclave was made
// with it or as Set last recorded it (enclaveEgressFileMode), auto where it names none; and none for exits that name no
// exit yet or a mode no reader knows, so what cannot be read leaves no default route.
func EnclaveEgressStateOf(spec *BridgeLedgerEgress, file *EnclaveSettingsFile) *EnclaveEgressState {
	state := &EnclaveEgressState{Mode: EnclaveEgressAuto}
	if spec != nil {
		state.RequireDefaultEgress = spec.RequireDefaultEgress
	}
	if file != nil && EnclaveEgressMode(file.Egress) == EnclaveEgressDirect && enclaveEgressEffectKeyForm(file.EgressOffEffectKey) &&
		!state.RequireDefaultEgress {
		state.Mode = EnclaveEgressDirect
		return state
	}
	if spec == nil {
		state.Mode = enclaveEgressFileMode(file)
		return state
	}
	switch spec.Mode {
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:
	case bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS:
		switch {
		case len(spec.ExitSidecarIds) != 0:
			state.Mode, state.Exit = EnclaveEgressExits, "sidecar:"+hex.EncodeToString(spec.ExitSidecarIds[0].Bytes())
		case len(spec.ExitTagId) == len(Id{}):
			state.Mode, state.Exit = EnclaveEgressExits, "tag:"+hex.EncodeToString(spec.ExitTagId)
		default:
			// a body pending or void leaves the subject no exit
			state.Mode = EnclaveEgressNone
		}
	default:
		state.Mode = EnclaveEgressNone
	}
	return state
}

// The mode the settings file alone gives an enclave no spec names (§11.8): none where it was made with none or its
// sponsor moved it there, since the config holds no row that says so until one is filed; none for exits, whose exit only
// a spec names; auto, every subject's default, for auto, for no file and for a file that names no mode or a direct
// without its approval's key.
func enclaveEgressFileMode(file *EnclaveSettingsFile) EnclaveEgressMode {
	if file == nil {
		return EnclaveEgressAuto
	}
	switch EnclaveEgressMode(file.Egress) {
	case "", EnclaveEgressAuto, EnclaveEgressDirect:
		return EnclaveEgressAuto
	}
	return EnclaveEgressNone
}

// An effect key as the settings file holds it: 32 bytes in lowercase hex.
func enclaveEgressEffectKeyForm(key string) bool {
	decoded, err := hex.DecodeString(key)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == key
}

// What EnclaveEgress files through: the Sidecar's gate and effect registry (*Sidecar).
type EnclaveEgressGate interface {
	Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func()
}

// What EnclaveEgress files a BridgeEgress through and reads the specs from (*BridgeFiler).
type EnclaveEgressFiler interface {
	SetEgress(ctx context.Context, origin *BridgeFileOrigin, request *BridgeEgressRequest) (*BridgeFiling, error)
	EgressSpecs(ctx context.Context) ([]*BridgeLedgerEgress, error)
	EgressExits(ctx context.Context, sidecarId Id) (*BridgeEgressExits, error)
}

// The sponsor's enclave settings file (*EnclaveSettingsStore).
type EnclaveEgressSettingsStore interface {
	Read(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error)
	Write(ctx context.Context, read *EnclaveSettingsRead, file *EnclaveSettingsFile) (*EnclaveSettingsRead, error)
}

// What NewEnclaveEgress takes.
type EnclaveEgressArgs struct {
	Gate     EnclaveEgressGate
	Filer    EnclaveEgressFiler
	Settings EnclaveEgressSettingsStore
}

// The sponsor's device's acts on its enclaves' egress. See the file header.
type EnclaveEgress struct {
	args *EnclaveEgressArgs
}

// The acts over args, refusing args missing a part.
func NewEnclaveEgress(args *EnclaveEgressArgs) (*EnclaveEgress, error) {
	if args == nil || args.Gate == nil || args.Filer == nil || args.Settings == nil {
		return nil, fmt.Errorf("%w: no gate, filer or settings", ErrEnclaveEgressRefused)
	}
	return &EnclaveEgress{args: args}, nil
}

// Registers kind 20's lookup on the gate (§16.6's step 5): done where the newest settings file a sponsor's device wrote
// names the use's effect key, uncertain otherwise, since a later move off direct clears it and proves nothing. The
// answer unregisters it.
func (self *EnclaveEgress) Register() func() {
	return self.args.Gate.RegisterEffectLookup(SidecarActionEnclaveEgressDirect, self.lookupDirect)
}

// See Register.
func (self *EnclaveEgress) lookupDirect(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil || SidecarActionKind(stored.Action.GetKind()) != SidecarActionEnclaveEgressDirect || len(effectKey) != sha256.Size {
		return uncertain, nil
	}
	enclaveId, err := IdFromBytes(stored.Action.GetEnclave().GetEnclaveId())
	if err != nil {
		return uncertain, nil
	}
	read, err := self.args.Settings.Read(ctx, enclaveId)
	if err != nil || read.File == nil {
		return uncertain, nil
	}
	if EnclaveEgressMode(read.File.Egress) == EnclaveEgressDirect && read.File.EgressOffEffectKey == hex.EncodeToString(effectKey) {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(read.File.EgressOffEffectKey)}, nil
	}
	return uncertain, nil
}

// The mode an enclave takes at create (§11.8's default at create), from the network's specs: tag:enclave's where a
// policy sets one, else auto, with its exits and its requirement.
func (self *EnclaveEgress) DefaultAtCreate(ctx context.Context) (*EnclaveEgressState, error) {
	specs, err := self.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return nil, err
	}
	var networkSpec *BridgeLedgerEgress
	for _, spec := range specs {
		if spec.Subject == EnclaveTagAtom() {
			networkSpec = spec
		}
	}
	return EnclaveEgressStateOf(networkSpec, nil), nil
}

// The enclave's egress as the sponsor's device reads it now: the specs in force for its tags and for its running
// incarnation, and its settings file.
func (self *EnclaveEgress) Current(ctx context.Context, enclaveId Id) (*EnclaveEgressState, *EnclaveSettingsRead, error) {
	specs, err := self.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return nil, nil, err
	}
	read, err := self.args.Settings.Read(ctx, enclaveId)
	if err != nil {
		return nil, nil, err
	}
	// the newest incarnation's own row counts too, while it runs
	incarnationId := Id{}
	if read.File != nil && 0 < len(read.File.Incarnations) {
		if last := read.File.Incarnations[len(read.File.Incarnations)-1]; last != nil && last.Step == EnclaveStepRunning && last.SidecarId != nil {
			incarnationId = *last.SidecarId
		}
	}
	return enclaveEgressStateIn(specs, enclaveId, incarnationId, read.File), read, nil
}

// What Set files: the enclave, its new BridgeEgress mode and exits, and whether its daemon flags it as having taken
// tainted input while under none.
type EnclaveEgressRequest struct {
	EnclaveId Id
	Mode      EnclaveEgressMode
	// Under exits: the exits by id, or their tag, not both.
	ExitSidecarIds []Id
	ExitTagId      Id
	// Under exits: the enclave's incarnations keep default egress on.
	RequireDefaultEgress bool
	// The incarnation's daemon's flag: it took tainted input while under none (§7.10). Filed as field 49 only where it
	// is leaving none.
	TookTainted bool
}

// `ur enclave egress <mode>` for auto, exits or none (§11.8): a move off direct clears the settings file's direct
// first, which narrows; then the BridgeEgress for tag:enclave-<id> is filed as a person's confirmed act through §5.4's
// gate (kind 5), and the settings file takes the mode once it is, so the enclave, its cards and its Harness's crossings
// read the one its sponsor chose. direct refuses here: it is Direct's, kind 20's. A file that does not take it answers
// the filing with ErrEnclaveEgressNotRecorded: the enclave then opens no further than its file allows, and the same act
// again records it.
func (self *EnclaveEgress) Set(ctx context.Context, origin *BridgeFileOrigin, request *EnclaveEgressRequest) (*BridgeFiling, error) {
	return self.set(ctx, origin, request, nil)
}

// Bind a device review to the actual filing as well as the initial prompt.
func (self *EnclaveEgress) set(ctx context.Context, origin *BridgeFileOrigin, request *EnclaveEgressRequest, recheck func(context.Context, *EnclaveSettingsRead) error) (*BridgeFiling, error) {
	if request == nil || request.EnclaveId == (Id{}) {
		return nil, fmt.Errorf("%w: no enclave", ErrEnclaveEgressRefused)
	}
	bridgeMode, ok := enclaveEgressBridgeMode(request.Mode)
	if !ok {
		return nil, fmt.Errorf("%w: mode %q; direct is kind 20's", ErrEnclaveEgressRefused, request.Mode)
	}
	current, read, err := self.Current(ctx, request.EnclaveId)
	if err != nil {
		return nil, err
	}
	var narrowed *EnclaveSettingsRead
	if current.Mode == EnclaveEgressDirect {
		file := *read.File
		// what the person chose at once, before its row is filed: closed on the way to none, and to exits that no row names
		// yet; else every subject's default
		file.Egress, file.EgressOffEffectKey = string(request.Mode), ""
		if narrowed, err = self.args.Settings.Write(ctx, read, &file); err != nil {
			return nil, err
		}
		current, _, err = self.Current(ctx, request.EnclaveId)
		if err != nil {
			return nil, err
		}
	}
	filing := &BridgeEgressRequest{
		Subject:              EnclaveIdTagAtom(request.EnclaveId),
		Mode:                 bridgeMode,
		ExitSidecarIds:       slices.Clone(request.ExitSidecarIds),
		ExitTagId:            request.ExitTagId,
		RequireDefaultEgress: request.RequireDefaultEgress,
		// field 49 is an enclave's leaving none (§16.3)
		TookTainted: request.TookTainted && current.Mode == EnclaveEgressNone && request.Mode != EnclaveEgressNone,
	}
	if recheck != nil {
		filing.recheck = func(ctx context.Context) error { return recheck(ctx, narrowed) }
		if err := filing.recheck(ctx); err != nil {
			return nil, err
		}
	}
	filed, err := self.args.Filer.SetEgress(ctx, origin, filing)
	if err != nil {
		return nil, err
	}
	return filed, self.record(ctx, request.EnclaveId, request.Mode)
}

// Writes the mode just filed into the enclave's settings, a compare-and-set read again once where another device's
// write came between. A direct approved meanwhile stands: it is a later act of the sponsor's, under its own decision.
func (self *EnclaveEgress) record(ctx context.Context, enclaveId Id, mode EnclaveEgressMode) error {
	for attempt := 0; attempt < 2; attempt += 1 {
		read, err := self.args.Settings.Read(ctx, enclaveId)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrEnclaveEgressNotRecorded, err)
		}
		if read.File == nil || EnclaveEgressMode(read.File.Egress) == mode ||
			EnclaveEgressMode(read.File.Egress) == EnclaveEgressDirect && enclaveEgressEffectKeyForm(read.File.EgressOffEffectKey) {
			return nil
		}
		file := *read.File
		file.Egress, file.EgressOffEffectKey = string(mode), ""
		_, err = self.args.Settings.Write(ctx, read, &file)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrEnclaveSettingsConflict) {
			return fmt.Errorf("%w: %w", ErrEnclaveEgressNotRecorded, err)
		}
	}
	return fmt.Errorf("%w: the settings moved under every write", ErrEnclaveEgressNotRecorded)
}

// What Direct files: the enclave, its running incarnation, and the fields kind 20's card shows (§16.3's EnclaveFields).
type EnclaveEgressDirectRequest struct {
	EnclaveId Id
	// The running incarnation's sidecar, the action's subject.
	IncarnationId Id
	Incarnation   uint64
	Name          string
	Shape         string
	Provider      string
	Label         string
	PricePerHour  uint64
	// The run that asks, where a run does, which the decision binds.
	RunId   *Id
	AgentId *Id
	// The agent's own words, shown as untrusted text.
	Summary string
}

// `ur enclave egress direct` (§11.8): kind 20, enclave_egress_direct, an outward action each time, through §5.4's gate;
// its effect writes a version of enclaves/<id>.json naming the use's effect key, which the running incarnation applies.
// Refused before anything is filed where the network requires default egress for the enclave's tags (owner decision
// 607) or a rule before the sponsor's own holds the enclave at none. Answers approval_pending's *ApprovalPendingError
// while the person decides.
func (self *EnclaveEgress) Direct(ctx context.Context, request *EnclaveEgressDirectRequest) error {
	return self.direct(ctx, request, nil)
}

// Refuses direct for an indexer. Its daemon reads no settings file (EnclaveEgressFollower), so the file would say direct
// while the enclave stays closed.
func enclaveEgressDirectRole(role string) error {
	if role == "indexer" {
		return fmt.Errorf("%w: an indexer can't use direct", ErrEnclaveEgressRefused)
	}
	return nil
}

// Device-specific policy has priority over a network or enclave tag. Under
// none, only a verified current review can establish that no warning is due.
func (self *EnclaveEgress) checkDirect(ctx context.Context, enclaveId Id, deviceId Id, file *EnclaveSettingsFile, reviewed bool) error {
	if file != nil {
		if err := enclaveEgressDirectRole(file.Role); err != nil {
			return err
		}
	}
	specs, err := self.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return err
	}
	if err := enclaveEgressDirectBar(specs, enclaveId, deviceId); err != nil {
		return err
	}
	if current := enclaveEgressStateIn(specs, enclaveId, deviceId, file); current.Mode == EnclaveEgressNone && !reviewed {
		return fmt.Errorf("%w: missing current input evidence for this incarnation", ErrEnclaveEgressRefused)
	}
	return nil
}

// A review from the sponsor's device also rechecks the exact target and
// input state when a delayed kind 20 decision would take effect.
func (self *EnclaveEgress) direct(ctx context.Context, request *EnclaveEgressDirectRequest, recheck func(context.Context) error) error {
	if request == nil || request.EnclaveId == (Id{}) || request.IncarnationId == (Id{}) || request.Incarnation == 0 {
		return fmt.Errorf("%w: no enclave or incarnation", ErrEnclaveEgressRefused)
	}
	read, err := self.args.Settings.Read(ctx, request.EnclaveId)
	if err != nil {
		return err
	}
	if err := self.checkDirect(ctx, request.EnclaveId, request.IncarnationId, read.File, recheck != nil); err != nil {
		return err
	}
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind:    uint32(SidecarActionEnclaveEgressDirect),
		Version: canonicalActionVersionCompute,
		Subject: request.IncarnationId.Bytes(),
		Enclave: &protocol.EnclaveFields{
			EnclaveId:    request.EnclaveId.Bytes(),
			Name:         request.Name,
			Shape:        request.Shape,
			Provider:     request.Provider,
			Label:        request.Label,
			PricePerHour: request.PricePerHour,
			Incarnation:  request.Incarnation,
		},
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEnclaveEgressRefused, err)
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, request.RunId, request.AgentId)
	if err != nil {
		return err
	}
	action.Summary = request.Summary
	action.Effect = &enclaveEgressDirectEffect{egress: self, enclaveId: request.EnclaveId, deviceId: request.IncarnationId, recheck: recheck}
	return self.args.Gate.Authorize(ctx, action, nil)
}

// Kind 20's effect: a version of enclaves/<id>.json naming the use's effect key, once per key.
type enclaveEgressDirectEffect struct {
	egress    *EnclaveEgress
	enclaveId Id
	deviceId  Id
	recheck   func(context.Context) error
}

// Writes the file's direct with effectKey, on the version read, a compare-and-set read again once where another
// device's write came between; a file already naming the key is done. A file that does not read, or none at all,
// proves nothing was written.
func (self *enclaveEgressDirectEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) != sha256.Size {
		// a standing grant never covers kind 20: each use is its own approval
		return nil, fmt.Errorf("%w: kind 20 runs under a decision's effect key", ErrSidecarEffectNotDone)
	}
	key := hex.EncodeToString(effectKey)
	for attempt := 0; attempt < 2; attempt += 1 {
		read, err := self.egress.args.Settings.Read(ctx, self.enclaveId)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		if read.File == nil {
			return nil, fmt.Errorf("%w: the enclave has no settings file", ErrSidecarEffectNotDone)
		}
		if EnclaveEgressMode(read.File.Egress) == EnclaveEgressDirect && read.File.EgressOffEffectKey == key {
			return []byte(key), nil
		}
		file := *read.File
		file.Egress, file.EgressOffEffectKey = string(EnclaveEgressDirect), key
		testHookBarrier("enclave.egress.direct.before", key)
		if err := self.egress.checkDirect(ctx, self.enclaveId, self.deviceId, read.File, self.recheck != nil); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		if self.recheck != nil {
			if err := self.recheck(ctx); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
			}
		}
		_, err = self.egress.args.Settings.Write(ctx, read, &file)
		testHookBarrier("enclave.egress.direct.after", key)
		switch {
		case err == nil:
			return []byte(key), nil
		case errors.Is(err, ErrEnclaveSettingsConflict):
			continue
		case errors.Is(err, ErrEnclaveSettingsWriter), errors.Is(err, ErrEnclaveSettingsInvalid):
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	return nil, fmt.Errorf("%w: the settings moved under every write", ErrSidecarEffectNotDone)
}

var (
	_ SidecarEffectStanding = (*enclaveEgressDirectEffect)(nil)
	_ SidecarEndedEffect    = (*enclaveEgressDirectEffect)(nil)
)

// See SidecarEffectStanding: the enclave's settings file still turns it direct under this use's key. A move off direct
// clears both, and another use's direct is that use's.
func (self *enclaveEgressDirectEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	read, err := self.egress.args.Settings.Read(ctx, self.enclaveId)
	if err != nil {
		return false, err
	}
	return read.File != nil && EnclaveEgressMode(read.File.Egress) == EnclaveEgressDirect &&
		read.File.EgressOffEffectKey == hex.EncodeToString(effectKey), nil
}

// Whether the sponsor has moved the enclave off the direct a use set: asked again after, it is a new act, which takes a
// kind 20 approval of its own.
func (self *enclaveEgressDirectEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	read, err := self.egress.args.Settings.Read(ctx, self.enclaveId)
	if err != nil {
		return false
	}
	return read.File == nil || EnclaveEgressMode(read.File.Egress) != EnclaveEgressDirect || read.File.EgressOffEffectKey != string(effectRef)
}

// ur tun's side of a mode: its default routes, IPv6's among them, through the tun or not (ur tun's exits; DESIGN
// §17.11). The block and granted prefixes stay the tun's in every mode. The daemon's (ENC-M14-15) wraps its tun.
type EnclaveEgressTun interface {
	SetDefaultEgress(ctx context.Context, on bool) error
}

// An EnclaveEgressTun that routes each mode its own way, auto to the connect client's destination and exits to the
// network's, as the enclave's daemon's does (cli/enclave_egress_tun.go): the plan names it the mode, and none and
// direct take the default routes off, as SetDefaultEgress(false) does.
type EnclaveEgressModeTun interface {
	EnclaveEgressTun
	// Applies mode's default routes, or answers why it did not; nothing it leaves then carries more than none does once
	// SetDefaultEgress(false) has run.
	SetEgressMode(ctx context.Context, mode EnclaveEgressMode) error
	// Whether the default routes stand now as SetEgressMode(mode) left them.
	EgressModeStands(mode EnclaveEgressMode) bool
}

// What NewEnclaveEgressPlan takes.
type EnclaveEgressPlanArgs struct {
	// Nil is DefaultEnclaveEgressSettings.
	Settings *EnclaveEgressSettings
	Tun      EnclaveEgressTun
	Firewall *EnclaveHostFirewall
	// Nil is no logging.
	Log Logger
}

// The incarnation's daemon's application of its egress mode (the file header's daemon row), and web fetch's view of it.
type EnclaveEgressPlan struct {
	settings *EnclaveEgressSettings
	tun      EnclaveEgressTun
	firewall *EnclaveHostFirewall
	log      Logger

	// serializes applications
	applyLock sync.Mutex

	stateLock sync.Mutex
	// the state in force, nil before the first application and after a failed one
	applied *EnclaveEgressState
}

var _ WebFetchEnclaveEgress = (*EnclaveEgressPlan)(nil)

// A plan that has applied nothing, refusing args missing a part.
func NewEnclaveEgressPlan(args *EnclaveEgressPlanArgs) (*EnclaveEgressPlan, error) {
	if args == nil || args.Tun == nil || args.Firewall == nil {
		return nil, fmt.Errorf("%w: no tun or firewall", ErrEnclaveEgressNotApplied)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveEgressSettings()
	}
	return &EnclaveEgressPlan{settings: settings, tun: args.Tun, firewall: args.Firewall, log: loggerOrDefault(args.Log)}, nil
}

// Applies state, closing before it opens (the file header). A mode it does not know, or any step that fails, leaves
// the default routes off and the table at none, and answers ErrEnclaveEgressNotApplied; the plan then applies nothing
// until the next Apply succeeds.
func (self *EnclaveEgressPlan) Apply(ctx context.Context, state *EnclaveEgressState) error {
	self.applyLock.Lock()
	defer self.applyLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, self.settings.ApplyTimeout)
	defer cancel()
	err := func() error {
		if state == nil || !slices.Contains(EnclaveEgressModes, state.Mode) {
			return fmt.Errorf("a mode this daemon does not know")
		}
		if state.Mode == EnclaveEgressExits && state.Exit == "" {
			return fmt.Errorf("exits with no exit")
		}
		if state.Mode == EnclaveEgressDirect && state.RequireDefaultEgress {
			return fmt.Errorf("direct where the network requires default egress")
		}
		if state.Mode == EnclaveEgressDirect {
			// the routes off first, so nothing takes the tun's default route while the table opens the host
			if err := self.setTun(ctx, state.Mode); err != nil {
				return fmt.Errorf("ur tun: %w", err)
			}
			return self.firewall.SetMode(ctx, state.Mode)
		}
		// the table closes first, then the routes follow
		if err := self.firewall.SetMode(ctx, state.Mode); err != nil {
			return err
		}
		if err := self.setTun(ctx, state.Mode); err != nil {
			return fmt.Errorf("ur tun: %w", err)
		}
		return nil
	}()
	if err == nil {
		applied := *state
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.applied = &applied
		}()
		return nil
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.applied = nil
	}()
	// closed: no default route, the table dropping; each best effort, the firewall failing itself closed where it can,
	// on a bound of its own, since the application's may be what ran out
	closeCtx, closeCancel := context.WithTimeout(context.Background(), self.settings.ApplyTimeout)
	defer closeCancel()
	closeErr := errors.Join(self.tun.SetDefaultEgress(closeCtx, false), self.firewall.SetMode(closeCtx, EnclaveEgressNone))
	self.log.Errorf("[enclave]the egress mode was not applied, so none holds: %v", errors.Join(err, closeErr))
	return fmt.Errorf("%w: %w", ErrEnclaveEgressNotApplied, err)
}

// The tun's default routes for mode: by the mode where the tun takes one, else on under auto and exits alone.
func (self *EnclaveEgressPlan) setTun(ctx context.Context, mode EnclaveEgressMode) error {
	if modeTun, ok := self.tun.(EnclaveEgressModeTun); ok {
		return modeTun.SetEgressMode(ctx, mode)
	}
	return self.tun.SetDefaultEgress(ctx, mode == EnclaveEgressAuto || mode == EnclaveEgressExits)
}

// Whether state is the one in force and the tun and the table still stand as it left them, so applying it again would
// change nothing.
func (self *EnclaveEgressPlan) Stands(state *EnclaveEgressState) bool {
	self.applyLock.Lock()
	defer self.applyLock.Unlock()
	applied, ok := self.Applied()
	if !ok || state == nil || *applied != *state {
		return false
	}
	return self.holds(state.Mode)
}

// Whether the table and the tun hold mode now.
func (self *EnclaveEgressPlan) holds(mode EnclaveEgressMode) bool {
	if installed, err := self.firewall.Installed(); err != nil || installed.Mode != mode {
		return false
	}
	modeTun, ok := self.tun.(EnclaveEgressModeTun)
	return !ok || modeTun.EgressModeStands(mode)
}

// The state that the table and the tun hold now, read back, false while they are between two or can't be read. It waits
// for no application that runs. A plan with none in force holds none where both say so.
func (self *EnclaveEgressPlan) Held() (*EnclaveEgressState, bool) {
	held, ok := self.Applied()
	if !ok {
		held = &EnclaveEgressState{Mode: EnclaveEgressNone}
	}
	if !self.holds(held.Mode) {
		return nil, false
	}
	return held, true
}

// The state in force, a copy, and false before the first application or after a failed one.
func (self *EnclaveEgressPlan) Applied() (*EnclaveEgressState, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.applied == nil {
		return nil, false
	}
	applied := *self.applied
	return &applied, true
}

// See WebFetchEnclaveEgress: the mode in force as web fetch's route, an error where none is.
func (self *EnclaveEgressPlan) EnclaveEgressRoute() (*WebFetchEnclaveRoute, error) {
	applied, ok := self.Applied()
	if !ok {
		return nil, ErrEnclaveEgressNotApplied
	}
	return &WebFetchEnclaveRoute{Mode: WebFetchEnclaveMode(applied.Mode), Exit: applied.Exit}, nil
}
