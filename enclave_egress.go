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
//	           (owner decision 607)
//	set        EnclaveEgress.Set files the BridgeEgress for tag:enclave-<id> through BridgeFiler.SetEgress, a person's
//	           confirmed act and its approval, the sponsor signing as the tag's claimant (configEnclaveEgressSponsor);
//	           an enclave leaving none after it took tainted input there, its daemon's flag, files version 5's field
//	           49, took_tainted, which its card shows; a move off direct clears the settings file's direct first,
//	           since that narrows
//	daemon     the incarnation reads its mode from the config's BridgeEgress for its tag, and direct from the
//	           sponsor's settings file alone, never from the provider (EnclaveEgressStateOf); EnclaveEgressPlan applies
//	           it to ur tun's default routes, IPv6's among them, and to the host firewall's table, closing before it
//	           opens: to none, auto or exits the table first, then the routes; to direct the routes off first, then the
//	           table. A mode it cannot apply, or a step that fails, leaves no default route and the table dropping.
//	           The plan is web fetch's WebFetchEnclaveEgress too, so the daemon's fetches leave as its agents' traffic
//	           does (fetch_enclave.go)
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
)

// The egress's settings (QD-702).
type EnclaveEgressSettings struct {
	// How long one application of a mode may take, its routes and its table together: 60 s, two of the firewall's runs
	// and a tun's routes with room.
	ApplyTimeout time.Duration
	// How often a running incarnation reads what its egress is to be (FollowEnclaveEgress): 15 s, so that a narrower
	// choice holds within a quarter of a minute.
	FollowInterval time.Duration
	// How often it reads the sponsor's settings file, which alone says direct, while direct isn't in force: 1 min. And how
	// long direct outlasts readings that fail: 5 min, so that a storage that is away for a moment ends no connection.
	FileInterval time.Duration
	FileHold     time.Duration
	// How long after a public exit didn't open under auto it is tried again (EnclaveEgressDestination): 10 s.
	LinkRetryInterval time.Duration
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
		ApplyTimeout:      60 * time.Second,
		FollowInterval:    15 * time.Second,
		FileInterval:      time.Minute,
		FileHold:          5 * time.Minute,
		LinkRetryInterval: 10 * time.Second,
		ProcSysPath:       "/proc/sys",
		RoutesPath:        "/proc/thread-self/net/route",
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
// names its sidecar, as every reader takes a subject's own row first (AclState.EgressMode); else the network's policy
// for tag:enclave, which overrides the enclave's own (ENC.md's reading of Q-ENC-2's answer); else the sponsor's row for
// tag:enclave-<id>; nil where none stands, and auto applies. AclState.EgressMode takes the same order (QD-1698).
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

// The enclave's egress from spec, the one in force (enclaveEgressSpecOf, nil for none), and file, the sponsor's
// settings as a reader took them (nil for none). The file holds the mode that a person approved last, at create or since,
// and the config only holds exits and none, since auto removes a row; so:
//
//	none in the file    none, whatever the config says: the file is written after a wider mode was approved and filed
//	direct in the file  direct, where the file names kind 20's effect key and no spec requires default egress
//	a spec              its mode; none for exits that name no exit yet or a mode no reader knows
//	no spec             auto; none where the file names exits, which no row names yet
func EnclaveEgressStateOf(spec *BridgeLedgerEgress, file *EnclaveSettingsFile) *EnclaveEgressState {
	state := &EnclaveEgressState{Mode: EnclaveEgressAuto}
	if spec != nil {
		state.RequireDefaultEgress = spec.RequireDefaultEgress
	}
	if file != nil && EnclaveEgressMode(file.Egress) == EnclaveEgressNone {
		state.Mode = EnclaveEgressNone
		return state
	}
	if file != nil && EnclaveEgressMode(file.Egress) == EnclaveEgressDirect && enclaveEgressEffectKeyForm(file.EgressOffEffectKey) &&
		!state.RequireDefaultEgress {
		state.Mode = EnclaveEgressDirect
		return state
	}
	if spec == nil {
		if file != nil && !slices.Contains([]EnclaveEgressMode{"", EnclaveEgressAuto, EnclaveEgressDirect}, EnclaveEgressMode(file.Egress)) {
			state.Mode = EnclaveEgressNone
		}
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

// file as a move off direct to mode leaves it, before the mode's own row is filed.
func enclaveEgressOffDirect(file *EnclaveSettingsFile, mode EnclaveEgressMode) *EnclaveSettingsFile {
	off := *file
	off.Egress, off.EgressOffEffectKey = string(mode), ""
	return &off
}

// The enclave's egress once direct ends: what holds beneath it.
func enclaveEgressUnderDirect(spec *BridgeLedgerEgress, file *EnclaveSettingsFile) *EnclaveEgressState {
	if file != nil && EnclaveEgressMode(file.Egress) == EnclaveEgressDirect {
		file = nil
	}
	return EnclaveEgressStateOf(spec, file)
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

// The enclave's egress as the sponsor's device reads it now: the specs in force for its tags, and its settings file.
func (self *EnclaveEgress) Current(ctx context.Context, enclaveId Id) (*EnclaveEgressState, *EnclaveSettingsRead, error) {
	specs, err := self.args.Filer.EgressSpecs(ctx)
	if err != nil {
		return nil, nil, err
	}
	read, err := self.args.Settings.Read(ctx, enclaveId)
	if err != nil {
		return nil, nil, err
	}
	return EnclaveEgressStateOf(enclaveEgressSpecOf(specs, enclaveId, Id{}), read.File), read, nil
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
// gate (kind 5); and then the file takes the mode, before which an enclave that was none stays none. direct refuses here:
// it is Direct's, kind 20's.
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
		if narrowed, err = self.args.Settings.Write(ctx, read, enclaveEgressOffDirect(read.File, request.Mode)); err != nil {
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
	return filed, self.keep(ctx, request.EnclaveId, request.Mode)
}

// Writes the mode that was filed into the enclave's settings file, unless another act has turned direct on since.
func (self *EnclaveEgress) keep(ctx context.Context, enclaveId Id, mode EnclaveEgressMode) error {
	for attempt := 0; ; attempt += 1 {
		read, err := self.args.Settings.Read(ctx, enclaveId)
		if err != nil {
			return err
		}
		if read.File == nil || read.File.Egress == string(mode) || EnclaveEgressMode(read.File.Egress) == EnclaveEgressDirect {
			return nil
		}
		file := *read.File
		file.Egress = string(mode)
		if _, err = self.args.Settings.Write(ctx, read, &file); err == nil || !errors.Is(err, ErrEnclaveSettingsConflict) || 0 < attempt {
			return err
		}
	}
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
// 607). Answers approval_pending's *ApprovalPendingError while the person decides.
func (self *EnclaveEgress) Direct(ctx context.Context, request *EnclaveEgressDirectRequest) error {
	return self.direct(ctx, request, nil)
}

// Refuses direct for an indexer. Its daemon reads its settings only as it starts and no vault after (EnclaveIndexerEgressFile),
// so the settings file would say direct while the enclave stays on auto.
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
	current := EnclaveEgressStateOf(enclaveEgressSpecOf(specs, enclaveId, deviceId), file)
	if current.RequireDefaultEgress || EnclaveEgressStateOf(enclaveEgressSpecOf(specs, enclaveId, Id{}), file).RequireDefaultEgress {
		return fmt.Errorf("%w: the network requires default egress for its enclaves", ErrEnclaveEgressRefused)
	}
	if current.Mode == EnclaveEgressNone && !reviewed {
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

var _ SidecarEffectStanding = (*enclaveEgressDirectEffect)(nil)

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

// ur tun's side of a mode: its default routes, IPv6's among them, through the tun to auto's or exits' destination, or off
// under none and direct (ur tun's exits; DESIGN §17.11). The block and granted prefixes stay the tun's in every mode. The
// daemon's (ENC-M14-15) wraps its tun.
type EnclaveEgressTun interface {
	SetEgress(ctx context.Context, mode EnclaveEgressMode) error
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
			if err := self.tun.SetEgress(ctx, state.Mode); err != nil {
				return fmt.Errorf("ur tun: %w", err)
			}
			return self.firewall.SetMode(ctx, state.Mode)
		}
		// the table closes first, then the routes follow
		if err := self.firewall.SetMode(ctx, state.Mode); err != nil {
			return err
		}
		if err := self.tun.SetEgress(ctx, state.Mode); err != nil {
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
	closeErr := errors.Join(self.tun.SetEgress(closeCtx, EnclaveEgressNone), self.firewall.SetMode(closeCtx, EnclaveEgressNone))
	self.log.Errorf("[enclave]the egress mode was not applied, so none holds: %v", errors.Join(err, closeErr))
	return fmt.Errorf("%w: %w", ErrEnclaveEgressNotApplied, err)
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
