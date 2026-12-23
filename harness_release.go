//go:build !ios_extension && !sidecar_http

// The person's release of exact held versions (QD-1992). The enclave may
// identify refs. Only the sponsor's device reads the versions, attributes
// them, builds the kind 24 card, and conditionally updates its own settings.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The sponsor's verified local sources. Paths are hints only. The repo,
// writer evidence and current settings must all be independently available.
type HarnessReleaseSource struct {
	Hold  *HarnessHold
	Paths []HarnessHoldPath
}

// The host obtains a separate signed decision from the person's approver.
// The actor is the run that wrote the versions, never the requesting guest.
type HarnessReleaseHost interface {
	ReleaseSource(ctx context.Context, enclaveId Id) (*HarnessReleaseSource, error)
	DecideRelease(ctx context.Context, canonical []byte, runId Id, agentId Id) (*bridge.Signed, error)
}

// The review list contains no content. The person's own approval card reads
// text from this device only while it has an outstanding decision.
type HarnessReleaseList struct {
	EnclaveId     Id                    `json:"enclave_id"`
	Name          string                `json:"name"`
	GuestId       Id                    `json:"guest_id"`
	Incarnation   uint64                `json:"incarnation"`
	Version       uint64                `json:"version"`
	Egress        string                `json:"egress"`
	DialsServices bool                  `json:"dials_services"`
	Held          []*HarnessHeldVersion `json:"held"`
}

// Only a currently installed sponsor can file this group's decision.
type HarnessRelease struct {
	host      HarnessReleaseHost
	store     *EnclaveSettingsStore
	state     func() (*ConfigState, error)
	nowMs     func() int64
	identity  func() Id
	authorize func(context.Context, *SidecarAction, *bridge.Signed) error
	installed func() bool
	pending   atomic.Pointer[harnessReleasePrepared]
}

// The local settings and view against which the person selected the refs.
type harnessReleaseCurrent struct {
	list    *HarnessReleaseList
	read    *EnclaveSettingsRead
	sponsor Id
	device  Id
	hold    *HarnessHold
	// The configuration it was judged under, and when.
	state *ConfigState
	at    time.Time
}

// What the sponsor's yes to a release rests on (harness_crossing_rights.go): the versions' own content is in its action.
func (self *harnessReleaseCurrent) facts() []harnessYesFact {
	read := self.read
	return append([]harnessYesFact{
		newHarnessYesFact(harnessYesEnclave, self.list.EnclaveId.Bytes(), self.list.GuestId.Bytes(), []byte(self.list.Name),
			binary.BigEndian.AppendUint64(nil, self.list.Incarnation)),
		newHarnessYesFact(harnessYesSponsor, self.sponsor.Bytes()),
		newHarnessYesFact(harnessYesInternet, []byte(self.list.Egress)),
		newHarnessYesFact(harnessYesServices, harnessYesBool(self.list.DialsServices)),
		newHarnessYesFact(harnessYesSettings, binary.BigEndian.AppendUint64(nil, read.Version), read.WriterSidecarId.Bytes()),
	}, harnessYesRights(self.state, self.list.GuestId, self.sponsor, self.device, self.at)...)
}

// Text exists only for a sponsor's live approval. Nothing is written in the
// release record except the selected tuples and the gate's effect key.
type harnessReleasePrepared struct {
	current  *harnessReleaseCurrent
	action   *StoredCanonicalAction
	versions []*approvalReleaseVersion
	refs     []string
}

// Recheck ownership against the signed actor and running guest independent
// of the host's hints. No tagged caller or legacy reader may file a release.
func (self *HarnessRelease) current(ctx context.Context, id Id) (*harnessReleaseCurrent, error) {
	if self == nil || self.installed == nil || !self.installed() || id == (Id{}) {
		return nil, ErrHarnessHoldUnavailable
	}
	place, err := self.store.place()
	if err != nil {
		return nil, err
	}
	if place.sidecarId != self.identity() || !place.authority.ConfigWriter(place.sidecarId, place.memberId) ||
		!place.authority.ApprovalCapable(place.sidecarId) {
		return nil, ErrSidecarGateDenied
	}
	read, err := self.store.readAt(ctx, place, id)
	if err != nil {
		return nil, err
	}
	file := read.File
	if file == nil || file.Role != "agents" || len(file.Incarnations) == 0 {
		return nil, ErrHarnessHoldUnavailable
	}
	guest := file.Incarnations[len(file.Incarnations)-1]
	if guest == nil || guest.Step != EnclaveStepRunning || guest.SidecarId == nil || *guest.SidecarId == (Id{}) {
		return nil, ErrHarnessHoldUnavailable
	}
	state, err := self.state()
	if err != nil {
		return nil, err
	}
	if state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) || state.Suspended(place.sidecarId) || state.Suspended(*guest.SidecarId) {
		return nil, ErrSidecarGateDenied
	}
	now := self.nowMs()
	actor, standing := state.standingSidecar(place.sidecarId, now)
	member, ok := configRowMember(actor)
	if !standing || !ok || member != place.memberId || configRowEnclave(actor) {
		return nil, ErrSidecarGateDenied
	}
	row, standing := state.standingSidecar(*guest.SidecarId, now)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || !admission.Agents || admission.MemberId != member || admission.EnclaveTagId != EnclaveIdTagAtom(id) {
		return nil, ErrSidecarGateDenied
	}
	bootstrap, err := ParseEnclaveBootstrap(guest.Bootstrap, self.store.settings.Formats)
	if err != nil || !bytes.Equal(bootstrap.GetNetworkId(), state.NetworkId().Bytes()) ||
		bytes.Equal(bootstrap.GetSidecarId(), guest.SidecarId.Bytes()) {
		return nil, ErrHarnessHoldUnavailable
	}
	source, err := self.host.ReleaseSource(ctx, id)
	if err != nil {
		return nil, err
	}
	if source == nil || source.Hold == nil {
		return nil, ErrHarnessHoldUnavailable
	}
	view, err := source.Hold.view(ctx)
	if err != nil {
		return nil, err
	}
	if view.SponsorId != place.memberId || view.EnclaveId != id || view.DeviceId != *guest.SidecarId || view.Incarnation != guest.Incarnation ||
		view.Settings.Version != read.Version || view.Settings.WriterSidecarId != read.WriterSidecarId {
		return nil, ErrEnclaveSettingsConflict
	}
	// Use the actual sponsor's read throughout the inventory walk.
	local := *view
	local.Settings = read
	hold := *source.Hold
	hold.Observe = func(context.Context) (*HarnessHoldView, error) { return &local, nil }
	held, err := hold.Held(ctx, source.Paths)
	if err != nil {
		return nil, err
	}
	return &harnessReleaseCurrent{read: read, hold: &hold, state: state, at: time.UnixMilli(now), sponsor: place.memberId, device: place.sidecarId,
		list: &HarnessReleaseList{EnclaveId: id, Name: file.Name, GuestId: *guest.SidecarId, Incarnation: guest.Incarnation,
			Version: read.Version, Egress: view.Egress, DialsServices: view.DialsServices, Held: held}}, nil
}

// The person sees metadata, including unreleasable unknown versions.
func (self *HarnessRelease) Held(ctx context.Context, id Id) (*HarnessReleaseList, error) {
	current, err := self.current(ctx, id)
	if err != nil {
		return nil, err
	}
	return current.list, nil
}

// Match the selected device and reject an incomplete or ambiguous inventory.
// Missing provenance remains visible. It grants no right to release.
func (self *HarnessReleaseList) Matches(name string, id Id) bool {
	if self == nil || id == (Id{}) || id != self.EnclaveId || name == "" || name != self.Name ||
		self.GuestId == (Id{}) || self.Incarnation == 0 || self.Version == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, held := range self.Held {
		if held == nil || held.Version == 0 || !(HarnessHoldPath{RepoId: held.RepoId, Path: held.Path}).valid() ||
			held.Ref != held.HarnessHoldVersion.Ref() || seen[held.Ref] {
			return false
		}
		seen[held.Ref] = true
	}
	return true
}

// Unknown provenance stays held, including after the person confirms.
func (self *HarnessHeldVersion) CanReview() bool {
	return self != nil && self.PushId != (Id{}) && self.Attributed && self.ProvenanceKnown && self.Tainted &&
		self.WriterId != (Id{}) && self.AgentId != (Id{}) && self.RunId != (Id{})
}

// Accept only distinct refs in the displayed inventory from a single
// authenticated writer, agent and run. Never expand an empty selection.
func (self *HarnessReleaseList) Select(refs []string) ([]*HarnessHeldVersion, error) {
	if self == nil || !self.Matches(self.Name, self.EnclaveId) || len(refs) == 0 || len(refs) > DefaultApprovalComputeRenderSettings().ListMaxCount {
		return nil, ErrHarnessHoldUnavailable
	}
	available := map[string]*HarnessHeldVersion{}
	for _, version := range self.Held {
		available[version.Ref] = version
	}
	selected := make([]*HarnessHeldVersion, 0, len(refs))
	for _, ref := range refs {
		version := available[ref]
		if !version.CanReview() {
			return nil, ErrHarnessHoldUnavailable
		}
		if len(selected) != 0 && (version.RunId != selected[0].RunId || version.AgentId != selected[0].AgentId || version.WriterId != selected[0].WriterId) {
			return nil, ErrHarnessHoldUnavailable
		}
		delete(available, ref)
		selected = append(selected, version)
	}
	return selected, nil
}

// The proof on the exact read must still bind this writer and run. The
// untrusted bytes never come from a command, model or guest request.
func (self *harnessReleaseCurrent) readVersion(ctx context.Context, held *HarnessHeldVersion) (*approvalReleaseVersion, []RunTaintReason, error) {
	limit := DefaultApprovalComputeRenderSettings().TextMaxByteCount
	data, info, err := harnessHoldContent(ctx, self.hold.Repo(held.RepoId), held.HarnessHoldVersion, held.WriterId, held.PushId, int64(limit))
	if err != nil {
		return nil, nil, err
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 || info.Provenance == nil || !info.Provenance.Tainted {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	proof := self.hold.writer(ctx, HarnessHoldPath{RepoId: held.RepoId, Path: held.Path}, &EvsHistoryVersion{Version: held.Version, PushId: info.PushId, SignerSidecarId: info.SignerSidecarId, Provenance: info.Provenance})
	if proof == nil || proof.AgentId != held.AgentId || proof.RunId != held.RunId || proof.SponsorId != self.sponsor || len(proof.TaintReasons) == 0 {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	return &approvalReleaseVersion{RepoId: held.RepoId, PushId: held.PushId, Path: held.Path, Version: held.Version, WriterId: held.WriterId,
		AgentId: held.AgentId, RunId: held.RunId, Tainted: true, Text: string(data)}, slices.Clone(proof.TaintReasons), nil
}

// Recreate the exact group and field 46 hash. Only a current eligible
// release may proceed to a personal decision.
func (self *HarnessRelease) prepare(ctx context.Context, id Id, refs []string) (*harnessReleasePrepared, error) {
	current, err := self.current(ctx, id)
	if err != nil {
		return nil, err
	}
	selected, err := current.list.Select(refs)
	if err != nil {
		return nil, err
	}
	file := current.read.File
	if len(file.Released)+len(selected) > self.store.settings.SettingsReleasedMaxCount {
		return nil, ErrEnclaveSettingsInvalid
	}
	mode, ok := enclaveEgressBridgeMode(EnclaveEgressMode(current.list.Egress))
	egress := uint32(mode)
	if current.list.Egress == string(EnclaveEgressDirect) {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrHarnessHoldUnavailable
	}
	prepared := &harnessReleasePrepared{current: current, refs: slices.Clone(refs)}
	fields := &protocol.SendFields{}
	var text strings.Builder
	var reasons []string
	for _, held := range selected {
		version, taint, err := current.readVersion(ctx, held)
		if err != nil {
			return nil, err
		}
		for _, reason := range taint {
			if reason == "" {
				return nil, ErrHarnessHoldUnavailable
			}
			if !slices.Contains(reasons, string(reason)) {
				reasons = append(reasons, string(reason))
			}
		}
		prepared.versions = append(prepared.versions, version)
		fields.Refs = append(fields.Refs, &protocol.RefFields{RepoId: version.RepoId.Bytes(), Path: version.Path, Version: version.Version})
		text.WriteString(version.Text)
		text.WriteByte('\n')
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	prepared.action, err = NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute, Tool: harnessReleaseTool, Subject: current.list.GuestId.Bytes(),
		Send: fields, BodySha256: digest[:], EgressMode: egress, TaintReasons: reasons,
		Enclave: &protocol.EnclaveFields{EnclaveId: id.Bytes(), Name: file.Name, Incarnation: current.list.Incarnation, Provider: file.Provider,
			Shape: file.Shape, Label: file.Label},
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{Text: text.String()}, nil),
	})
	if err != nil {
		return nil, err
	}
	return prepared, nil
}

// No untrusted body is returned to a different request or a different
// device. The approver gets a copy and cannot modify the checked effect.
func (self *HarnessRelease) approvalReleaseVersions(request *StoredApprovalRequest) ([]*approvalReleaseVersion, error) {
	prepared := self.pending.Load()
	if prepared == nil || !self.installed() || request == nil || request.Request == nil || request.Action == nil ||
		!bytes.Equal(request.Action.Bytes, prepared.action.Bytes) || !bytes.Equal(request.Request.GetCanonicalAction(), prepared.action.Bytes) ||
		!bytes.Equal(request.Request.GetRequesterSidecarId(), prepared.current.device.Bytes()) ||
		!bytes.Equal(request.Request.GetRunId(), prepared.versions[0].RunId.Bytes()) ||
		!bytes.Equal(request.Request.GetAgentId(), prepared.versions[0].AgentId.Bytes()) {
		return nil, ErrHarnessHoldUnavailable
	}
	versions := make([]*approvalReleaseVersion, 0, len(prepared.versions))
	for _, version := range prepared.versions {
		copy := *version
		versions = append(versions, &copy)
	}
	return versions, nil
}

// Compare the selected metadata again before reading a signed action.
// The caller must supply the original list and a nonempty explicit subset.
func (self *HarnessRelease) Release(ctx context.Context, list *HarnessReleaseList, refs []string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarGateDenied
	}
	selected, err := list.Select(refs)
	if err != nil {
		return err
	}
	prepared, err := self.prepare(ctx, list.EnclaveId, refs)
	if err != nil {
		return err
	}
	current := prepared.current.list
	if list.Name != current.Name || list.GuestId != current.GuestId || list.Incarnation != current.Incarnation ||
		list.Version != current.Version || list.Egress != current.Egress || list.DialsServices != current.DialsServices {
		return ErrEnclaveSettingsConflict
	}
	fresh, err := current.Select(refs)
	if err != nil {
		return err
	}
	for i, reviewed := range selected {
		if *fresh[i] != *reviewed {
			return ErrEnclaveSettingsConflict
		}
	}
	first := prepared.versions[0]
	action, err := NewSidecarAction(prepared.action, SidecarRiskNormal, SidecarRiskNormal, &first.RunId, &first.AgentId)
	if err != nil {
		return err
	}
	if !self.pending.CompareAndSwap(nil, prepared) {
		return ErrEnclaveSettingsConflict
	}
	defer self.pending.CompareAndSwap(prepared, nil)
	decision, err := self.host.DecideRelease(ctx, bytes.Clone(prepared.action.Bytes), first.RunId, first.AgentId)
	if err != nil {
		return err
	}
	if decision == nil {
		return ErrSidecarGateDenied
	}
	action.Effect = &harnessReleaseEffect{owner: self, prepared: prepared}
	if err := self.authorize(ctx, action, decision); err != nil {
		return err
	}
	// the gate answers nil for a use it recorded, whatever became of it: a release that did not happen says so
	if outcome := action.Outcome; outcome == nil {
		return ErrSidecarEffectNotDone
	} else if outcome.State == ApprovalOutcomeNotDone {
		return fmt.Errorf("%w: what you approved changed before it was released, so it is still held; read it again and release it: %w",
			ErrEnclaveSettingsConflict, cmp.Or(outcome.Err, ErrSidecarEffectNotDone))
	} else if outcome.State != ApprovalOutcomeDone {
		return cmp.Or(outcome.Err, ErrSidecarEffectNotDone)
	}
	return nil
}

// One conditional sponsor write under the matching gate spend.
type harnessReleaseEffect struct {
	owner    *HarnessRelease
	prepared *harnessReleasePrepared
}

// The person may review and release the same versions again after a use that wrote nothing (SidecarReaskedEffect).
func (self *harnessReleaseEffect) AsksAgain() bool { return true }

// Recheck the exact content and current actor just before the write, at
// the newest verified state. A change of anything the decision rests on
// needs a new review. No retries can transfer the decision.
func (self *harnessReleaseEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	previous := self.prepared
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || !harnessPersonSpend(spend, previous.action.Bytes, previous.current.device, previous.current.sponsor) ||
		len(effectKey) != sha256.Size {
		return nil, ErrSidecarEffectNotDone
	}
	id := previous.current.list.EnclaveId
	fresh, err := self.owner.prepare(ctx, id, previous.refs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	if changed := harnessYesChanged(previous.current.facts(), fresh.current.facts()); 0 < len(changed) {
		return nil, &harnessYesChangedError{what: changed}
	}
	if !bytes.Equal(fresh.action.Bytes, previous.action.Bytes) {
		return nil, &harnessYesChangedError{what: []string{harnessYesVersions}}
	}
	if fresh.current.device != previous.current.device ||
		fresh.current.sponsor != previous.current.sponsor || fresh.current.read.Version != previous.current.read.Version ||
		fresh.current.list.DialsServices != previous.current.list.DialsServices || fresh.current.read.vaultId != previous.current.read.vaultId ||
		fresh.current.read.WriterSidecarId != previous.current.read.WriterSidecarId ||
		fresh.current.read.base != previous.current.read.base ||
		!slices.EqualFunc(fresh.versions, previous.versions, func(a, b *approvalReleaseVersion) bool { return *a == *b }) {
		return nil, ErrSidecarEffectNotDone
	}
	read := fresh.current.read
	key := hex.EncodeToString(effectKey)
	file := *read.File
	file.Released = slices.Clone(file.Released)
	for _, version := range fresh.versions {
		file.Released = append(file.Released, &EnclaveReleasedVersion{RepoId: version.RepoId, Path: version.Path, Version: version.Version, EffectKey: key})
	}
	if _, err := self.owner.store.Write(ctx, read, &file); err != nil {
		if errors.Is(err, ErrEnclaveSettingsConflict) || errors.Is(err, ErrEnclaveSettingsWriter) || errors.Is(err, ErrEnclaveSettingsInvalid) {
			return nil, ErrSidecarEffectNotDone
		}
		return nil, err
	}
	return []byte(key), nil
}

// Reconciliation accepts only a complete group written under one effect
// key. An omitted receipt or an unreadable record stays uncertain.
func (self *HarnessRelease) lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil || len(effectKey) != sha256.Size || !self.installed() {
		return uncertain, nil
	}
	action := stored.Action
	refs := action.GetSend().GetRefs()
	if action.GetKind() != uint32(SidecarActionTaintedSend) || action.GetTool() != harnessReleaseTool || len(refs) == 0 {
		return uncertain, nil
	}
	id, err := IdFromBytes(action.GetEnclave().GetEnclaveId())
	if err != nil {
		return uncertain, nil
	}
	read, err := self.store.Read(ctx, id)
	if err != nil || read.File == nil {
		return uncertain, nil
	}
	key := hex.EncodeToString(effectKey)
	present := map[HarnessHoldVersion]bool{}
	for _, entry := range read.File.Released {
		if entry != nil && entry.EffectKey == key {
			present[HarnessHoldVersion{RepoId: entry.RepoId, Path: entry.Path, Version: entry.Version}] = true
		}
	}
	if len(present) != len(refs) {
		return uncertain, nil
	}
	for _, ref := range refs {
		repoId, err := IdFromBytes(ref.GetRepoId())
		version := HarnessHoldVersion{RepoId: repoId, Path: ref.GetPath(), Version: ref.GetVersion()}
		if err != nil || !present[version] {
			return uncertain, nil
		}
		delete(present, version)
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(key)}, nil
}

// Installed by the enclave controller on the sponsor's device, together
// with its own settings store. Never replace the common kind 24 dispatcher.
func (self *Sidecar) installHarnessRelease(store *EnclaveSettingsStore, host HarnessReleaseHost) (func(), error) {
	client, err := self.EnclaveClient()
	if err != nil {
		return nil, err
	}
	if store == nil || host == nil {
		return nil, ErrHarnessHoldUnavailable
	}
	release := &HarnessRelease{
		store: store, host: host, state: self.verifiedConfigState, authorize: self.Authorize,
		nowMs: func() int64 { return self.clock.Now().UnixMilli() },
		identity: func() Id {
			if identity := self.currentIdentity(); identity != nil {
				return identity.SidecarId
			}
			return Id{}
		},
	}
	release.installed = func() bool { return client.release.Load() == release }
	if !client.release.CompareAndSwap(nil, release) {
		return nil, ErrEnclaveSettingsConflict
	}
	unregister := self.RegisterTaintedSendLookup([]string{harnessReleaseTool}, release.lookup)
	return func() {
		if client.release.CompareAndSwap(release, nil) {
			unregister()
		}
	}, nil
}

// The current controller is unavailable until real verified sources exist.
func (self *Sidecar) HarnessRelease() (*HarnessRelease, error) {
	client, err := self.EnclaveClient()
	if err != nil {
		return nil, err
	}
	if release := client.release.Load(); release != nil {
		return release, nil
	}
	// An own-cloud enclave also has a sponsor, even before a broker
	// catalog is available. Bind its local release reader independently.
	client.launchLock.Lock()
	defer client.launchLock.Unlock()
	if release := client.release.Load(); release != nil {
		return release, nil
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, ErrHarnessHoldUnavailable
	}
	if _, err := store.place(); err != nil {
		return nil, err
	}
	if _, err := self.installHarnessRelease(store, &harnessDeviceRelease{owner: self, store: store}); err != nil {
		return nil, err
	}
	return client.release.Load(), nil
}

// A synchronous render only reads the local verified preview. No remote
// lookup or arbitrary file read can be triggered by rendering an action.
func (self *sidecarApprovalDisclosureLines) approvalReleaseVersions(request *StoredApprovalRequest) ([]*approvalReleaseVersion, error) {
	release, err := self.sidecar.HarnessRelease()
	if err != nil {
		return nil, err
	}
	return release.approvalReleaseVersions(request)
}
