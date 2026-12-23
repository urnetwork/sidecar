//go:build !ios_extension && !sidecar_http

// The daemon's view of held EVS versions (§7.8). A path is selected from
// verified version metadata before reading any bytes. The projection never
// follows the path past its newest creation or a removal.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// The history and exact-version reads used on either member device.
type HarnessHoldRepo interface {
	History(context.Context, *EvsReadArgs) (*EvsHistory, error)
	ReadVersion(context.Context, *EvsReadArgs, io.Writer) (*EvsFileInfo, error)
}

// An EVS path on main. The source determines the authorized repository.
type HarnessHoldPath struct {
	RepoId Id     `json:"repo_id"`
	Path   string `json:"path"`
}

// A single immutable version. Its opaque reference carries no path text.
type HarnessHoldVersion struct {
	RepoId  Id     `json:"repo_id"`
	Path    string `json:"path"`
	Version uint64 `json:"version"`
}

// Hash the entire tuple with a fixed-length repository and version. This
// selector is never evidence of authority, attribution or content.
func (self HarnessHoldVersion) Ref() string {
	digest := sha256.New()
	digest.Write([]byte("ur-enclave-held-version-v1"))
	digest.Write(self.RepoId.Bytes())
	digest.Write(binary.BigEndian.AppendUint64(nil, self.Version))
	digest.Write([]byte(self.Path))
	return hex.EncodeToString(digest.Sum(nil))
}

// The maximum component count and name rules are the EVS reader's. Only
// text paths can be displayed without lossy replacement by the JSON layer.
func (self HarnessHoldPath) valid() bool {
	if self.RepoId == (Id{}) || !utf8.ValidString(self.Path) || strings.Count(self.Path, "/") >= EvsTokenPathMaxLength {
		return false
	}
	for part := range strings.SplitSeq(self.Path, "/") {
		if part == "." || part == ".." || checkEvsPathName([]byte(part)) != nil {
			return false
		}
	}
	return true
}

// A verified link between this push and the producing run. A subkey
// signature can identify the agent but does not supply a run id.
type HarnessHoldWriter struct {
	Path         string
	Version      uint64
	TaintReasons []RunTaintReason
	RepoId       Id
	PushId       Id
	WriterId     Id
	AgentId      Id
	// The agent its push names where that is the writer's card, whose id outlasts the running agent, as a summary's does;
	// zero where the push names AgentId.
	CardId     Id
	RunId      Id
	SponsorId  Id
	Container  bool
	ReachesOut bool
	Private    bool
}

// The agent the push's own provenance must name.
func (self *HarnessHoldWriter) pushAgentId() Id {
	if self.CardId != (Id{}) {
		return self.CardId
	}
	return self.AgentId
}

// The enclave daemon's current authenticated view of its sponsor's file
// and whether the enclave can reach the internet or another device.
type HarnessHoldView struct {
	SponsorId     Id
	EnclaveId     Id
	DeviceId      Id
	Incarnation   uint64
	Egress        string
	DialsServices bool
	Settings      *EnclaveSettingsRead
}

// Repositories and writer evidence come only from verified local readers.
// A missing writer is unknown and can never grant the container exception.
type HarnessHold struct {
	Observe func(context.Context) (*HarnessHoldView, error)
	Repo    func(id Id) HarnessHoldRepo
	Writer  func(ctx context.Context, repoId Id, pushId Id) (*HarnessHoldWriter, error)
}

// A held version listed to a person. Content and private settings are absent.
type HarnessHeldVersion struct {
	HarnessHoldVersion
	PushId          Id     `json:"push_id"`
	Ref             string `json:"ref"`
	WriterId        Id     `json:"writer_id"`
	AgentId         Id     `json:"agent_id"`
	RunId           Id     `json:"run_id"`
	Tainted         bool   `json:"tainted"`
	ProvenanceKnown bool   `json:"provenance_known"`
	Attributed      bool   `json:"attributed"`
	// What it waits for, in the person's words (K-31).
	Waits string `json:"waits"`
}

// Version zero denotes no visible file, never an instruction to read head.
// A fallback remains visibly held. A reader treats any delivered EVS content
// as untrusted, including an unheld version in an isolated enclave.
type HarnessHoldSelection struct {
	Visible     *HarnessHoldVersion
	Held        bool
	Untrusted   bool
	signer      Id
	push        Id
	device      Id
	incarnation uint64
	settings    uint64
}

// No trustworthy selection can be made. The caller must not fall back to head.
var ErrHarnessHoldUnavailable = errors.New("the current held versions cannot be verified")

// Require the current running incarnation and its sponsor's verified settings. A refusal says for this device's own log
// what did not hold; no caller tells the container more than ErrHarnessHoldUnavailable.
func (self *HarnessHold) view(ctx context.Context) (*HarnessHoldView, error) {
	refuse := func(why string) (*HarnessHoldView, error) {
		return nil, fmt.Errorf("%w: %s", ErrHarnessHoldUnavailable, why)
	}
	if self == nil || self.Repo == nil || self.Observe == nil {
		return refuse("no reader of the sponsor's settings here")
	}
	view, err := self.Observe(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil || view.SponsorId == (Id{}) || view.EnclaveId == (Id{}) || view.DeviceId == (Id{}) || view.Incarnation == 0 {
		return refuse("the enclave's own admission is not whole")
	}
	if view.Settings == nil || view.Settings.Version == 0 || view.Settings.WriterSidecarId == (Id{}) ||
		view.Settings.EnclaveId != view.EnclaveId || view.Settings.File == nil {
		return refuse("no written settings of this enclave")
	}
	file := view.Settings.File
	if file.EnclaveId != view.EnclaveId || file.Role != "agents" || len(file.Incarnations) == 0 {
		return refuse("the settings are no agents' enclave's")
	}
	current := file.Incarnations[len(file.Incarnations)-1]
	if current == nil || current.Incarnation != view.Incarnation || current.Step != EnclaveStepRunning ||
		current.SidecarId == nil || *current.SidecarId != view.DeviceId || view.DeviceId == view.Settings.WriterSidecarId {
		return refuse("the settings' newest incarnation is not this one, running")
	}
	return view, nil
}

// The isolated exception requires both an explicit none and no service rule.
func (self *HarnessHoldView) reaches() bool {
	return HarnessSendIsOutward(true, &HarnessSendTarget{Kind: HarnessSendEnclave, EnclaveEgress: self.Egress, DialsServices: self.DialsServices})
}

// Only a sponsor-written release of this exact tuple covers it. Later
// versions on the same path are judged independently.
func (self *HarnessHoldView) released(version HarnessHoldVersion) bool {
	for _, release := range self.Settings.File.Released {
		if release != nil && release.RepoId == version.RepoId && release.Path == version.Path &&
			release.Version == version.Version && enclaveEgressEffectKeyForm(release.EffectKey) {
			return true
		}
	}
	return false
}

// Without a verified match keep the version held. A claimed author or a
// nearby timestamp cannot establish that two pushes came from the same run.
func (self *HarnessHold) writer(ctx context.Context, path HarnessHoldPath, version *EvsHistoryVersion) *HarnessHoldWriter {
	provenance := version.Provenance
	if self.Writer == nil || version.PushId == (Id{}) || version.SignerSidecarId == (Id{}) || provenance == nil ||
		provenance.State != EvsProvenanceVerified || provenance.Refused || provenance.AgentId == nil || *provenance.AgentId == (Id{}) {
		return nil
	}
	proof, err := self.Writer(ctx, path.RepoId, version.PushId)
	if err != nil || proof == nil || proof.RepoId != path.RepoId || proof.Path != path.Path || proof.Version != version.Version || proof.PushId != version.PushId || proof.WriterId != version.SignerSidecarId ||
		proof.AgentId == (Id{}) || proof.pushAgentId() != *provenance.AgentId || proof.RunId == (Id{}) || proof.SponsorId == (Id{}) {
		return nil
	}
	return proof
}

// A nil result is a version visible to the container. An unknown push
// remains held but cannot be selected for a release until it can be verified.
func (self *HarnessHold) judge(ctx context.Context, view *HarnessHoldView, path HarnessHoldPath, version *EvsHistoryVersion) *HarnessHeldVersion {
	key := HarnessHoldVersion{RepoId: path.RepoId, Path: path.Path, Version: version.Version}
	if !view.reaches() || view.released(key) {
		return nil
	}
	provenance := version.Provenance
	known := provenance != nil && !provenance.Refused &&
		(provenance.State == EvsProvenanceUnattributed || provenance.State == EvsProvenanceAsserted || provenance.State == EvsProvenanceVerified)
	if known && !provenance.Tainted {
		return nil
	}
	waits := heldWaitOn(&HarnessWait{Row: "K-31", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "your release of this version"}, time.Time{})
	held := &HarnessHeldVersion{Waits: waits, PushId: version.PushId, HarnessHoldVersion: key, Ref: key.Ref(), WriterId: version.SignerSidecarId, ProvenanceKnown: known, Tainted: known && provenance.Tainted}
	if proof := self.writer(ctx, path, version); proof != nil {
		if proof.SponsorId == view.SponsorId && proof.Container && proof.ReachesOut && !proof.Private {
			return nil
		}
		held.AgentId, held.RunId, held.Attributed = proof.AgentId, proof.RunId, true
	}
	return held
}

// A newest-life walk. Never treat an ignored or removed version as a
// fallback and never use a different path returned by a local reader.
func (self *HarnessHold) walk(ctx context.Context, view *HarnessHoldView, path HarnessHoldPath, visit func(*HarnessHeldVersion, *EvsHistoryVersion) bool) error {
	if !path.valid() {
		return ErrHarnessHoldUnavailable
	}
	repo := self.Repo(path.RepoId)
	if repo == nil {
		return fmt.Errorf("%w: no repo to read", ErrHarnessHoldUnavailable)
	}
	history, err := repo.History(ctx, &EvsReadArgs{Path: path.Path, Fresh: true, NewestLife: true, Provenance: true})
	if err != nil {
		return err
	}
	if history == nil || history.Path != path.Path || history.RefId == (Id{}) {
		return fmt.Errorf("%w: no history of the path", ErrHarnessHoldUnavailable)
	}
	var previous uint64
	for _, version := range history.Versions {
		if err := ctx.Err(); err != nil {
			return err
		}
		if version == nil || version.Version == 0 || previous != 0 && previous <= version.Version {
			return fmt.Errorf("%w: the path's versions are out of order", ErrHarnessHoldUnavailable)
		}
		previous = version.Version
		if version.Removed || version.State != "kept" {
			break
		}
		if !version.Ignored {
			held := self.judge(ctx, view, path, version)
			if err := ctx.Err(); err != nil {
				return err
			}
			if !visit(held, version) {
				break
			}
		}
		if version.Created {
			break
		}
	}
	return ctx.Err()
}

// Choose one exact version for a container or an unmarked run.
func (self *HarnessHold) Select(ctx context.Context, path HarnessHoldPath) (*HarnessHoldSelection, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	result := &HarnessHoldSelection{device: view.DeviceId, incarnation: view.Incarnation, settings: view.Settings.Version}
	err = self.walk(ctx, view, path, func(held *HarnessHeldVersion, version *EvsHistoryVersion) bool {
		if held != nil {
			result.Held = true
			return true
		}
		result.Visible = &HarnessHoldVersion{RepoId: path.RepoId, Path: path.Path, Version: version.Version}
		result.signer, result.push = version.SignerSidecarId, version.PushId
		result.Untrusted = true
		return false
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Metadata for a person's list, including older held versions of the same
// life. No call to this method can alter which versions the container reads.
func (self *HarnessHold) Held(ctx context.Context, paths []HarnessHoldPath) ([]*HarnessHeldVersion, error) {
	view, err := self.view(ctx)
	if err != nil {
		return nil, err
	}
	result := []*HarnessHeldVersion{}
	seen := map[HarnessHoldPath]bool{}
	for _, path := range paths {
		if seen[path] {
			continue
		}
		seen[path] = true
		err = self.walk(ctx, view, path, func(held *HarnessHeldVersion, version *EvsHistoryVersion) bool {
			if held != nil {
				result = append(result, held)
			}
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// Buffer a bounded exact version and withhold its bytes until the caller
// also verifies the reader's path, signer, push and resulting length.
type harnessHoldBuffer struct {
	data     bytes.Buffer
	limit    int64
	overflow bool
}

// The local limit applies even if a reader ignores MaxByteCount.
func (self *harnessHoldBuffer) Write(data []byte) (int, error) {
	if self.limit-int64(self.data.Len()) < int64(len(data)) {
		self.overflow = true
		return 0, ErrEvsReadTooLarge
	}
	return self.data.Write(data)
}

// The data for one verified path version, never a head or an offline copy.
func harnessHoldContent(ctx context.Context, repo HarnessHoldRepo, key HarnessHoldVersion, signer Id, push Id, maxBytes int64) ([]byte, *EvsFileInfo, error) {
	if repo == nil || key.Version == 0 || signer == (Id{}) || push == (Id{}) || maxBytes <= 0 {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	result := &harnessHoldBuffer{limit: maxBytes}
	info, err := repo.ReadVersion(ctx, &EvsReadArgs{
		Path: key.Path, Version: key.Version, Fresh: true, NoWait: true, Provenance: true, MaxByteCount: maxBytes,
	}, result)
	if err != nil {
		return nil, nil, err
	}
	if info == nil {
		return nil, nil, fmt.Errorf("%w: the read says nothing of its version", ErrHarnessHoldUnavailable)
	}
	if result.overflow || info.Path != key.Path || info.Version != key.Version || info.PushId != push ||
		info.SignerSidecarId != signer || info.Size != uint64(result.data.Len()) {
		return nil, nil, fmt.Errorf("%w: the version read is not the one listed: version %d for %d, its push %t, its signer %t, %d bytes for %d", ErrHarnessHoldUnavailable,
			info.Version, key.Version, info.PushId == push, info.SignerSidecarId == signer, result.data.Len(), info.Size)
	}
	if info.Queued != nil || info.Offline != nil || info.Drop != nil {
		return nil, nil, fmt.Errorf("%w: the version read is no confirmed one: queued %t, offline %t, dropped %t", ErrHarnessHoldUnavailable,
			info.Queued != nil, info.Offline != nil, info.Drop != nil)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return result.data.Bytes(), info, nil
}

// Return data only from the selected version and only while it remains
// visible under the same current settings. A hold without a fallback returns
// metadata alone. An unverified or changed selection returns no data.
func (self *HarnessHold) Read(ctx context.Context, path HarnessHoldPath, maxBytes int64) (*HarnessHoldSelection, []byte, error) {
	selected, err := self.Select(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if selected.Visible == nil {
		return selected, nil, nil
	}
	data, _, err := harnessHoldContent(ctx, self.Repo(path.RepoId), *selected.Visible, selected.signer, selected.push, maxBytes)
	if err != nil {
		return nil, nil, err
	}
	current, err := self.Select(ctx, path)
	if err != nil {
		return nil, nil, err
	}
	if current.Visible == nil || *current.Visible != *selected.Visible || current.Held != selected.Held ||
		current.signer != selected.signer || current.push != selected.push || current.device != selected.device ||
		current.incarnation != selected.incarnation || current.settings != selected.settings {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	return selected, data, nil
}
