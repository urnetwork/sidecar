//go:build !ios_extension && !sidecar_http

// The sealed companion to a native enclave claim (§24.7, QD-2227).
// No prompt, transcript, credentials or unfinished action travels with it.
// The ordinary claim remains the sole lease and has its original format.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// A device signs one exact run and launch scope in the sponsor's vault.
// Unsupported scopes stay closed even when their history is readable.
type sessionEnclaveRun struct {
	Format        int
	Network       Id
	Vault         Id
	Member        Id
	Enclave       Id
	Incarnation   uint64
	Holder        Id
	Run           Id
	Claim         [sha256.Size]byte
	Agent         Id
	Card          Id
	Name          AgentName
	Started       time.Time
	Parent        AgentName
	ParentAgent   *Id
	Program       *Id
	Model         string
	Depth         int
	Tools         []string
	Budget        *HarnessBudget
	MaxTurnCount  int
	PlanFirst     bool
	SingleAttempt bool
	Deadline      time.Time
	Tainted       bool
	Marks         HarnessMark
	Restricted    bool
}

// Keep the existing denial of the whole session-claims family for tools.
const sessionEnclaveDirectory = "session-claims/enclave"

// Bind the lease without copying its secret.
func sessionEnclaveClaim(claim sessionClaim) [sha256.Size]byte {
	data, _ := json.Marshal(claim)
	return sha256.Sum256(data)
}

// Scope the write to the same enrollment and current store as the claim.
func (self *sessionClaimVault) putEnclaveRun(ctx context.Context, held *sessionEnclaveRun, expected uint64, limit int) (uint64, error) {
	if held == nil || held.Holder != self.device || held.Run == (Id{}) || self.attached != nil ||
		held.Vault != self.repo.RepoId() || held.Network != self.repo.Client().NetworkId() || !self.current(true) {
		return 0, ErrSessionClaimUnavailable
	}
	data, err := json.Marshal(held)
	if err != nil || len(data) > limit || ctx.Err() != nil {
		return 0, ErrSessionClaimUnavailable
	}
	ctx, _ = self.repo.Client().http.withQueueEndpoint(ctx)
	versioning := EvsVersioningKeepSetting
	if self.repo.Client().Format2Admitted() {
		versioning = EvsVersioningOff
	}
	result, err := self.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: sessionEnclaveDirectory + "/" + held.Run.String(), Content: bytes.NewReader(data),
		IfVersion: &expected, Options: &EvsWriteOptions{Versioning: versioning},
	}}})
	if err != nil || result == nil || len(result.PathVersions) != 1 || result.PathVersions[0] <= expected ||
		ctx.Err() != nil || !self.current(true) {
		return 0, ErrSessionClaimUnavailable
	}
	return result.PathVersions[0], nil
}

// The release has a separate, bounded opportunity to remove evidence of
// an open run. A failed claim read does not turn a close into a loss.
func (self *harnessSessionLease) retireEnclaveRun() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
	defer stop()
	self.vault.dropEnclaveRun(ctx, self.claim.RunId, self.enclaveVersion)
}

// A stale cleanup can never remove a newer holder's witness. A stale
// witness on its own cannot grant a transfer after release.
func (self *sessionClaimVault) dropEnclaveRun(ctx context.Context, run Id, version uint64) {
	if version == 0 || self.attached != nil || ctx.Err() != nil || !self.current(true) {
		return
	}
	ctx, _ = self.repo.Client().http.withQueueEndpoint(ctx)
	_, _ = self.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: sessionEnclaveDirectory + "/" + run.String(), Remove: true, IfVersion: &version,
	}}})
}

// Require one canonical document at a fresh, unfiltered head. A listing
// is discovery only. Neither a path nor a card name authenticates a run.
func (self *sessionClaimVault) enclaveRun(ctx context.Context, run Id, limit int) (*sessionEnclaveRun, uint64, error) {
	if run == (Id{}) || limit <= 0 || self.attached != nil || !self.current(false) {
		return nil, 0, ErrSessionClaimUnavailable
	}
	ctx, _ = self.repo.Client().http.withQueueEndpoint(ctx)
	buffer := &approvalNoticeBuffer{limit: limit}
	info, err := self.repo.ReadHead(ctx, &EvsReadArgs{Path: sessionEnclaveDirectory + "/" + run.String(),
		MaxByteCount: int64(limit), Fresh: true, NoWait: true}, buffer)
	if ctx.Err() != nil || !self.current(false) {
		return nil, 0, ErrSessionClaimUnavailable
	}
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, 0, nil
	}
	var held sessionEnclaveRun
	if err != nil || info == nil || info.Version == 0 || info.Offline != nil || info.IgnoredAbove != 0 ||
		info.RuleState != "" || info.Drop != nil || json.Unmarshal(buffer.data, &held) != nil ||
		held.Format != 1 || held.Run != run || held.Holder == (Id{}) || held.Holder != info.SignerSidecarId ||
		held.Network != self.repo.Client().NetworkId() || held.Vault != self.repo.RepoId() ||
		held.Member == (Id{}) || held.Enclave == (Id{}) || held.Incarnation == 0 ||
		held.Agent == (Id{}) || held.Card == (Id{}) || held.Name == "" || held.Started.IsZero() ||
		held.Marks & ^harnessMarkAll != 0 || held.Model == "" || held.Depth < 1 {
		return nil, 0, ErrSessionClaimUnavailable
	}
	data, err := json.Marshal(&held)
	if err != nil || !bytes.Equal(data, buffer.data) {
		return nil, 0, ErrSessionClaimUnavailable
	}
	return &held, info.Version, nil
}

// The durable card must be the path's current verified version, signed by
// its named device. A past acceptable version is not a takeover receipt.
func sessionStandingCard(ctx context.Context, client *AgentsClient, name AgentName, device, agent Id) (*AgentCardView, error) {
	view, err := client.Card(ctx, name)
	if err != nil || view == nil || view.AgentCardRead == nil || view.Card == nil || view.Version == 0 ||
		view.Version != view.Newest || len(view.PassedOver) != 0 || view.WriterSidecarId != device ||
		view.Card.SidecarId != device || view.Card.AgentId != agent || view.Card.Name != name ||
		view.Card.Person() || view.Card.IsRetired() {
		return nil, ErrSessionClaimUnavailable
	}
	return view, nil
}

// Capture only a measured enclave's native agent. The same daemon may
// refresh a saved run's witness under its new lease on local reopen. A run
// without one, as in a test's own container, can never be taken over.
func (self *harnessAgent) bindEnclaveRun(ctx context.Context) error {
	if self.profile != HarnessProfileEnclave || self.lease == nil || self.harness.settings.unmeasuredContainer {
		return nil
	}
	lease := self.lease
	vault := lease.vault
	role := self.run.crossingRole()
	if role == nil || self.statusCardId == (Id{}) || self.run.billingAgentId == nil ||
		*self.run.billingAgentId != self.statusCardId || !lease.verify(ctx) {
		return ErrSessionClaimUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := lease.claims.clock.AfterFunc(lease.claims.settings.SessionClaimTimeout, cancel)
	defer stop()
	view, err := role.crossingView(ctx)
	if err != nil || !view.valid() || view.guest != vault.device || view.read == nil ||
		view.read.vaultId != vault.repo.RepoId() || len(view.read.PassedOver) != 0 {
		return ErrSessionClaimUnavailable
	}
	client, err := view.owner.AgentsClient()
	if err != nil {
		return err
	}
	card, err := sessionStandingCard(ctx, client, AgentName(self.name), vault.device, self.statusCardId)
	if err != nil {
		return err
	}
	marks, err := self.run.Marks()
	if err != nil {
		return err
	}
	spec := self.spec
	held := &sessionEnclaveRun{
		Format: 1, Network: vault.repo.Client().NetworkId(), Vault: vault.repo.RepoId(), Member: view.sponsor,
		Enclave: Id(view.enclave.EnclaveId), Incarnation: view.enclave.Incarnation, Holder: vault.device,
		Run: self.run.Id(), Claim: sessionEnclaveClaim(lease.claim), Agent: self.id, Card: self.statusCardId,
		Name: card.Card.Name, Started: card.Card.Started, Parent: card.Card.Parent,
		ParentAgent: harnessProgramCopy(spec.Parent), Program: harnessProgramCopy(spec.Program), Model: self.currentModel(),
		Depth: self.depth, Tools: slices.Clone(spec.Tools), Budget: spec.Budget, MaxTurnCount: self.maxTurns,
		PlanFirst: spec.PlanFirst, SingleAttempt: spec.SingleAttempt, Deadline: spec.Deadline,
		Tainted: self.run.Tainted(), Marks: marks,
		Restricted: self.run.scheduleRestricted || self.restrictedProgram || self.reader != nil || self.step != nil ||
			self.enclaveDir != "" || self.programPlans != nil || spec.Reviewer != nil || spec.programStart ||
			spec.continuousProgram || spec.programWindow != 0 || spec.programItemWindow != 0 || self.programQuestionTimeout != 0 ||
			spec.ReviewerDisclosure != nil || spec.laterStep || len(self.paths) != 0,
	}
	limit := lease.claims.settings.SessionEnclaveRunByteCount
	previous, base, err := vault.enclaveRun(ctx, held.Run, limit)
	if err != nil || previous != nil && (previous.Holder != held.Holder || previous.Agent != held.Agent || previous.Card != held.Card) {
		return ErrSessionClaimUnavailable
	}
	version, err := vault.putEnclaveRun(ctx, held, base, limit)
	if err != nil {
		return err
	}
	lease.enclaveVersion = version
	if !lease.verify(ctx) {
		return ErrSessionClaimUnavailable
	}
	return nil
}
