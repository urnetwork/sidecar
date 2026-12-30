//go:build !ios_extension && !sidecar_http

// A person's repository practice and optional revocable standing decision (§36.12). A policy never
// matches a different checkout, verified destination, target or practice.
//
// A standing decision is as good as the approval it came from. Each finish asks the person's own
// log for that approval's cancel first, so any device of theirs can take it back (owner decision
// 1277). Where the log can't be asked, or no longer holds the approval, the finish asks the person.
// What ends here, by hand or by another choice for the repository, is told in the log as well.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
)

const threadPoliciesFile = "thread-finish.json"

// The scope a person can inspect and revoke in Settings.
type ThreadFinishPolicy struct {
	Repository  string `json:"repository"`
	Target      string `json:"target"`
	Remote      string `json:"remote"`
	Destination string `json:"destination"`
	Practice    string `json:"practice"`
	Standing    bool   `json:"standing"`
	// The approval that a standing decision came from, and when; empty for a remembered practice.
	ApprovalId string `json:"approval_id,omitempty"`
	AllowedMs  int64  `json:"allowed_ms,omitempty"`
}

// The remembered practice alone, with nothing allowed.
func (self ThreadFinishPolicy) ended() ThreadFinishPolicy {
	self.Standing, self.ApprovalId, self.AllowedMs = false, "", 0
	return self
}

// Serialize practice changes and revocations on this member device.
type threadFinishPolicies struct {
	resolve threadArchiveResolve
	writer  func(threadArchivePlace, Id) bool
	// whether nobody took the approval back, an error where that can't be told; nil for a Harness with no log
	holds func(ctx context.Context, approvalId Id) (bool, error)
	// tells the person's other devices that the approval ended here; nil for a Harness with no log
	tell      func(approvalId Id)
	clock     Clock
	stateLock sync.Mutex
	local     threadFoldersLocal
	memory    map[string]ThreadFinishPolicy
}

// A Sidecar.Authorize refusal cannot fall back to a hook.
func (self *harnessThreads) installWorkHost() {
	self.work.policy.local, _ = self.store.(threadFoldersLocal)
	self.work.reader = threadRepositoryReader(self.store)
	self.work.carries.log = self.harness.log
	self.work.policy.clock = self.harness.clock
	if host, ok := self.store.(*harnessSidecarThreads); ok {
		self.work.member = func() ThreadFinishRunner {
			return &threadMemberFinish{settings: host.settings, access: self.memberAccess}
		}
		self.work.policy.resolve = host.archivePlace
		self.work.policy.writer = host.practiceWriter
		self.work.policy.holds = host.sidecar.standingFinishHolds
		self.work.policy.tell = host.sidecar.tellStandingFinishEnded
		self.work.drops = &threadDrops{store: host.opened, resolve: host.archivePlace, local: host, clock: self.harness.clock, settings: host.settings,
			files: &threadDropFolders{agent: self.agentFolder, threadDropFiles: &threadDropLocal{local: host, settings: host.settings, member: self.dropMemberAccess}}, wake: make(chan struct{}, 1)}
		self.work.drops.name, self.work.drops.asker, self.work.drops.admin = host.deviceName, host.dropAsker, host.joinArchiveAdmins
		self.work.drops.waiting = self.work.carryDrops
		self.work.container, self.work.drops.container = self.containerFiles, self.containerFiles
		self.work.branch = func(files *threadContainerFiles) ThreadFinishRunner {
			return newThreadContainerFinish(files, host.settings, self.containerAccess)
		}
		self.work.folder = func(v *ThreadVersion) (*threadAgentFolder, ThreadFinishRunner) {
			folder := (*threadAgentFolder)(nil)
			if threadHolder(v) == threadDeviceOf(self.store) {
				folder = self.agentFolder(v.Thread)
			}
			if folder == nil {
				return nil, nil
			}
			return folder, newThreadFolderFinish(folder, self.folderAccess)
		}
		self.work.cancel = func(ctx context.Context, approvalId Id) error {
			approver, err := host.sidecar.ApprovalApprover()
			if err != nil {
				return err
			}
			return approver.Cancel(ctx, approvalId, SidecarActConfirmed)
		}
		self.work.approve = func(ctx context.Context, action *SidecarAction) error {
			return host.sidecar.Authorize(ctx, action, nil)
		}
		// the store holds the sidecar that spends the approval, so a restart settles a use with no caller alive
		self.work.unregister = host.sidecar.registerEffectLookup(SidecarActionThreadsFinish, self.harness.threadFinishLookup, true)
		self.work.approvals, self.work.clock = &harnessSidecarApprovals{sidecar: host.sidecar}, host.sidecar.settings.ClockOrReal()
	}
}

// Read the member device's sealed settings each time. An ephemeral Harness keeps them for this session.
func (self *threadFinishPolicies) read() (map[string]ThreadFinishPolicy, error) {
	if self.local == nil {
		if self.memory == nil {
			self.memory = map[string]ThreadFinishPolicy{}
		}
		return maps.Clone(self.memory), nil
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return nil, err
	}
	rows := map[string]ThreadFinishPolicy{}
	reader, err := store.Open(threadPoliciesFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	if rows == nil {
		return nil, ErrThreadInvalid
	}
	for repo, policy := range rows {
		if repo != policy.Repository || !threadFinishText(policy.Destination) || policy.Practice != ThreadFinishMerge && policy.Practice != ThreadFinishPull {
			return nil, ErrThreadInvalid
		}
		if _, err := ParseId(policy.ApprovalId); policy.Standing && err != nil {
			// one from before rows named their approval, which nobody could end elsewhere: the person is asked again
			rows[repo] = policy.ended()
		}
	}
	return rows, nil
}

// Replace the whole sealed file in one commit so a stale partial write cannot grant standing authority.
func (self *threadFinishPolicies) write(rows map[string]ThreadFinishPolicy) error {
	if self.local == nil {
		self.memory = maps.Clone(rows)
		return nil
	}
	store, err := self.local.threadFoldersStore()
	if err != nil {
		return err
	}
	writer, err := store.Create(threadPoliciesFile)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := json.NewEncoder(writer).Encode(rows); err != nil {
		return err
	}
	return writer.Commit()
}

// The practice can be remembered without granting permission to publish.
func (self *threadFinishPolicies) practice(ctx context.Context, repo string) (string, error) {
	if self.resolve != nil {
		place, vault, err := self.resolve()
		if err != nil {
			return "", err
		}
		practice, _, err := self.readPractice(ctx, place, vault, repo)
		return practice, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, err := self.read()
	return rows[repo].Practice, err
}

// Match the exact repository, destination, target and practice each time, and ask whether the
// approval still holds. False where that can't be told, so the person is asked.
func (self *threadFinishPolicies) standing(ctx context.Context, step ThreadFinishStep) (bool, error) {
	if step.After != "" {
		return false, nil
	}
	if self.resolve != nil {
		if _, _, err := self.resolve(); err != nil {
			return false, err
		}
	}
	policy, err := func() (ThreadFinishPolicy, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		rows, err := self.read()
		return rows[step.Repository], err
	}()
	if err != nil {
		return false, err
	}
	if !policy.Standing || policy.Target != step.Target || policy.Remote != step.Remote ||
		policy.Destination != step.Destination || policy.Practice != step.Practice {
		return false, nil
	}
	if self.holds == nil {
		return true, nil
	}
	approvalId, err := ParseId(policy.ApprovalId)
	if err != nil {
		return false, err
	}
	holds, err := self.holds(ctx, approvalId)
	if err != nil {
		return false, ctx.Err()
	}
	if !holds {
		_, err = self.end(func(row ThreadFinishPolicy) bool { return row == policy })
	}
	return holds, err
}

// End the standing decision of the row that names answers, keeping its practice, and return the row.
func (self *threadFinishPolicies) end(names func(row ThreadFinishPolicy) bool) (ThreadFinishPolicy, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, err := self.read()
	if err != nil {
		return ThreadFinishPolicy{}, err
	}
	for repo, row := range rows {
		if row.Standing && names(row) {
			rows[repo] = row.ended()
			return row, self.write(rows)
		}
	}
	return ThreadFinishPolicy{}, nil
}

// Tell the log that a standing decision ended here.
func (self *threadFinishPolicies) told(row ThreadFinishPolicy) {
	if approvalId, err := ParseId(row.ApprovalId); err == nil && self.tell != nil {
		self.tell(approvalId)
	}
}

// Only a verified spend may enable a new standing scope. Never broaden one by changing a remote.
func (self *threadFinishPolicies) remember(ctx context.Context, plan *ThreadFinishPlan) error {
	replaced, err := self.rememberRows(ctx, plan)
	for _, row := range replaced {
		self.told(row)
	}
	return err
}

// See remember. It returns the rows whose standing decision another one took the place of.
func (self *threadFinishPolicies) rememberRows(ctx context.Context, plan *ThreadFinishPlan) ([]ThreadFinishPolicy, error) {
	spend, spent := ApprovalSpendFromContext(ctx)
	if plan.Always && !spent {
		return nil, ErrSidecarEffectNotDone
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, err := self.read()
	if err != nil {
		return nil, err
	}
	replaced := []ThreadFinishPolicy{}
	for _, step := range plan.Items {
		row := ThreadFinishPolicy{Repository: step.Repository, Remote: step.Remote, Destination: step.Destination, Target: step.Target, Practice: step.Practice}
		if self.resolve != nil {
			if err := self.writePractice(ctx, row); err != nil {
				return nil, err
			}
		}
		old := rows[step.Repository]
		if old.ended() == row && !plan.Always {
			continue
		}
		if plan.Always {
			row.Standing, row.ApprovalId, row.AllowedMs = true, spend.ApprovalId.String(), clockOrReal(self.clock).Now().UnixMilli()
		}
		if old.Standing && old.ApprovalId != row.ApprovalId {
			replaced = append(replaced, old)
		}
		rows[step.Repository] = row
	}
	if err := self.write(rows); err != nil {
		return nil, err
	}
	return replaced, nil
}

// Return remembered practices and their current approval state in repository order.
func (self *Harness) ThreadFinishPolicies() ([]ThreadFinishPolicy, error) {
	if self.threads == nil {
		return nil, ErrThreadVaultUnavailable
	}
	policies := &self.threads.work.policy
	policies.stateLock.Lock()
	defer policies.stateLock.Unlock()
	rows, err := policies.read()
	if err != nil {
		return nil, err
	}
	result := []ThreadFinishPolicy{}
	for _, row := range rows {
		result = append(result, row)
	}
	slices.SortFunc(result, func(a, b ThreadFinishPolicy) int { return strings.Compare(a.Repository, b.Repository) })
	return result, nil
}

// End here what was taken back on another device, so that what is shown of a repository is what its
// next finish does. A row whose approval can't be asked about now stays as it is.
func (self *Harness) SettleThreadFinishes(ctx context.Context) error {
	if self.threads == nil {
		return ErrThreadVaultUnavailable
	}
	policies := &self.threads.work.policy
	rows, err := self.ThreadFinishPolicies()
	if err != nil || policies.holds == nil {
		return err
	}
	for _, policy := range rows {
		approvalId, err := ParseId(policy.ApprovalId)
		if !policy.Standing || err != nil {
			continue
		}
		if holds, err := policies.holds(ctx, approvalId); err != nil || holds {
			continue
		}
		if _, err := policies.end(func(row ThreadFinishPolicy) bool { return row == policy }); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Revoke only the exact scope displayed, preserving the repository's practice. A row shown without
// its approval, by an app from before rows named it, is held to its scope.
func (self *Harness) RevokeThreadFinish(policy ThreadFinishPolicy, origin SidecarActOrigin) error {
	return self.endStandingFinish(origin, func(row ThreadFinishPolicy) bool {
		if policy.ApprovalId == "" {
			row.ApprovalId, row.AllowedMs = "", 0
		}
		return row == policy
	})
}

// End the standing decision that came from an approval, as the list of approvals does for this computer.
func (self *Harness) releaseStandingFinish(approvalId Id, origin SidecarActOrigin) error {
	return self.endStandingFinish(origin, func(row ThreadFinishPolicy) bool { return row.ApprovalId == approvalId.String() })
}

// It ends here first, whether or not the network can be reached. Then the log is told.
func (self *Harness) endStandingFinish(origin SidecarActOrigin, names func(row ThreadFinishPolicy) bool) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if self.threads == nil {
		return ErrThreadVaultUnavailable
	}
	policies := &self.threads.work.policy
	row, err := policies.end(names)
	if err != nil {
		return err
	}
	if !row.Standing {
		return ErrThreadReviewChanged
	}
	policies.told(row)
	return nil
}

// The approvals by which this computer finishes without asking.
func (self *Harness) standingFinishApprovals() (map[Id]bool, error) {
	policies, err := self.ThreadFinishPolicies()
	if err != nil {
		return nil, err
	}
	approvalIds := map[Id]bool{}
	for _, policy := range policies {
		if approvalId, err := ParseId(policy.ApprovalId); err == nil && policy.Standing {
			approvalIds[approvalId] = true
		}
	}
	return approvalIds, nil
}

// Whether the log holds no cancel of a standing Finish. An error where it can't be asked, or holds
// the approval no more.
func (self *Sidecar) standingFinishHolds(ctx context.Context, approvalId Id) (bool, error) {
	record, err := self.Record()
	if err != nil {
		return false, err
	}
	_, err = record.Approvals().Cancels(ctx, approvalId)
	if errors.Is(err, ErrRecordApprovalPending) {
		return true, nil
	}
	return false, err
}

// File the cancel of a standing Finish that ended on this computer, which asked for it. It waits in
// the record's own queue while the network can't be reached.
func (self *Sidecar) tellStandingFinishEnded(approvalId Id) {
	err := func() error {
		ledger, err := self.ApprovalLedger()
		if err != nil {
			return err
		}
		state, err := ledger.State(approvalId)
		if err != nil {
			return err
		}
		request, err := ParseStoredApprovalRequest(state.Request)
		if err != nil {
			return err
		}
		storedSigned, err := self.signApprovalCancel(approvalId)
		if err != nil {
			return err
		}
		record, err := self.Record()
		if err != nil {
			return err
		}
		_, err = record.Approvals().FileWithdrawal(request, storedSigned)
		return err
	}()
	if err != nil {
		self.log.Warningf("[approval]the end of standing approval %s here was not told to the other devices: %s", approvalId, err)
	}
}
