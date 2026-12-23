//go:build !ios_extension && !sidecar_http

// A person's repository practice and optional revocable standing decision (§36.12). A policy never
// matches a different checkout, verified destination, target or practice.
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
}

// Serialize practice changes and revocations on this member device.
type threadFinishPolicies struct {
	resolve   threadArchiveResolve
	writer    func(threadArchivePlace, Id) bool
	stateLock sync.Mutex
	local     threadFoldersLocal
	memory    map[string]ThreadFinishPolicy
}

// A Sidecar.Authorize refusal cannot fall back to a hook.
func (self *harnessThreads) installWorkHost() {
	self.work.policy.local, _ = self.store.(threadFoldersLocal)
	self.work.reader = threadRepositoryReader(self.store)
	self.work.carries.log = self.harness.log
	if host, ok := self.store.(*harnessSidecarThreads); ok {
		self.work.member = func() ThreadFinishRunner {
			return &threadMemberFinish{settings: host.settings, access: self.memberAccess}
		}
		self.work.policy.resolve = host.archivePlace
		self.work.policy.writer = host.practiceWriter
		self.work.drops = &threadDrops{store: host.opened, resolve: host.archivePlace, local: host, clock: self.harness.clock, settings: host.settings,
			files: &threadDropLocal{local: host, settings: host.settings, member: self.dropMemberAccess}, wake: make(chan struct{}, 1)}
		self.work.drops.name, self.work.drops.asker, self.work.drops.admin = host.deviceName, host.dropAsker, host.joinArchiveAdmins
		self.work.drops.waiting = self.work.carryDrops
		self.work.container, self.work.drops.container = self.containerFiles, self.containerFiles
		self.work.branch = func(files *threadContainerFiles) ThreadFinishRunner {
			return newThreadContainerFinish(files, host.settings, self.containerAccess)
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

// Match the exact repository, destination, target and practice each time.
func (self *threadFinishPolicies) standing(step ThreadFinishStep) (bool, error) {
	if step.After != "" {
		return false, nil
	}
	if self.resolve != nil {
		if _, _, err := self.resolve(); err != nil {
			return false, err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, err := self.read()
	if err != nil {
		return false, err
	}
	policy := rows[step.Repository]
	return policy.Standing && policy.Target == step.Target && policy.Remote == step.Remote &&
		policy.Destination == step.Destination && policy.Practice == step.Practice, nil
}

// Only a verified spend may enable a new standing scope. Never broaden one by changing a remote.
func (self *threadFinishPolicies) remember(ctx context.Context, plan *ThreadFinishPlan) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows, err := self.read()
	if err != nil {
		return err
	}
	for _, step := range plan.Items {
		row := ThreadFinishPolicy{Repository: step.Repository, Remote: step.Remote, Destination: step.Destination, Target: step.Target, Practice: step.Practice}
		if self.resolve != nil {
			if err := self.writePractice(ctx, row); err != nil {
				return err
			}
		}
		old := rows[step.Repository]
		old.Standing = false
		if old == row && !plan.Always {
			continue
		}
		row.Standing = plan.Always
		rows[step.Repository] = row
	}
	return self.write(rows)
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

// Revoke only the exact scope displayed, preserving the repository's practice.
func (self *Harness) RevokeThreadFinish(policy ThreadFinishPolicy, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if self.threads == nil {
		return ErrThreadVaultUnavailable
	}
	policies := &self.threads.work.policy
	policies.stateLock.Lock()
	defer policies.stateLock.Unlock()
	rows, err := policies.read()
	if err != nil {
		return err
	}
	if !policy.Standing || rows[policy.Repository] != policy {
		return ErrThreadReviewChanged
	}
	policy.Standing = false
	rows[policy.Repository] = policy
	return policies.write(rows)
}
