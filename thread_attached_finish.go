//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A reservation joins a signed thread to one verified local adapter. No command text,
// working directory, process id or permission is accepted from the agent or the relay.
package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// The verified destination binds its value and an independent monotone
// revision. Returning to the old value must not revive a stale approval.
type threadAttachedHead struct {
	Commit   EvsGitOid
	Revision Id
}

// The destination certifies both refs, including an explicitly absent branch.
// On a pull only the branch may change. A direct merge changes only the target.
type threadAttachedHeads struct {
	Target, Branch threadAttachedHead
}

// During the hook the adapter holds an exclusive verified checkout. It must
// preserve this lock through the command, resolve refs literally and publish
// only by atomic comparison with Before. No shell or text transport is valid.
type threadAttachedCommand struct {
	Args   []string
	Before threadAttachedHeads
	Push   EvsGitOid
}

// A trusted adapter attests the current login, installed binary, process start,
// checkout and connection. Revision changes on any such change, including a
// session replacement. A busy relay needs a distinct reserved session.
type threadAttachedSite struct {
	Heads       threadAttachedHeads
	Binding     attachedFinishBinding
	Session     string
	Process     ProcessIdentity
	Revision    Id
	Where       string
	Branch      string
	Remote      string
	Destination string
	CanOpenPull bool
	Pulls       []ThreadPullRequest
	Checks      []string
}

// A privileged local adapter, never the task-text delivery channel. Inspect must
// neither start nor enqueue work. Each operation revalidates the sealed offer,
// process and checkout. Command must obtain the hook decision on its exact argv
// under its checkout lock and preserve ordinary prompts for any other command.
// A pull needs separate connection approval and signed publication proof.
type threadAttachedAdapter interface {
	inspectSite(context.Context, attachedFinishTarget, attachedFinishBinding) (*threadAttachedSite, error)
	start(context.Context, attachedFinishProof, threadAttachedSite, ThreadFinishStep) error
	command(context.Context, attachedFinishProof, ThreadFinishStep, threadAttachedCommand, func(ProcessIdentity, Id, string, string, []string) (bool, error)) error
	confirmResolution(context.Context, attachedFinishProof, ThreadFinishStep, EvsGitOid, EvsGitOid) error
	checks(context.Context, attachedFinishProof, ThreadFinishStep) (int, error)
	publish(context.Context, attachedFinishProof, ThreadFinishStep) (*ThreadFinishEvidence, error)
	stop(attachedFinishProof)
}

// A volatile receipt. No session is occupied until the approved run begins.
type threadAttachedReceipt struct {
	proof       attachedFinishProof
	site        threadAttachedSite
	root, admin os.FileInfo
	expires     time.Time
	begun       bool
}

// The host alone can turn a current signed offer into a live reservation. The
// observer stores only local single-use ids and no credentials or shell input.
type threadAttachedRunner struct {
	host      *AttachedHarnessHost
	adapter   threadAttachedAdapter
	settings  *ThreadSettings
	clock     Clock
	stateLock sync.Mutex
	receipts  map[Id]*threadAttachedReceipt
	tasks     map[Id]*threadAttachedTask
}

// Installation requires both the verified host and its local execution adapter.
// A build with only the task delivery client retains its ordinary prompts.
func newThreadAttachedRunner(host *AttachedHarnessHost, adapter threadAttachedAdapter, settings *ThreadSettings) (*threadAttachedRunner, error) {
	if host == nil || adapter == nil || host.clock == nil {
		return nil, ErrThreadNoSession
	}
	runner := &threadAttachedRunner{host: host, adapter: adapter, settings: threadSettingsOr(settings), clock: host.clock,
		receipts: map[Id]*threadAttachedReceipt{}, tasks: map[Id]*threadAttachedTask{}}
	if err := host.bindFinish(runner); err != nil {
		return nil, err
	}
	return runner, nil
}

// Refuse aliases and replaced checkout roots, including a switched .git link.
// Pin the directory and its local private metadata. Reject unregistered git directories.
func (self *threadAttachedRunner) checkout(target attachedFinishTarget, binding attachedFinishBinding) (os.FileInfo, os.FileInfo, error) {
	root, err := threadMonitorFolder(binding.Directory)
	if err != nil || root != binding.Directory || target.Repository != root {
		return nil, nil, ErrThreadFolderRefused
	}
	metadata := filepath.Join(root, ".git")
	if resolved, err := filepath.EvalSymlinks(metadata); err != nil || resolved != metadata {
		return nil, nil, ErrThreadFolderRefused
	}
	if info, err := os.Lstat(metadata); err != nil || !info.IsDir() {
		return nil, nil, ErrThreadFolderRefused
	}
	source, err := openThreadGitFileSystem(root, self.settings.Scan)
	if err != nil {
		return nil, nil, err
	}
	defer source.Close()
	physical, err := source.worktree.Stat(".")
	if err != nil {
		return nil, nil, err
	}
	if source.commonPath != filepath.Join(root, ".git") {
		return nil, nil, ErrThreadFolderRefused
	}
	admin, err := source.common.Stat(".")
	if err != nil {
		return nil, nil, err
	}
	return physical, admin, nil
}

// Validate before copying the location. Even a matching directory cannot
// substitute for the original authenticated session or a distinct fresh one.
func (self *threadAttachedRunner) observe(ctx context.Context, target attachedFinishTarget, binding attachedFinishBinding) (*threadAttachedReceipt, error) {
	if ctx.Err() != nil || self.adapter == nil || target.Thread == (Id{}) || target.Version == (Id{}) || target.Device == (Id{}) ||
		(target.Harness == "") != (target.Session == "") ||
		target.Harness != "" && (target.Harness != binding.Harness || target.Session != binding.Session) ||
		binding.Device != target.Device || binding.Network == (Id{}) || binding.Member == (Id{}) || !binding.Process.Known() || binding.Process.StartMillis <= 0 ||
		!threadFinishText(binding.Offer) || !threadFinishText(binding.Session) || !threadFinishText(binding.Harness) {
		return nil, ErrThreadNoSession
	}
	root, admin, err := self.checkout(target, binding)
	if err != nil {
		return nil, err
	}
	site, err := self.adapter.inspectSite(ctx, target, binding)
	if err != nil {
		return nil, err
	}
	if site == nil || site.Heads.Target.Commit == (EvsGitOid{}) || site.Heads.Target.Revision == (Id{}) || site.Heads.Branch.Revision == (Id{}) || site.Binding != binding || site.Revision == (Id{}) || !site.Process.Known() || site.Process.StartMillis <= 0 ||
		!threadFinishText(site.Session) || !threadFinishText(site.Where) || !threadFinishRef(site.Remote) || !threadFinishRef(site.Branch) ||
		!threadFinishDestination(site.Destination) || len(site.Checks) == 0 || binding.Fresh == (site.Session == binding.Session) ||
		!binding.Fresh && site.Process != binding.Process || ctx.Err() != nil {
		return nil, ErrThreadNoSession
	}
	receipt := &threadAttachedReceipt{site: *site, root: root, admin: admin,
		proof: attachedFinishProof{Source: binding, Target: target, Session: site.Session, Directory: binding.Directory, Where: site.Where}}
	receipt.site.Pulls = slices.Clone(site.Pulls)
	receipt.site.Checks = slices.Clone(site.Checks)
	return receipt, nil
}

// A change in authorization, process or command destination invalidates the
// preview even if a new checkout is installed under the same spelling.
func (self *threadAttachedReceipt) matches(next *threadAttachedReceipt) bool {
	return self.proof.Target == next.proof.Target && self.sameSite(next)
}

// A dependent step can use another verified branch in the same physical
// repository, never another owner, device, session, adapter or grant.
func (self *threadAttachedReceipt) sameSite(next *threadAttachedReceipt) bool {
	a, b := self.site, next.site
	return a.Binding == b.Binding && a.Revision == b.Revision && a.Process == b.Process &&
		a.Session == b.Session && a.Where == b.Where && a.Branch == b.Branch && a.Remote == b.Remote && a.Destination == b.Destination &&
		a.CanOpenPull == b.CanOpenPull && slices.Equal(a.Checks, b.Checks) && os.SameFile(self.root, next.root) && os.SameFile(self.admin, next.admin)
}

// Repeated reads for the same preview get the same id. Receipt lifetime
// never extends on a retry. Expired or changed inspections occupy no slot.
func (self *threadAttachedRunner) inspect(ctx context.Context, target attachedFinishTarget, binding attachedFinishBinding) (*attachedFinishProof, error) {
	next, err := self.observe(ctx, target, binding)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	for id, old := range self.receipts {
		if !old.begun && !now.Before(old.expires) {
			delete(self.receipts, id)
			delete(self.tasks, id)
			continue
		}
		if old.proof.Target.Thread != target.Thread {
			continue
		}
		if old.begun {
			return nil, ErrThreadReviewChanged
		}
		heads := old.site.Heads
		if task := self.tasks[id]; task != nil && task.claimed {
			heads = task.before
		}
		if old.matches(next) && heads == next.site.Heads && slices.Equal(old.site.Pulls, next.site.Pulls) {
			copyProof := old.proof
			return &copyProof, nil
		}
		delete(self.receipts, id)
		delete(self.tasks, id)
	}
	if len(self.receipts) >= self.settings.ListMaxCount || self.settings.SessionIdle <= 0 {
		return nil, ErrThreadNoSession
	}
	next.expires = now.Add(self.settings.SessionIdle)
	next.proof.Run = NewId()
	self.receipts[next.proof.Run] = next
	proof := next.proof
	return &proof, nil
}

// No callback here enters the host. Check the immutable receipt again after
// consulting the adapter, which may itself lose the active login.
func (self *threadAttachedRunner) current(ctx context.Context, proof attachedFinishProof) error {
	self.stateLock.Lock()
	row := self.receipts[proof.Run]
	self.stateLock.Unlock()
	if row == nil || row.proof != proof {
		return ErrThreadReviewChanged
	}
	next, err := self.observe(ctx, proof.Target, proof.Source)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if row != self.receipts[proof.Run] {
		return ErrThreadReviewChanged
	}
	if err != nil || !row.matches(next) || !self.clock.Now().Before(row.expires) {
		delete(self.receipts, proof.Run)
		if !row.begun {
			delete(self.tasks, proof.Run)
		}
		return ErrThreadReviewChanged
	}
	return ctx.Err()
}

// Consumption is one way. Starting the adapter itself waits until the host
// has finished claiming the same session and released its own lock.
func (self *threadAttachedRunner) begin(ctx context.Context, proof attachedFinishProof) error {
	if err := self.current(ctx, proof); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.receipts[proof.Run]
	if row == nil || row.proof != proof || row.begun || self.tasks[proof.Run] == nil || !self.tasks[proof.Run].claimed || ctx.Err() != nil {
		return ErrThreadReviewChanged
	}
	row.begun = true
	return nil
}

// An unbegun receipt can be inspected again through a fresh handle. Once
// consumed it can never authorize a second call, even after a failed adapter.
func (self *threadAttachedRunner) close(proof attachedFinishProof) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if row := self.receipts[proof.Run]; row != nil && row.proof == proof && row.begun {
		delete(self.receipts, proof.Run)
	}
}
