//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The daemon's guard on repo content for a call a harness run's process made (evs_content_guard.go; §16.6's "refused
// from MCP" table, I-9). The shell of an agent, Claude Code's or Codex's, opens the control socket as any program of
// the person does, and says nothing of being an agent; its process is a run's, by the pid the system reports and the
// run files (HarnessAncestorOrNamed), as the taint rules read it (record_run_ancestor.go).
//
//	table    harness_guard.go's, the one the agent's own evs tools ask: a read a row refuses there is refused here, by
//	         that row's sentence, which names the way there is (mail_list and mail_read, search, the person's terminal)
//	private  a read of the member's vault or mailbox marks the runs private, as evs_read marks its own
//	taint    each run of every hosted network whose harness is among the caller's ancestors, fsynced, before the first
//	         untrusted byte, an own device's untainted push being trusted as a fetch trusts it (GitFetchTrustOf)
//	unknown  a caller whose process has ended (daemon_peer.go), or whose ancestry cannot be read up to its top, is judged
//	         as a run, and what must taint it is refused, since no run is found to taint (toldProcessAncestors)
//	lost     while a hosted network's keys are lost its runs do not read, and it judges a caller by the names of the
//	         harness programs instead, so a person's git, exports and mail of the other networks go on (HarnessAncestorOrNamed)
//	none     a daemon that hosts no network has no runs, and the first network is started, joined or recovered on one: there
//	         the same names judge a caller (harnessNamedUnhosted)
//
// The names are a stopgap in both places. They know Claude Code and Codex alone, a program that was renamed or that left
// its harness has none, and a person's own node has one. The marks a harness gives what it starts take their place.
//
// Which run a caller is, and whether it is one, is read once, at the first content the call opens: a call that opens
// none pays nothing. See evs_content_guard.go for what the guard cannot stop.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The mark of a run that read its member's private repos, as a run file names it (HarnessMarkPrivate).
const daemonContentPrivateMark = "private"

var (
	// A caller that must be tainted before it reads, and whose process names no run to taint.
	errDaemonContentUntold = errors.New("the caller's process can't be read, so nothing untrusted is given to it: run it in your own terminal")
	// A mailbox as a whole, an export's.
	errDaemonContentMailbox = errors.New("an agent's shell never takes a whole mailbox: use mail_list and mail_read, or ask the person to export it in their own terminal")
	// The member's vault as a whole, a mount's or a git session's: some of its files are for the person alone.
	errDaemonContentVault = errors.New("an agent's shell never takes the whole vault: read a file with evs_read, or ask the person to do it in their own terminal")
)

// One call's or one git session's guard. Safe for concurrent use.
type daemonContentGuard struct {
	// The hosted Sidecars, whose runs a caller may be of.
	sidecars func() []daemonContentRuns
	// The network a repo's client is of, for the table; nil for one the daemon does not host.
	networkOf func(repo *EvsRepo) harnessDesignNetwork
	// Whether pid is an agent's while the daemon hosts no network; nil where a test judges by runs alone.
	unhosted func(ctx context.Context, pid int) bool
	pid      int

	stateLock sync.Mutex
	judged    bool
	// the caller is a run's, or cannot be told from one
	underHarness bool
	private      bool
	tainted      bool
}

// What the guard asks of one hosted network's runs: a *Sidecar's.
type daemonContentRuns interface {
	HarnessAncestorOrNamed(ctx context.Context, pid int) bool
	TaintAncestorRuns(ctx context.Context, pid int) error
	MarkAncestorRuns(ctx context.Context, pid int, mark string) error
}

var _ daemonCallGuard = (*daemonContentGuard)(nil)

// HarnessAncestor, except while this network's keys are lost and its runs with them: then pid is under a harness where a
// process above it, or its own, has a harness program's name (GatewaySettings.HarnessProcessNames), and an ancestry
// that cannot be read counts as one. For what a person needs of the daemon's other networks meanwhile, and for the way
// back to the keys. The name is the weaker sign (see the file header). So it is a check against misuse, and a login's
// secret never asks it: there every caller is refused until the keys are back (owner decision 1102).
func (self *Sidecar) HarnessAncestorOrNamed(ctx context.Context, pid int) bool {
	if self.instance == nil {
		// a Sidecar with no store keeps no runs: only a caller nobody can tell counts
		_, err := toldProcessAncestors(ctx, self.settings.Ingest.processTable(), pid, self.settings.Ingest.AncestorDepthCount)
		return err != nil
	}
	under, err := self.readHarnessAncestor(ctx, pid)
	if !self.lostKeys(err) {
		return under || err != nil
	}
	gateway := self.settings.Gateway
	if gateway == nil {
		gateway = DefaultGatewaySettings()
	}
	return harnessNamedOn(ctx, self.settings.Ingest.processTable(), self.settings.Ingest, gateway.HarnessProcessNames, pid)
}

// HarnessAncestorOrNamed's names on a daemon that hosts no network.
func (self *Daemon) harnessNamedUnhosted(ctx context.Context, pid int) bool {
	ingest := DefaultSidecarSettings().Ingest
	if self.settings != nil && self.settings.Ingest != nil {
		ingest = self.settings.Ingest
	}
	return harnessNamedOn(ctx, ingest.processTable(), ingest, DefaultGatewaySettings().HarnessProcessNames, pid)
}

// Whether pid or a process above it in table has one of the names of a harness's programs, or none can be read.
func harnessNamedOn(ctx context.Context, table ProcessTable, ingest *SidecarIngestSettings, harnessNames map[string][]string, pid int) bool {
	ancestors, err := toldProcessAncestors(ctx, table, pid, ingest.AncestorDepthCount)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(ancestors, func(ancestor *ProcessInfo) bool {
		for _, names := range harnessNames {
			if gatewayHarnessNameMatches(names, ancestor.Name) {
				return true
			}
		}
		return false
	})
}

// Registers the guard with the dispatch and the git mode, and the judge of a push with the evs client.
func init() {
	daemonContentGuardOf = func(daemon *Daemon, hello *DaemonHello) daemonCallGuard {
		guard := &daemonContentGuard{
			sidecars: func() []daemonContentRuns {
				runs := []daemonContentRuns{}
				for _, network := range daemon.Sidecars() {
					if network.Sidecar != nil {
						runs = append(runs, network.Sidecar)
					}
				}
				return runs
			},
			unhosted: daemon.harnessNamedUnhosted,
			networkOf: func(repo *EvsRepo) harnessDesignNetwork {
				if repo.client.args.Identity == nil {
					return nil
				}
				identity := repo.client.args.Identity()
				if identity == nil {
					return nil
				}
				if hosted, ok := daemon.SidecarForNetwork(identity.NetworkId); ok {
					return &harnessSidecarNetwork{sidecar: hosted}
				}
				return nil
			},
		}
		if hello != nil {
			guard.pid = int(hello.PeerPid)
		}
		return guard
	}
	evsContentTrust = func(ctx context.Context, client *EvsClient, signerSidecarId Id, provenance *EvsPushProvenance) bool {
		return GitFetchTrustOf(client)(ctx, signerSidecarId, provenance)
	}
}

// Whether the caller is a harness run's process, or cannot be told from one.
func (self *daemonContentGuard) harness(ctx context.Context) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.judged {
		self.judged = true
		// a caller that the system named no process of counts
		self.underHarness = self.pid <= 0
		networks := self.sidecars()
		for _, runs := range networks {
			self.underHarness = self.underHarness || runs.HarnessAncestorOrNamed(ctx, self.pid)
		}
		if len(networks) == 0 && self.unhosted != nil {
			self.underHarness = self.underHarness || self.unhosted(ctx, self.pid)
		}
	}
	return self.underHarness
}

// See the file header.
func (self *daemonContentGuard) admitContent(ctx context.Context, repo *EvsRepo, use evsContentUse, path string) error {
	if !self.harness(ctx) {
		return nil
	}
	// what the table itself reads to judge, the mail settings of a group inbox, goes to no caller
	ctx = withoutEvsContentGuard(ctx)
	network := self.networkOf(repo)
	if network == nil {
		return errHarnessDesignUnavailable
	}
	operation := harnessRepoRead
	switch use {
	case evsContentName:
		operation = harnessRepoList
	case evsContentWrite:
		operation = harnessRepoWrite
	}
	if err := harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, repo.repoId, operation, path)}); err != nil {
		return err
	}
	kind := network.RepoKind(repo.repoId)
	if (use == evsContentRead || use == evsContentWhole) && path == "" {
		// what the table refuses path by path in every repo of the kind, it refuses of the whole
		switch {
		case kind == protocol.RepoKind_REPO_KIND_MAILBOX:
			return errDaemonContentMailbox
		case kind == protocol.RepoKind_REPO_KIND_VAULT && use == evsContentWhole:
			return errDaemonContentVault
		}
	}
	if use != evsContentName && harnessPrivateRepo(kind) {
		return self.markPrivate(ctx)
	}
	return nil
}

// A taint's or a mark's err as the caller reads it: what to do where its process has ended or those above it don't read.
func daemonContentUntold(err error) error {
	if processUntold(err) {
		return errDaemonContentUntold
	}
	return err
}

// Marks the caller's runs private, once.
func (self *daemonContentGuard) markPrivate(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.private {
		return nil
	}
	if self.pid <= 0 {
		return errDaemonContentUntold
	}
	for _, runs := range self.sidecars() {
		if err := runs.MarkAncestorRuns(ctx, self.pid, daemonContentPrivateMark); err != nil {
			return daemonContentUntold(err)
		}
	}
	self.private = true
	return nil
}

// See evsContentGuard.
func (self *daemonContentGuard) taintContent(ctx context.Context) error {
	if !self.harness(ctx) {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tainted {
		return nil
	}
	if self.pid <= 0 {
		return errDaemonContentUntold
	}
	for _, runs := range self.sidecars() {
		if err := runs.TaintAncestorRuns(ctx, self.pid); err != nil {
			return daemonContentUntold(err)
		}
	}
	self.tainted = true
	return nil
}

// Whether nothing is left to taint: done, or a caller that is no run.
func (self *daemonContentGuard) contentTainted() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tainted || (self.judged && !self.underHarness)
}
