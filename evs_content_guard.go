// The guard on what one call may open of the network's repos (§16.6, I-7, I-9, D-MCP-16; owner decision 47). The daemon
// puts one in the context of a control call that a harness run's own process made, a shell of Claude Code's or Codex's
// calling ur (daemon_content_guard.go). Such a call reads what the agent's file tools may read, and no more, and taints
// the run where they would. A call with none in its context, a person's own, reads as before.
//
//	names     List, History and a drop's preview ask it of the path they show, and List leaves out each name it refuses
//	content   each read that opens a version's content asks it before a byte is opened (versionFields), of the
//	          version's path and of its push, an untrusted one of which taints the run first, and one that a run with the
//	          limited_use mark made marks it so (DESIGN-COMPUTE §25.10)
//	whole     an export, a mount, a git session and git's credential ask it of the repo before anything else: a session
//	          serves what is on the disk already, which no read opens, so it taints where any ref the mount follows holds
//	          a version that would (EvsGitRef.Trusted), at its start and again at its end
//	writes    WritePaths asks it of each path before it sends; Import, Delete, Restore and git's push ask it of the repo as
//	          a whole, which it refuses of a mailbox and of the vault, whose rows go by path. What they push carries the
//	          caller's runs' tainted bit in its provenance (evsRunsProvenance), so the next run reads it untrusted
//
// Unlike the vault's gate (mail_vault_gate.go) it judges a caller, not a file, so ur's own reads during a guarded call
// pass only where their content never reaches the caller: the readers withoutEvsContentGuard names, which
// TestContentGuardIsLeftAsideByTheseAlone holds to that list.
//
// Its limit: it knows a harness that has ur's hooks, by the caller's process and its ancestors. A process that detached
// itself from its harness looks like the person's own, and the same user can read ur's files and memory. It stops
// misuse by an agent that calls ur as it calls any program, and not a hostile one.
//
// On every leg. Safe for concurrent use.

package sidecar

import "context"

// How a guarded call reaches a path.
type evsContentUse int

const (
	// Shows its name, versions, size or times.
	evsContentName evsContentUse = iota + 1
	// Gives its content; of the repo as a whole, an export's, which asks of each path as well where it goes on.
	evsContentRead
	// Gives every file of the repo with no path asked of later: a git session's, a mount's. The refs it serves are
	// git-mode ones, on which no mail, vault file or inbox stands.
	evsContentWhole
	// Writes it.
	evsContentWrite
	// Gives the content of a version whose read names no path, as one that asks by token alone.
	evsContentUnnamed
)

// The guard. Safe for concurrent use.
type evsContentGuard interface {
	// Refuses what the guard's table refuses of path in repo, "" for the repo as a whole.
	admitContent(ctx context.Context, repo *EvsRepo, use evsContentUse, path string) error
	// Taints the caller's runs, durably, before something untrusted is given; again is nothing.
	taintContent(ctx context.Context) error
	// Whether taintContent did.
	contentTainted() bool
	// Gives the caller's runs the limited_use mark, durably, before something that carries it is given; again is nothing.
	// Refused where their model calls aren't checked against it.
	limitContent(ctx context.Context) error
	// Whether limitContent did.
	contentLimited() bool
	// Whether what the caller sends now comes from a tainted run, and from one that read limited-use data. An agent whose
	// run is not known is tainted; a person is neither.
	runsProvenance(ctx context.Context) (tainted bool, limitedUse bool)
}

// The context key for the guard on content.
type evsContentGuardKey struct{}

// ctx of a call that guard judges.
func withEvsContentGuard(ctx context.Context, guard evsContentGuard) context.Context {
	return context.WithValue(ctx, evsContentGuardKey{}, guard)
}

// ctx of a read whose content stays in ur, for no caller to see.
func withoutEvsContentGuard(ctx context.Context) context.Context {
	if evsContentGuardOf(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, evsContentGuardKey{}, nil)
}

// The guard of ctx's call, nil for none.
func evsContentGuardOf(ctx context.Context) evsContentGuard {
	guard, _ := ctx.Value(evsContentGuardKey{}).(evsContentGuard)
	return guard
}

// What a push on behalf of ctx's call says of the runs behind it, beside what the push itself was told: the run's
// tainted bit and its limited_use mark (I-7; DESIGN-COMPUTE §25.10). Neither for a call with no guard.
func evsRunsProvenance(ctx context.Context) (tainted bool, limitedUse bool) {
	if guard := evsContentGuardOf(ctx); guard != nil {
		return guard.runsProvenance(ctx)
	}
	return false, false
}

// Judges each of writes, whole paths of a call's push, and answers what its provenance says of the call's runs. Nothing
// for a call with no guard.
func (self *EvsRepo) admitWrites(ctx context.Context, paths ...string) (tainted bool, limitedUse bool, err error) {
	guard := evsContentGuardOf(ctx)
	if guard == nil {
		return false, false, nil
	}
	for _, path := range paths {
		if err := guard.admitContent(ctx, self, evsContentWrite, path); err != nil {
			return false, false, err
		}
	}
	tainted, limitedUse = guard.runsProvenance(ctx)
	return tainted, limitedUse, nil
}

// The guard on path of the repo, "" for the repo as a whole. Nil for a call with no guard.
func (self *EvsRepo) admitContent(ctx context.Context, use evsContentUse, path string) error {
	guard := evsContentGuardOf(ctx)
	if guard == nil {
		return nil
	}
	return guard.admitContent(ctx, self, use, path)
}

// The guard on one version of a read, before anything of it is opened.
func (self *EvsRepo) admitVersion(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) error {
	guard := evsContentGuardOf(ctx)
	if guard == nil {
		return nil
	}
	path := result.exportPath
	if read := result.pathOf(verified); read != nil {
		path = read.path
	}
	use := evsContentRead
	if path == "" {
		use = evsContentUnnamed
	}
	if err := guard.admitContent(ctx, self, use, path); err != nil {
		return err
	}
	if guard.contentTainted() && guard.contentLimited() {
		return nil
	}
	provenance, err := self.versionPush(ctx, result, verified)
	if err != nil {
		// as for evs_read: nobody can say what this version carries
		return err
	}
	if provenance.MarksLimitedUse() && !guard.contentLimited() {
		if err := guard.limitContent(ctx); err != nil {
			return err
		}
	}
	if guard.contentTainted() || self.trustsVersion(ctx, verified, provenance) {
		return nil
	}
	return guard.taintContent(ctx)
}

// What a version's push says of the run behind it, nil where nothing does. A read from this device's cache has it from
// there, or fails as the holder is away.
func (self *EvsRepo) versionPush(ctx context.Context, result *evsReadResult, verified *EvsVerifiedPath) (*EvsPushProvenance, error) {
	if result.provenanceRead {
		return result.provenance, nil
	}
	if evsProvenanceRead == nil || verified.Statement == nil {
		return nil, nil
	}
	return evsProvenanceRead(withoutEvsContentGuard(ctx), self, result, verified)
}

// Whether a version's push is one an agent's run may read untainted, by the judge a fetch has (evsContentTrust); not on a
// leg that links no judge.
func (self *EvsRepo) trustsVersion(ctx context.Context, verified *EvsVerifiedPath, provenance *EvsPushProvenance) bool {
	if evsContentTrust == nil || verified.Statement == nil {
		return false
	}
	signerSidecarId, err := IdFromBytes(verified.Statement.Push.GetSignerSidecarId())
	return err == nil && evsContentTrust(ctx, self.client, signerSidecarId, provenance)
}

// The judge of a push (GitFetchTrustOf), which git_fetch.go registers from its init. Written only by init.
var evsContentTrust func(ctx context.Context, client *EvsClient, signerSidecarId Id, provenance *EvsPushProvenance) bool
