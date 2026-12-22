//go:build !ios_extension && !sidecar_http

// Repository instructions (§33.7). A clean current version cannot make an
// earlier import trustworthy. The reader must account for every version in
// the same ref, through the exact version whose bytes are being displayed.
package sidecar

import (
	"context"
	"errors"
	"sync"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The first touch wins even when several reads execute in parallel.
type harnessRepositoryGuidance struct {
	stateLock sync.Mutex
	seen      map[string]bool
}

// One key per repository and ref, or local worktree. No I/O under the lock.
func (self *harnessRepositoryGuidance) first(key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.seen[key] {
		return false
	}
	if self.seen == nil {
		self.seen = map[string]bool{}
	}
	self.seen[key] = true
	return true
}

// Only other devices that belong to this same member can supply guidance.
func harnessGuidanceSigner(network harnessDesignNetwork, own Id) func(Id) bool {
	var state *ConfigState
	if native, ok := network.(*harnessSidecarNetwork); ok {
		if verified, _, ok := native.sidecar.computeConfigHead(); ok {
			state = verified
		}
	}
	return func(signer Id) bool {
		if signer == (Id{}) {
			return false
		}
		if own == signer {
			return true
		}
		if state == nil {
			return false
		}
		a, b := state.Sidecar(own), state.Sidecar(signer)
		return a != nil && b != nil && a.MemberId != (Id{}) && a.MemberId == b.MemberId && len(a.TagIds) == 0 && len(b.TagIds) == 0
	}
}

// A dropped, ignored or unavailable version breaks the chain. Whole also
// covers any earlier lifetime of a file that was removed and recreated.
func harnessGuidanceTrusted(history *EvsHistory, info *EvsFileInfo, signer func(Id) bool) bool {
	if history == nil || !history.Whole || history.BelowUnknown || len(history.Versions) == 0 || history.RefId != info.RefId || !signer(info.SignerSidecarId) || harnessEvsTrust(info, info.SignerSidecarId) != harnessDesignTrustOwn {
		return false
	}
	for i, version := range history.Versions {
		if version == nil || version.Ignored || !signer(version.SignerSidecarId) || version.State != "" && version.State != "kept" {
			return false
		}
		if i == 0 && (version.Removed || version.Version != info.Version || version.PushId != info.PushId || version.SignerSidecarId != info.SignerSidecarId) {
			return false
		}
		provenance := version.Provenance
		if provenance == nil || provenance.Tainted || provenance.Imported || provenance.Refused {
			return false
		}
	}
	return true
}

// Called after the repo read grant, before emitting a result. A missing
// AGENTS.md alone selects CLAUDE.md. A refused or oversized file never does.
func (self *harnessDesignResult) guidance(ctx context.Context, network harnessDesignNetwork, repo harnessEvsRepo, repoId Id, ref string) (string, error) {
	call := self.call
	if call == nil || call.guidance == nil || call.guidanceBytes <= 0 || network.RepoKind(repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return "", nil
	}
	identity := network.Identity()
	if identity == nil {
		return "", errHarnessDesignUnenrolled
	}
	if ref == "" {
		ref = harnessEvsMainRef
	}
	if !call.guidance.first("evs:" + repoId.String() + ":" + ref) {
		return "", nil
	}
	runId := call.Run().Id()
	ctx = WithEvsReadContext(ctx, &EvsReadContext{Purpose: RecordReadPurposeRead, RunId: &runId})
	limit, _ := harnessEvsReadLimit(network.Mcp())
	limit = min(limit, call.guidanceBytes)
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		target := harnessEvsTarget(ctx, network, repoId, harnessRepoRead, name)
		target.Ref = ref
		if harnessGuard([]harnessGuardTarget{target}) != nil {
			return "", nil
		}
		args := &EvsReadArgs{Path: name, MaxByteCount: limit, Provenance: true, NoWait: true, RefName: []byte(ref)}
		content := &harnessLimitedBuffer{limit: limit}
		info, err := repo.ReadHead(ctx, args, content)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil || info == nil || content.over || !utf8.Valid(content.buffer.Bytes()) {
			return "", ctx.Err()
		}
		self.Meter(int64(content.buffer.Len()))
		if info.Provenance.MarksLimitedUse() {
			if err := call.Run().Mark(ctx, HarnessMarkLimitedUse); err != nil {
				return "", err
			}
		}
		history, err := repo.History(ctx, args)
		text := content.buffer.String()
		if err != nil || !harnessGuidanceTrusted(history, info, harnessGuidanceSigner(network, identity.SidecarId)) {
			if err := self.Untrusted(ctx); err != nil {
				return "", err
			}
			text = self.Fence(text)
		} else {
			self.Member()
		}
		return name + "\n" + text, ctx.Err()
	}
	return "", nil
}
