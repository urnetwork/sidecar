//go:build !ios_extension

// Whether a version of a ref that a caller builds on, or resumes from, went with a history the ref's pin fell from: an
// import or a site loss took it, and evs's history went on from an earlier version (§11.13). The versions after it do not
// follow its chain then, and a walk from there would end in a version rule alarm though nobody forged anything. A git
// push (evs_git_publish.go), the bundled git's fetch (git_fetch.go) and its push journal (git_journal.go) ask here first.

package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether version of the head's ref, chain there as the caller holds it, went with a history the ref's pin fell from: the
// pin holds a loss, and the verified head is below version or stands on another push at it. statements are evs's log after
// version as far as the caller read it, the rest being read here. The first of them names C at version as the head's
// history has it, which holds only where the walk from there reaches the head's own chain. False for any other log, which
// the caller's walk from chain then judges, with its alarm. A head read before the pin fell is read again first.
func (self *EvsRepo) baseLost(ctx context.Context, head *EvsVerifiedHead, version uint64, chain [sha256.Size]byte, statements []*protocol.EvsReadStatement) (bool, error) {
	if head.Version == version && head.Chain == chain {
		return false, nil
	}
	client, refId := self.client, head.RefId
	pin, pinned, err := client.pins.Pin(self.repoId, refId)
	if err != nil || !pinned || pin.Loss == nil {
		return false, err
	}
	if head.ask != nil && client.pins.fellSince(self.repoId, refId, head.ask) {
		if head, err = self.readHeadAlone(ctx, refId, true); err != nil {
			return false, err
		}
	}
	if head.Version <= version {
		return head.Version < version || head.Chain != chain, nil
	}
	if len(statements) == 0 {
		if statements, err = client.readLog(ctx, self.repoId, refId, version+1, version+1); err != nil || len(statements) == 0 {
			return false, err
		}
	}
	first, err := ParseEvsStatementFormat2(statements[0].GetStatement())
	if err != nil || first.Push.GetBaseVersion() != version {
		return false, nil
	}
	reached, err := EvsChainFromBytes(first.Push.GetBaseChain())
	if err != nil || reached == chain {
		return false, nil
	}
	for passed := version; ; {
		through := statements[len(statements)-1].GetVersion()
		walked, err := client.verifier.walk(ctx, self.repoId, refId, passed, reached, statements, through)
		if err != nil {
			return false, err
		}
		if len(walked) == 0 {
			return false, fmt.Errorf("%w: the log ends short of the head", ErrEvsChainBroken)
		}
		passed, reached = through, walked[len(walked)-1].Chain
		if head.Version <= passed {
			return reached == head.Chain, nil
		}
		pageThrough := min(head.Version, passed+uint64(max(1, client.settings.HistoryVersionCount)))
		if statements, err = client.readLog(ctx, self.repoId, refId, passed+1, pageThrough); err != nil {
			return false, err
		}
		if len(statements) == 0 {
			return false, fmt.Errorf("%w: the log ends short of the head", ErrEvsChainBroken)
		}
	}
}
