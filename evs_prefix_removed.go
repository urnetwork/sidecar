//go:build !ios_extension

// A path that evs serves as absent and whose newest event the reader's own walk still holds, a removal whose marker evs
// collected (QD-979), under a repo's folder rules (QD-1042): the walked removal is judged as the path's version. Allowed,
// the path is absent. Ignored, evs collected what it removed with it, so nothing here can bring the content back: the
// alarm says who removed it, and the read says that the content is gone rather than that there never was any. A device
// that mirrors the ref holds its own copy, which its repair writes back.

package sidecar

import (
	"context"
)

// evsPrefixReader's effective for a path served absent behind a walked removal; result is closed on an error.
func (self *evsPrefixJudge) effectiveWalkedRemoval(ctx context.Context, repo *EvsRepo, path string, result *evsReadResult) (*evsReadResult, *evsPrefixRead, error) {
	read := &evsPrefixRead{}
	refId := result.refId
	absent := result.replies[0]
	removal := absent.WalkedRemoval
	fail := func(err error) (*evsReadResult, *evsPrefixRead, error) {
		result.objects.close()
		return nil, nil, err
	}
	verdict, err := self.verdict(ctx, repo, refId, removal.Statement, &AclPrefixChange{TokenPath: removal.ChangePath, Removal: true})
	if err != nil {
		return fail(err)
	}
	switch verdict.Outcome {
	case AclPrefixAllowed:
		return result, read, nil
	case AclPrefixIgnored:
	default:
		return fail(evsPrefixUnreadError(verdict, path))
	}
	signerId, _ := IdFromBytes(removal.Statement.Push.GetSignerSidecarId())
	pushId, _ := IdFromBytes(removal.Statement.Push.GetPushId())
	record, _, err := self.client.pins.ReadRecord(repo.repoId, refId, path)
	if err != nil {
		return fail(err)
	}
	read.ignoredAbove = 1
	read.ignored = append(read.ignored, evsPrefixIgnoredPush{commitVersion: removal.CommitVersion, pushId: pushId})
	// the removal of a directory above the path says nothing of whether the path was there; this device's record does
	held := record != nil && record.Accepted != nil
	if held && record.Accepted.Absent || !held && len(removal.ChangePath) != len(absent.TokenPath) {
		self.alarm(repo.repoId, refId, signerId, path, removal.CommitVersion, &pushId, SidecarEvsAlarmDetailIgnored, 1)
		return result, read, nil
	}
	self.alarm(repo.repoId, refId, signerId, path, removal.CommitVersion, &pushId, SidecarEvsAlarmDetailUnavailable, 1)
	return fail(&EvsPrefixRuleError{Detail: EvsPrefixDetailUnavailable, Path: path})
}
