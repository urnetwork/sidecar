//go:build !ios_extension && !sidecar_http && !js

// How a receiver hears that a block set it may read changed (§15.9.2's "Taking effect", D-BW-16).
//
//	the member's own  a consented device follows its member's mailbox already, and each publication ends with a write
//	                  there, so its hint is the set's hint
//	shared            a receiver that an EvsShare admits follows no mailbox. evs hints only who holds a lease, so it
//	                  leases each set it may read. A share reaches its log a moment before the repo's key reaches it,
//	                  so a lease it could not have is asked for again after LeaseRetryMinInterval, twice as long each
//	                  time to RetryInterval
//	a new share       the verified log brings it, and with it the next pass, which leases the set and reads it
//
// The leases and the log's callback last while the receiver runs. The component's goroutine alone uses them.
package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One secret repo that may hold a block set this device reads.
type mailBlockSource struct {
	repo Id
	// The mailbox of the repo's owner. A set for another one is refused.
	mailbox Id
	// An EvsShare admits this device, which is none of the owner's consented ones.
	shared bool
}

// What a generation's receiver follows.
type mailBlockWatches struct {
	// Each shared set's lease, by repo: what ends it. They stand at evs, which a storage join replaces.
	leases map[Id]func()
	evs    *EvsClient
	// How long the last pass that could not lease every set waited to ask again, zero once each has its lease.
	retryWait time.Duration
	// The verified log the callback stands on, and what removes it.
	authority     *ConfigAuthority
	removeEntries func()
}

// How long the next pass waits after one that leased every set, or did not: none, or longer than the last did.
func (self *mailBlockWatches) retry(settings *MailBlockSettings, leased bool) time.Duration {
	if leased {
		self.retryWait = 0
	} else {
		self.retryWait = min(max(2*self.retryWait, settings.LeaseRetryMinInterval), settings.RetryInterval)
	}
	return self.retryWait
}

// The secret repos of members with a mailbox that this device may read at now.
func mailBlockSources(state *AclState, sidecarId Id, now time.Time) []mailBlockSource {
	var sources []mailBlockSource
	for repo, row := range state.repos {
		if row.kind != protocol.RepoKind_REPO_KIND_SECRET || row.deleted {
			continue
		}
		consented := state.ConsentedFor(sidecarId, row.ownerId)
		if !consented && !slices.ContainsFunc(row.shares, func(share aclRepoShare) bool {
			return share.valid && share.subject == sidecarId && (share.expiresMs == 0 || now.UnixMilli() < share.expiresMs)
		}) {
			continue
		}
		mailbox, _, found := mailRepoOfKind(state, protocol.RepoKind_REPO_KIND_MAILBOX, func(record *protocol.AclRepo) bool { return mailRepoOwnedBy(record, row.ownerId) })
		if !found {
			continue
		}
		sources = append(sources, mailBlockSource{repo: repo, mailbox: mailbox, shared: !consented})
	}
	return sources
}

// Leases at evs, through its parts, the shared sets among sources that run follows none of yet, and ends the leases of
// the others. False where evs refused one. Called before the sets are read, so a change the read misses brings the next
// pass.
func (self *MailClient) leaseMailBlocks(run *mailComponentRun, evs *EvsClient, parts mailClientParts, sources []mailBlockSource) bool {
	watches := &run.blockWatches
	moved := watches.evs != evs
	watches.evs = evs
	for repo, stop := range watches.leases {
		if moved || !slices.ContainsFunc(sources, func(source mailBlockSource) bool { return source.shared && source.repo == repo }) {
			stop()
			delete(watches.leases, repo)
		}
	}
	leased := true
	for _, source := range sources {
		if !source.shared || watches.leases[source.repo] != nil {
			continue
		}
		stop, err := parts.watch(run.ctx, source.repo, self.changedMailBlocks)
		if err != nil {
			if run.ctx.Err() == nil {
				self.log.Warningf("[mail]block set %s: no watch yet: %v", source.repo, err)
			}
			leased = false
			continue
		}
		if watches.leases == nil {
			watches.leases = map[Id]func(){}
		}
		watches.leases[source.repo] = stop
	}
	return leased
}

// Hears of new shares from the verified log that stands now. Called before the state is read, so a share that lands
// meanwhile brings the next pass.
func (self *MailClient) followMailBlockShares(run *mailComponentRun) {
	authority, _ := self.sidecar.authority().(*ConfigAuthority)
	watches := &run.blockWatches
	if watches.authority == authority {
		return
	}
	if watches.removeEntries != nil {
		watches.removeEntries()
	}
	watches.authority, watches.removeEntries = authority, nil
	if authority == nil {
		return
	}
	watches.removeEntries = authority.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		if mailBlockShared(entry, self.sidecarId) {
			self.changedMailBlocks()
		}
	})
}

// Whether an applied entry may admit this device to a block set: a share that names it, or a base, which can hold one.
func mailBlockShared(entry *SidecarAuthorityEntry, sidecarId Id) bool {
	if entry == nil || !entry.Applied {
		return false
	}
	if entry.Kind == bridge.AuthEntryKindBase {
		return true
	}
	if entry.Signed == nil || bridge.SignedType(entry.Signed.GetType()) != bridge.SignedType_SIGNED_EVS_SHARE {
		return false
	}
	statement, err := ParseConfigStatement(bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_EVS_SHARE, entry.Signed.GetBody())
	share, ok := statement.(*protocol.EvsShare)
	return err == nil && ok && slices.Equal(share.GetSubject(), sidecarId[:])
}

// Ends what run follows, as its receiver stops or its generation ends.
func (self *MailClient) stopMailBlockWatches(run *mailComponentRun) {
	watches := run.blockWatches
	run.blockWatches = mailBlockWatches{}
	if watches.removeEntries != nil {
		watches.removeEntries()
	}
	for _, stop := range watches.leases {
		stop()
	}
}
