//go:build !ios_extension

package sidecar

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The active member's mail client, where it is bound to the same enrolled EVS client; nil for none.
func (self *memberSearchSource) mailClient() *MailClient {
	mail, _ := self.host.running.mail.Load().(*MailClient)
	if mail == nil {
		return nil
	}
	binding, _, err := mail.bound()
	if err != nil || binding.Evs != self.evs {
		return nil
	}
	return mail
}

// What this device holds of a mail hit beyond its row: the i/ entry its message list has already read, whose start is
// the hit's snippet (§16.10's doc tables). Nil on a device with no mail of its own; no hit makes it read the store.
func (self *memberSearchSource) display(Id, Id) SearchDisplaySource {
	mail := self.mailClient()
	if mail == nil {
		return nil
	}
	return mail.SearchDisplay()
}

// The active member mailbox must be bound to the same enrolled EVS client. Resolving the join opens no remote view.
func (self *memberSearchSource) mailJoin() *MailSearchJoin {
	mail := self.mailClient()
	if mail == nil {
		return nil
	}
	join, err := mail.searchJoin()
	if err != nil {
		return nil
	}
	return join
}

// The whole table of the mailbox and its referenced groups, or no view until a background or mail sync has read it.
func (self *memberSearchSource) heldMail(repo Id) func() bool {
	join := self.mailJoin()
	if join == nil {
		return nil
	}
	held := join.pinRepo(repo)
	if held == nil {
		return nil
	}
	return func() bool { return self.mailJoin() == join && held() }
}

// A cursor's immutable binding to the mailbox table that admitted its repo.
func (join *MailSearchJoin) pinRepo(repo Id) func() bool {
	join.stateLock.Lock()
	current := join.synced && !join.stale && join.clock.Now().Sub(join.syncedAt) < join.settings.RefreshInterval &&
		(join.reader.args.MailboxId == repo || slices.Contains(join.groupIds, repo))
	revision := join.revision
	join.stateLock.Unlock()
	if !current {
		return nil
	}
	return func() bool {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		return join.revision == revision && join.synced && !join.stale && join.clock.Now().Sub(join.syncedAt) < join.settings.RefreshInterval
	}
}

// Whether the last whole table read names repo, however long ago that was and whatever was written since.
func (join *MailSearchJoin) names(repo Id) bool {
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	return !join.syncedAt.IsZero() && (join.reader.args.MailboxId == repo || slices.Contains(join.groupIds, repo))
}

// What a remote search of this member's mail is served under: the last whole table names repo. Its age does not count,
// as it does for a local search: the requester joins its own flags and erasures to each hit
// (search_member_requester_rows.go), a query never makes this device read, and an indexer nobody searches on would
// otherwise refuse all but the seconds after each resync.
func (self *memberSearchSource) servedMail(repo Id) func() bool {
	join := self.mailJoin()
	if join == nil || !join.names(repo) {
		return nil
	}
	return func() bool { return self.mailJoin() == join && join.names(repo) }
}

// Search joins only the current bound member's flags and reads them from RAM.
func (self *memberSearchSource) MailFlags(ctx context.Context, repo Id, month MailYearMonth, message Id) (*SearchMailFlags, bool, error) {
	join := self.mailJoin()
	if join == nil || !join.fresh() {
		return nil, false, nil
	}
	return join.MailFlags(ctx, repo, month, message)
}

// A background window, timer or explicit sync may refresh mail's f/, i/ and r/ once, independently of typed text.
func (self *SearchEngine) refreshScope(ctx context.Context, requested *Id) error {
	if source, ok := self.args.Scope.(*memberSearchSource); ok {
		state := source.state()
		if state == nil {
			return ErrSidecarSearchUnavailable
		}
		if requested == nil || searchRepoHoldsMail(state, *requested) {
			if join := source.mailJoin(); join != nil {
				if err := join.Sync(ctx); err != nil {
					// An incomplete member flag table keeps its repos out; a failure does not strand unrelated files.
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if requested != nil {
						return err
					}
				}
			}
		}
	}
	_, err := self.args.Scope.Repos(ctx)
	return err
}

// Reads the member's mail table again for a round of repo's index, where repo holds mail. The write a round answers
// is what made the table stale, and nothing else reads it before the app's next foreground or the hourly resync.
func (self *memberSearchSource) syncMail(ctx context.Context, repo Id) error {
	state := self.state()
	if state == nil {
		return nil
	}
	join := self.mailJoin()
	if join == nil || !searchRepoHoldsMail(state, repo) {
		return nil
	}
	return join.Sync(ctx)
}

// Whether the signed row makes repo a mailbox or a group's inbox.
func searchRepoHoldsMail(state *ConfigState, repo Id) bool {
	row := state.Repo(repo)
	return row.GetKind() == protocol.RepoKind_REPO_KIND_MAILBOX || AclRepoIsInbox(row)
}

// Reads the member's mail table again beside a new search whose scope may hold mail, as MailClient.Search does before
// each of its own: past MailSearchSettings.RefreshInterval the table joins no hit, and the mailbox would stay out of
// every search until the next resync. The read is of the whole table and names nothing of the query (I-19). A search
// that names a mail repo waits for it, within the search's one wait; any other starts it and goes on. The read itself
// outlasts the search, for the next one.
func (self *SearchEngine) refreshMail(ctx context.Context, repoIds []Id) {
	source, ok := self.args.Scope.(*memberSearchSource)
	if !ok {
		return
	}
	state, join := source.state(), source.mailJoin()
	if state == nil || join == nil || join.fresh() {
		return
	}
	named := slices.ContainsFunc(repoIds, func(repo Id) bool { return searchRepoHoldsMail(state, repo) })
	if 0 < len(repoIds) && !named {
		return
	}
	synced := source.host.syncMail(join)
	wait := searchSyncWaitOf(ctx)
	if !named || wait == nil {
		return
	}
	waitCtx, release := wait.bound(ctx)
	defer release()
	select {
	case <-synced:
	case <-waitCtx.Done():
	}
}

// The host's one read of the mail table for searches, started where none runs; it closes when that read ends. A read
// that failed leaves the table stale, so the next search starts another.
func (self *memberSearchHost) syncMail(join *MailSearchJoin) <-chan struct{} {
	self.mailSyncLock.Lock()
	defer self.mailSyncLock.Unlock()
	if self.mailSynced != nil {
		return self.mailSynced
	}
	synced := make(chan struct{})
	self.mailSynced = synced
	go func() {
		defer func() {
			self.mailSyncLock.Lock()
			defer self.mailSyncLock.Unlock()
			self.mailSynced = nil
			close(synced)
		}()
		join.Sync(self.ctx)
	}()
	return synced
}

// Only the authenticated remote corpus can supply this witness. An
// indexer never opens the owner's flags or joins the owner's groups.
// The requester still filters each candidate on its own device.
type memberSearchMailboxSeat func(*ConfigState, Id, Id) bool

// Keep the ref's readiness and the original reader check. Only a
// nonwriter with a live seat and an intact receipt can serve for the
// owner. A missing view never triggers a fetch or a fallback.
func (self *memberSearchSource) holdMailbox(repo *SearchScopeRepo, state *ConfigState, seat memberSearchMailboxSeat) {
	var held func() bool
	if seat == nil {
		held = self.heldMail(repo.RepoId)
	} else if repo.Readable && repo.Kind == protocol.RepoKind_REPO_KIND_MAILBOX && !repo.GroupInbox &&
		repo.ReceiptRequired && !repo.receiptSkipped && state != nil {
		guest, mailbox := self.record.writer.sidecarId, repo.RepoId
		current := func() bool { return seat(state, guest, mailbox) }
		if current() {
			held = current
		}
	}
	holdMailboxRefs(repo, held)
}

// Admits repo's refs only while held stands; nil leaves them out.
func holdMailboxRefs(repo *SearchScopeRepo, held func() bool) {
	if held == nil {
		for _, ref := range repo.Refs {
			ref.Unbuilt = true
		}
		return
	}
	authorized := repo.valid
	repo.valid = func() bool { return authorized() && held() }
}
