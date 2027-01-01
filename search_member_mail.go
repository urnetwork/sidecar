//go:build !ios_extension

package sidecar

import (
	"context"
	"slices"
	"time"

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
		return self.sharedMailJoin()
	}
	join, err := mail.searchJoin()
	if err != nil {
		return nil
	}
	return join
}

// The mailbox a share alone opens to this ephemeral device, a quick burner (§18.8): false for every other device, whose
// member's mail is its own client's to hold.
func sharedMailboxOf(acl *AclState, sidecarId Id, now time.Time) (Id, bool) {
	device := acl.sidecarState(sidecarId)
	if device == nil || !device.ephemeral {
		return Id{}, false
	}
	for _, repoId := range acl.RepoIds() {
		if row := acl.Repo(repoId); row.GetKind() != protocol.RepoKind_REPO_KIND_MAILBOX || !mailRepoOwnedBy(row, device.memberId) {
			continue
		}
		access := acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, now)
		if access.Rights.Has(AclEvsRead) && access.Reason == AclReasonEvsShare {
			return repoId, true
		}
	}
	return Id{}, false
}

// A quick burner runs no mail client. Its join reads the flags of the one mailbox its share opens, and passes over what
// the mailbox refers to in a group's repo, which no share opens to it.
func (self *memberSearchSource) sharedMailJoin() *MailSearchJoin {
	state := self.state()
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	mailbox, ok := sharedMailboxOf(acl, self.record.writer.sidecarId, self.host.running.clock.Now())
	if !ok {
		return nil
	}
	self.sharedLock.Lock()
	defer self.sharedLock.Unlock()
	if self.sharedJoin != nil && self.sharedJoin.source.MailboxId == mailbox {
		return self.sharedJoin
	}
	settings := DefaultMailSettings()
	join, err := NewMailSearchJoin(&MailSearchJoinArgs{
		View: &MailViewArgs{
			MailboxId: mailbox, Mailbox: newMailEvsStore(self.evs.Repo(mailbox), nil, settings.Store), Settings: settings.Store,
		},
		Settings: settings.Search, Clock: self.host.running.clock,
	})
	if err != nil {
		return nil
	}
	self.sharedJoin = join
	return join
}

// The key under which a context carries the mail table its search starts on (*mailSearchTable).
type searchMailTableKey struct{}

// The whole table of the mailbox and its referenced groups, for a search that starts: the one its context carries, whose
// age and writes were judged as the search started, else the one that stands now. No view until a background or mail
// sync has read it, or once it is past its age.
func (self *memberSearchSource) heldMail(ctx context.Context, repo Id) func() bool {
	table, ok := ctx.Value(searchMailTableKey{}).(*mailSearchTable)
	if !ok {
		join := self.mailJoin()
		if join == nil {
			return nil
		}
		if table = join.start(); table == nil {
			return nil
		}
	}
	if !slices.Contains(table.repoIds, repo) {
		return nil
	}
	return func() bool { return self.mailJoin() == table.join && table.stands() }
}

// The same table for a search that has started, whose cursor outlives the table's age.
func (self *memberSearchSource) standingMail(repo Id) func() bool {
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

// A cursor's immutable binding to the mailbox table that admitted its repo: a landed write and a sync that reads another
// table end it, and the table's age and a sync that reads the same do not (QD-1718).
func (join *MailSearchJoin) pinRepo(repo Id) func() bool {
	join.stateLock.Lock()
	current := join.standsWithLock() && (join.reader.args.MailboxId == repo || slices.Contains(join.groupIds, repo))
	table := &mailSearchTable{join: join, revision: join.revision}
	join.stateLock.Unlock()
	if !current {
		return nil
	}
	return table.stands
}

// Whether the last whole table read names repo, however long ago that was and whatever was written since.
func (join *MailSearchJoin) names(repo Id) bool {
	join.stateLock.Lock()
	defer join.stateLock.Unlock()
	return !join.syncedAt.IsZero() && (join.reader.args.MailboxId == repo || slices.Contains(join.groupIds, repo))
}

// What a remote search of this member's mail is served under: the last whole table names repo. Its age does not count,
// as it does where a local search starts: the requester joins its own flags and erasures to each hit
// (search_member_requester_rows.go), a query never makes this device read, and an indexer nobody searches on would
// otherwise refuse all but the seconds after each resync.
func (self *memberSearchSource) servedMail(repo Id) func() bool {
	join := self.mailJoin()
	if join == nil || !join.names(repo) {
		return nil
	}
	return func() bool { return self.mailJoin() == join && join.names(repo) }
}

// Whether this device keeps the index of repo's mail: the member's mail names it, where a message that lands during a
// round ends no more than the table's age does; or this is the network's indexer enclave, which has no table of flags,
// and the mailbox's owner let it in (DESIGN-COMPUTE 11.10).
func (self *memberSearchSource) syncsMail(state *ConfigState, acl *AclState, repo Id, now time.Time) bool {
	return self.servedMail(repo) != nil || state.enclaveMailboxSeat(acl, self.record.writer.sidecarId, repo, now.UnixMilli())
}

// Whether repo is a mailbox its owner let this device, the network's indexer enclave, into (DESIGN-COMPUTE 11.10). A
// member's device reads its mailbox's main ref for the member's mail, which pins it. The enclave has no mail to read
// there, so nothing but search asks it for the ref.
func (self *memberSearchSource) seatedMailbox(repo *SearchScopeRepo) bool {
	state := self.state()
	if state == nil || repo.Kind != protocol.RepoKind_REPO_KIND_MAILBOX {
		return false
	}
	acl, err := state.Acl()
	return err == nil && state.enclaveMailboxSeat(acl, self.record.writer.sidecarId, repo.RepoId, self.host.running.clock.Now().UnixMilli())
}

// Search joins only the current bound member's flags and reads them from RAM. The table's age does not count: a search
// under way past it would take spam and trash for unknown, and show them.
func (self *memberSearchSource) MailFlags(ctx context.Context, repo Id, month MailYearMonth, message Id) (*SearchMailFlags, bool, error) {
	join := self.mailJoin()
	if join == nil || !join.stands() {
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

// The mail table for a new search whose scope may hold mail, in the context that opens the rest of it, read again first
// as MailClient.Search does before each of its own: past MailSearchSettings.RefreshInterval the table admits no new
// search, and the mailbox would stay out of every one until the next resync. The read is of the whole table and names
// nothing of the query (I-19). The table is judged here alone: what the search opens next takes a while, and a table
// that came of age meanwhile would leave the mailbox out of a search that had just found it good. A write that lands
// meanwhile ends the search as it ends any other, and the search says so.
func (self *SearchEngine) refreshMail(ctx context.Context, repoIds []Id) context.Context {
	source, ok := self.args.Scope.(*memberSearchSource)
	if !ok {
		return ctx
	}
	state, join := source.state(), source.mailJoin()
	if state == nil || join == nil {
		return ctx
	}
	table := join.start()
	if table == nil {
		named := slices.ContainsFunc(repoIds, func(repo Id) bool { return searchRepoHoldsMail(state, repo) })
		if 0 < len(repoIds) && !named {
			return ctx
		}
		// a write that landed while the table was read is in the next read alone
		for self.awaitMail(ctx, source.host, join, named) {
			if table = join.start(); table != nil || !join.overtaken() {
				break
			}
		}
	}
	if table == nil {
		return ctx
	}
	return context.WithValue(ctx, searchMailTableKey{}, table)
}

// Waits for one read of the mail table, within the search's one wait, since a person who searches everything looks for
// mail too: whether it ended. A search that names no mail repo waits for no read older than that: with the store out of
// reach the read waits for it, and each search typed meanwhile would stand as long again. The read itself outlasts the
// search, for the next one.
func (self *SearchEngine) awaitMail(ctx context.Context, host *memberSearchHost, join *MailSearchJoin, named bool) bool {
	synced, startedAt := host.syncMail(join)
	wait := searchSyncWaitOf(ctx)
	if wait == nil {
		return false
	}
	var late <-chan time.Time
	if !named {
		left := wait.remaining() - self.clock.Now().Sub(startedAt)
		if left <= 0 {
			return false
		}
		late = self.clock.After(left)
	}
	waitCtx, release := wait.bound(ctx)
	defer release()
	select {
	case <-synced:
		return true
	case <-late:
	case <-waitCtx.Done():
	}
	return false
}

// The host's one read of the mail table for searches, started where none runs, and when it started; it closes when that
// read ends. A read that failed leaves the table stale, so the next search starts another.
func (self *memberSearchHost) syncMail(join *MailSearchJoin) (<-chan struct{}, time.Time) {
	self.mailSyncLock.Lock()
	defer self.mailSyncLock.Unlock()
	if self.mailSynced != nil {
		return self.mailSynced, self.mailSyncStartedAt
	}
	synced := make(chan struct{})
	self.mailSynced, self.mailSyncStartedAt = synced, self.running.clock.Now()
	go func() {
		defer func() {
			self.mailSyncLock.Lock()
			defer self.mailSyncLock.Unlock()
			self.mailSynced = nil
			close(synced)
		}()
		join.Sync(self.ctx)
	}()
	return synced, self.mailSyncStartedAt
}

// Only the authenticated remote corpus can supply this witness. An
// indexer never opens the owner's flags or joins the owner's groups.
// The requester still filters each candidate on its own device.
type memberSearchMailboxSeat func(*ConfigState, Id, Id) bool

// Keep the ref's readiness and the original reader check. Only a
// nonwriter with a live seat and an intact receipt can serve for the
// owner. A missing view never triggers a fetch or a fallback.
func (self *memberSearchSource) holdMailbox(ctx context.Context, repo *SearchScopeRepo, state *ConfigState, seat memberSearchMailboxSeat) {
	var held func() bool
	if seat == nil {
		held = self.heldMail(ctx, repo.RepoId)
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
