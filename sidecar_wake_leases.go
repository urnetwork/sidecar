//go:build !ios_extension && !sidecar_http

// What wakes a phone whose app is closed (§18.7, §16.6's phone row, §15.4; owner decisions 88, 573): evs hints a client
// about a repo only while a lease of it stands, and a closed app has none but those it left. An app host calls
// HoldWakeLeases once its Sidecar is online, in each wake, and once a day in the background, since a lease lasts 7 days
// from its last renewal. It holds these, each made to outlive the app (EvsSubscribeArgs.Wakes):
//
//	approvals  a/ on the main ref of the vault, where each request's notice stands, and the team record where this
//	           device reads it (ApprovalPhone). Never the vault whole: each model call pushes to it
//	mail       m/ on the main ref of the member's own mailbox: a message that another device filed. Never the mailbox
//	           whole: a message that is read or moved elsewhere wakes nobody. A Community receiver wakes its paired
//	           devices itself (mail_remote_wake.go), and needs none
//	ends       ends/ on the main ref of the member's vault: what ended on another device of theirs (sidecar_wake_ends.go)
//	requests   where members ask each other for access (SidecarDirectorySettings.AccessRequests), the paths of the team
//	           directory's notices that the open app holds too: the targets whose requests this device decides, and each
//	           request of its own that may still be answered. They go with the approvals, since they are asked and
//	           answered as those, and follow each request that is filed or answered while the app is open. The two others
//	           don't wait for this one, nor for its error
//
// Every other lease of a phone ends with its client (evs_subscribe.go's wakes row), and these as the device signs out
// of its network, before its client is removed (BeginLogout), and each as its person turns those notifications off on this
// phone, or, for mail, those of every address of theirs on any device. What evs couldn't be asked to end by then wakes nobody: the
// server drops the phone's push token with the client. It reads and leases alone: it
// decides, sends and starts nothing. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"
)

// This Sidecar has no evs client to lease through: it isn't enrolled, or its store isn't open.
var ErrWakeLeasesNoEvs = errors.New("wake leases: no evs client")

// What the person wants to be told of on this phone while its app is closed.
type WakeLeasesArgs struct {
	Approvals bool
	Mail      bool
	// what ended on the person's other devices
	Ends bool
}

// What HoldWakeLeases holds.
type WakeLeasesHeld struct {
	// The approval logs' leases, and what the read of the approvals came to; nil where approvals aren't wanted.
	Approvals *ApprovalPhoneResynced
	// The member's mailbox is leased.
	Mailbox bool
	// What ends on the member's other devices is leased.
	Ends bool
	// How many paths of requests for access are leased; 0 while members can't ask for any.
	RequestPathCount int
	// Mail is wanted here, and the member has the notifications of every address of theirs off, so the mailbox isn't leased.
	MailOff bool
}

// The leases of the mailbox and of the requests for access, by the client they were made through.
type sidecarWakeLeases struct {
	// one call at a time
	holdLock sync.Mutex

	// the person wants no approval on this phone while its app is closed, so the open app leases none either: each would
	// outlive it
	approvalsOff atomic.Bool
	// asks the open app to read the approvals again (followApprovalNotices), nil while none does
	resync atomic.Pointer[func()]

	client       *EvsClient
	leaser       *approvalPhoneEvsLeaser
	mailboxId    Id
	mailboxLease *EvsSubscription
	endsVaultId  Id
	endsLease    *EvsSubscription

	directoryId Id
	// by the paths of each
	requestLeases map[string]*EvsSubscription
}

// How long the requests' leases may take to follow a request that was filed or answered in the open app: 1 min.
const sidecarWakeFollowTimeout = time.Minute

// What HoldWakeLeases keeps between its calls, made at the first.
func (self *Sidecar) wakeLeasesState() *sidecarWakeLeases {
	if leases, ok := self.wakeLeases.Load().(*sidecarWakeLeases); ok {
		return leases
	}
	self.wakeLeases.CompareAndSwap(nil, &sidecarWakeLeases{})
	return self.wakeLeases.Load().(*sidecarWakeLeases)
}

// Takes or renews the leases args wants, reading this device's approvals on the way, and ends the others that wake its
// closed app, an earlier process's among them: with nothing wanted, all of them. A part that fails leaves the other's lease,
// and its error is joined to the answer's. An end that evs can't be asked for now is asked for until the lease has lapsed.
func (self *Sidecar) HoldWakeLeases(ctx context.Context, args *WakeLeasesArgs) (*WakeLeasesHeld, error) {
	leases := self.wakeLeasesState()
	leases.holdLock.Lock()
	defer leases.holdLock.Unlock()
	client := self.EvsClient()
	if client == nil {
		return nil, ErrWakeLeasesNoEvs
	}
	if err := client.subscriber.load(); err != nil {
		return nil, err
	}
	if leases.client != client {
		// a store that was joined has a client of its own
		if leases.client == nil {
			context.AfterFunc(self.ctx, func() { leases.end(self) })
		}
		leases.letGo(self)
		leases.client, leases.leaser = client, newApprovalPhoneEvsLeaser(self.ctx, client)
	}
	held := &WakeLeasesHeld{}
	var err, mailErr, endsErr, requestsErr error
	wereOff := leases.approvalsOff.Swap(!args.Approvals)
	if args.Approvals {
		phoneArgs := &ApprovalPhoneArgs{Leaser: leases.leaser}
		if resync := leases.resync.Load(); resync != nil {
			phoneArgs.Hinted = *resync
			if wereOff {
				// the open app follows them again
				defer phoneArgs.Hinted()
			}
		}
		var phone *ApprovalPhone
		if phone, err = self.BindApprovalPhone(phoneArgs); err == nil {
			held.Approvals, err = phone.Resync(ctx)
		}
	} else {
		leases.endApprovals(self)
	}
	mailboxId := Id{}
	if args.Mail {
		if mailboxId, mailErr = self.ownMailbox(); mailErr == nil && mailboxId != (Id{}) {
			var notifies bool
			notifies, mailErr = self.mail.Load().(*MailClient).notifies(ctx, mailboxId)
			held.MailOff = mailErr == nil && !notifies
		}
	}
	switch {
	case mailErr != nil:
		// nobody knows better, so what stands goes on
	case mailboxId == (Id{}) || held.MailOff:
		leases.endMailbox()
	default:
		mailErr = leases.holdMailbox(ctx, mailboxId)
	}
	held.Mailbox = leases.mailboxLease != nil
	if args.Ends {
		endsErr = leases.holdEnds(ctx, self)
	} else {
		leases.endEnds()
	}
	held.Ends = leases.endsLease != nil
	if args.Approvals && self.settings.Directory.AccessRequests {
		requestsErr = leases.holdRequests(ctx, self)
	} else {
		leases.endRequests()
	}
	held.RequestPathCount = leases.requestPathCount()
	if err == nil && mailErr == nil && (held.Approvals == nil || len(held.Approvals.Leased) == held.Approvals.LeasesWanted) {
		// all that this device is to be woken by is held: what else an earlier process left goes, as after its member may
		// approve nothing here any more
		client.subscriber.endEach(func(state *evsSubscriptionState) bool {
			return state.stored && state.wakes && (requestsErr == nil || !evsLeasesRequests(state)) && (endsErr == nil || !evsLeasesEnds(state))
		})
	}
	return held, errors.Join(err, mailErr, endsErr, requestsErr)
}

// Whether state is the lease of a mailbox's messages. No approval's is: theirs are of a/, or of a whole repo.
func evsLeasesMailbox(state *evsSubscriptionState) bool {
	return slices.Equal(state.paths, []string{mailMessageFamily})
}

// Whether state is the lease of requests for access: every path of it is a notice's or a target's.
func evsLeasesRequests(state *evsSubscriptionState) bool {
	return len(state.paths) != 0 && !slices.ContainsFunc(state.paths, func(path string) bool {
		return !DirectoryLeasePathAllowed(path) && !DirectoryLeasePathAllowed(path+"/")
	})
}

// Ends the leases that wake this device for requests, and what showed those to the person.
func (self *sidecarWakeLeases) endApprovals(sidecar *Sidecar) {
	if phone := sidecar.ApprovalPhone(); phone != nil {
		phone.Close()
	}
	self.client.subscriber.endEach(func(state *evsSubscriptionState) bool {
		return state.wakes && !evsLeasesMailbox(state) && !evsLeasesEnds(state) && !evsLeasesRequests(state)
	})
}

// Drops the leases on access requests, and ends the subscriptions that would have kept them.
func (self *sidecarWakeLeases) endRequests() {
	self.directoryId, self.requestLeases = Id{}, nil
	self.client.subscriber.endEach(func(state *evsSubscriptionState) bool { return state.wakes && evsLeasesRequests(state) })
}

// Ends the lease that wakes this device for mail.
func (self *sidecarWakeLeases) endMailbox() {
	self.mailboxId, self.mailboxLease = Id{}, nil
	self.client.subscriber.endEach(func(state *evsSubscriptionState) bool { return state.wakes && evsLeasesMailbox(state) })
}

// Leases what ends on the member's other devices, nothing while they have no vault.
func (self *sidecarWakeLeases) holdEnds(ctx context.Context, sidecar *Sidecar) error {
	vaultId, err := sidecar.wakeEndsVaultId()
	if errors.Is(err, ErrHarnessConfigNoVault) {
		self.endEnds()
		return nil
	}
	if err != nil {
		// nobody knows better, so what stands goes on
		return err
	}
	if self.endsLease != nil && self.endsVaultId == vaultId {
		// the client's rounds renew it
		return nil
	}
	if self.endsLease != nil {
		self.endsLease.Close()
		self.endsVaultId, self.endsLease = Id{}, nil
	}
	lease, err := self.client.Repo(vaultId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{wakeEndsDirectory}, Wakes: true})
	if err != nil {
		return err
	}
	self.endsVaultId, self.endsLease = vaultId, lease
	return nil
}

// Ends the lease that wakes this device for what ends elsewhere.
func (self *sidecarWakeLeases) endEnds() {
	self.endsVaultId, self.endsLease = Id{}, nil
	self.client.subscriber.endEach(func(state *evsSubscriptionState) bool { return state.wakes && evsLeasesEnds(state) })
}

// Forgets what this process holds, once no call takes any more. evs keeps the leases: they wake the closed app.
func (self *sidecarWakeLeases) end(sidecar *Sidecar) {
	self.holdLock.Lock()
	defer self.holdLock.Unlock()
	self.letGo(sidecar)
}

// Forgets the leases of the client before, and what they told. holdLock is held.
func (self *sidecarWakeLeases) letGo(sidecar *Sidecar) {
	if phone := sidecar.ApprovalPhone(); phone != nil {
		phone.Close()
	}
	self.mailboxId, self.mailboxLease = Id{}, nil
	self.endsVaultId, self.endsLease = Id{}, nil
	self.directoryId, self.requestLeases = Id{}, nil
}

// The mailbox of this device's member, zero for none. An error is no word for none: the state isn't read yet.
func (self *Sidecar) ownMailbox() (Id, error) {
	mail, ok := self.mail.Load().(*MailClient)
	if !ok {
		// this Sidecar was opened without mail
		return Id{}, ErrMailUnbound
	}
	mailboxId, err := mail.mailboxId()
	if errors.Is(err, ErrMailNoMailbox) {
		return Id{}, nil
	}
	return mailboxId, err
}

// Leases mailboxId's messages, ending the lease of another.
func (self *sidecarWakeLeases) holdMailbox(ctx context.Context, mailboxId Id) error {
	if self.mailboxLease != nil && self.mailboxId == mailboxId {
		// the client's rounds renew it
		return nil
	}
	if self.mailboxLease != nil {
		self.mailboxLease.Close()
		self.mailboxId, self.mailboxLease = Id{}, nil
	}
	lease, err := self.client.Repo(mailboxId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{mailMessageFamily}, Wakes: true})
	if err != nil {
		return err
	}
	self.mailboxId, self.mailboxLease = mailboxId, lease
	return nil
}

// Leases the paths of the requests that this device is asked or waits for.
func (self *sidecarWakeLeases) holdRequests(ctx context.Context, sidecar *Sidecar) error {
	directory, err := sidecar.DirectoryClient()
	if err != nil {
		return err
	}
	directory.Requests().followWakePaths(func(context.Context) {
		// not on the caller's time: a person's request waits for no lease
		go connect.HandleError(func() { self.followRequests(sidecar) })
	})
	directoryId, paths, err := directory.Requests().wakePaths(ctx)
	if err != nil {
		// nobody knows better, so what stands goes on
		return err
	}
	// a wake that is under way, and an open app, read what changed at once
	return self.holdRequestPaths(ctx, directoryId, paths, directory.ViewSync)
}

// Holds what the requests call for now, while the app that asked for them runs: a request filed a moment before the app is
// closed wakes it as any other. Nothing where they aren't held any more.
func (self *sidecarWakeLeases) followRequests(sidecar *Sidecar) {
	self.holdLock.Lock()
	defer self.holdLock.Unlock()
	if self.requestLeases == nil || self.client != sidecar.EvsClient() {
		return
	}
	ctx, cancel := context.WithTimeout(sidecar.ctx, sidecarWakeFollowTimeout)
	defer cancel()
	if err := self.holdRequests(ctx, sidecar); err != nil && ctx.Err() == nil {
		sidecar.log.Infof("[wake]the leases of the requests for access stay as they were: %s", err)
	}
}

// Leases paths on directoryId's notices, and then ends the leases of others, so that evs holds what stays wanted throughout.
func (self *sidecarWakeLeases) holdRequestPaths(ctx context.Context, directoryId Id, paths []string, changed func()) error {
	if len(paths) == 0 || directoryId != self.directoryId {
		// the kept ones of an earlier process are taken over, or end with it
		for _, lease := range self.requestLeases {
			lease.Close()
		}
		self.directoryId, self.requestLeases = directoryId, map[string]*EvsSubscription{}
	}
	wanted := map[string]bool{}
	for chunk := range slices.Chunk(paths, max(1, self.client.settings.SubscribeMaxPrefixCount)) {
		names := []string{}
		for _, path := range chunk {
			names = append(names, strings.TrimSuffix(path, "/"))
		}
		key := strings.Join(names, "\n")
		wanted[key] = true
		if self.requestLeases[key] != nil {
			// the client's rounds renew it
			continue
		}
		lease, err := self.client.Repo(directoryId).Subscribe(ctx, &EvsSubscribeArgs{
			RefName: DirectoryCardsRefName(),
			Paths:   names,
			Wakes:   true,
			Changes: func(*EvsRepoChange) { changed() },
		})
		if err != nil {
			return err
		}
		self.requestLeases[key] = lease
	}
	for key, lease := range self.requestLeases {
		if !wanted[key] {
			lease.Close()
			delete(self.requestLeases, key)
		}
	}
	return nil
}

// How many paths the leases on requests stand on.
func (self *sidecarWakeLeases) requestPathCount() int {
	count := 0
	for key := range self.requestLeases {
		count += 1 + strings.Count(key, "\n")
	}
	return count
}

// ApprovalPhoneLeaser over an EvsClient's subscriptions, each made to wake the closed app.
type approvalPhoneEvsLeaser struct {
	ctx    context.Context
	client *EvsClient
}

var _ ApprovalPhoneLeaser = (*approvalPhoneEvsLeaser)(nil)

// Leases through client until ctx ends.
func newApprovalPhoneEvsLeaser(ctx context.Context, client *EvsClient) *approvalPhoneEvsLeaser {
	return &approvalPhoneEvsLeaser{ctx: ctx, client: client}
}

// See ApprovalPhoneLeaser.
func (self *approvalPhoneEvsLeaser) Lease(lease ApprovalPhoneLease, callback func(lease ApprovalPhoneLease)) (func(), error) {
	args := &EvsSubscribeArgs{Wakes: true, Changes: func(*EvsRepoChange) { callback(lease) }}
	if !lease.EveryRef {
		args.RefName = EvsMainRefName
		if lease.Ref != "" {
			args.RefName = []byte(lease.Ref)
		}
		if lease.Prefix != "" {
			args.Paths = []string{strings.TrimSuffix(lease.Prefix, "/")}
		}
	}
	subscription, err := self.client.Repo(lease.RepoId).Subscribe(self.ctx, args)
	if err != nil {
		return nil, err
	}
	return subscription.Close, nil
}

// What an earlier process left leased to wake the app, and nothing in this one has taken over. One on a ref that isn't
// main can't be named, and none is made.
func (self *approvalPhoneEvsLeaser) Standing(repoId Id) ([]ApprovalPhoneLease, error) {
	kept, err := self.kept(repoId)
	if err != nil {
		return nil, err
	}
	return slices.SortedFunc(maps.Keys(kept), approvalPhoneLeaseCmp), nil
}

// See ApprovalPhoneLeaser.
func (self *approvalPhoneEvsLeaser) Drop(lease ApprovalPhoneLease) error {
	kept, err := self.kept(lease.RepoId)
	if err != nil {
		return err
	}
	for _, id := range kept[lease] {
		self.client.subscriber.unsubscribe(id)
	}
	return nil
}

// The kept subscriptions of repoId's approval leases, by the lease each is. The mailbox's are none of them, nor are the
// vault's of what ended.
func (self *approvalPhoneEvsLeaser) kept(repoId Id) (map[ApprovalPhoneLease][]Id, error) {
	subscriber := self.client.subscriber
	if err := subscriber.load(); err != nil {
		return nil, err
	}
	mainRefId, err := self.client.Repo(repoId).resolveRefId(self.ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, err
	}
	subscriber.stateLock.Lock()
	defer subscriber.stateLock.Unlock()
	kept := map[ApprovalPhoneLease][]Id{}
	for _, state := range subscriber.subscriptions {
		if !state.stored || !state.wakes || state.repoId != repoId || evsLeasesEnds(state) {
			continue
		}
		lease := ApprovalPhoneLease{RepoId: repoId}
		switch {
		case state.refId == nil && len(state.paths) == 0:
			lease.EveryRef = true
		case state.refId != nil && *state.refId == mainRefId && len(state.paths) == 1:
			lease.Prefix = state.paths[0] + "/"
		default:
			continue
		}
		kept[lease] = append(kept[lease], state.id)
	}
	return kept, nil
}
