//go:build !ios_extension

// What wakes a phone whose app is closed (§18.7, §16.6's phone row, §15.4; owner decisions 88, 573): evs hints a client
// about a repo only while a lease of it stands, and a closed app has none but those it left. An app host calls
// HoldWakeLeases once its Sidecar is online, in each wake, and once a day in the background, since a lease lasts 7 days
// from its last renewal. It holds two, both made to outlive the app (EvsSubscribeArgs.Wakes):
//
//	approvals  a/ on the main ref of the vault, where each request's notice stands, and the team record where this
//	           device reads it (ApprovalPhone). Never the vault whole: each model call pushes to it
//	mail       m/ on the main ref of the member's own mailbox: a message that another device filed. Never the mailbox
//	           whole: a message that is read or moved elsewhere wakes nobody. A Community receiver wakes its paired
//	           devices itself (mail_remote_wake.go), and needs none
//
// Every other lease of a phone ends with its client (evs_subscribe.go's wakes row), and these two as the device signs out
// of its network, before its client is removed (BeginLogout), and as its person turns the app's notifications off
// (EndWakeLeases). What evs couldn't be asked to end by then wakes nobody: the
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
)

// This Sidecar has no evs client to lease through: it isn't enrolled, or its store isn't open.
var ErrWakeLeasesNoEvs = errors.New("wake leases: no evs client")

// What HoldWakeLeases holds.
type WakeLeasesHeld struct {
	// The approval logs' leases, and what the read of the approvals came to.
	Approvals *ApprovalPhoneResynced
	// The member's mailbox is leased.
	Mailbox bool
}

// The lease of the mailbox, by the client it was made through.
type sidecarWakeLeases struct {
	// one call at a time
	holdLock sync.Mutex

	client       *EvsClient
	leaser       *approvalPhoneEvsLeaser
	mailboxId    Id
	mailboxLease *EvsSubscription
}

func (self *Sidecar) wakeLeasesState() *sidecarWakeLeases {
	if leases, ok := self.wakeLeases.Load().(*sidecarWakeLeases); ok {
		return leases
	}
	self.wakeLeases.CompareAndSwap(nil, &sidecarWakeLeases{})
	return self.wakeLeases.Load().(*sidecarWakeLeases)
}

// Takes or renews the leases that wake this device's closed app (the file's comment), reading its approvals on the
// way. A part that fails leaves the other's lease, and its error is joined to the answer's.
func (self *Sidecar) HoldWakeLeases(ctx context.Context) (*WakeLeasesHeld, error) {
	leases := self.wakeLeasesState()
	leases.holdLock.Lock()
	defer leases.holdLock.Unlock()
	client := self.EvsClient()
	if client == nil {
		return nil, ErrWakeLeasesNoEvs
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
	phone, err := self.BindApprovalPhone(&ApprovalPhoneArgs{Leaser: leases.leaser})
	if err == nil {
		held.Approvals, err = phone.Resync(ctx)
	}
	mailboxId, mailErr := self.ownMailbox()
	if mailErr == nil {
		mailErr = leases.holdMailbox(ctx, mailboxId)
	}
	held.Mailbox = leases.mailboxLease != nil
	if err == nil && mailErr == nil && len(held.Approvals.Leased) == held.Approvals.LeasesWanted {
		// all that this device is to be woken by is held: what else an earlier process left goes, as after its member may
		// approve nothing here any more
		client.subscriber.endKept()
	}
	return held, errors.Join(err, mailErr)
}

// Ends every lease that wakes this device's closed app, those of an earlier process among them, for a person who wants no
// notifications on it. HoldWakeLeases takes them again. One that evs can't be asked for now is asked for until it has
// lapsed.
func (self *Sidecar) EndWakeLeases() error {
	leases := self.wakeLeasesState()
	leases.holdLock.Lock()
	defer leases.holdLock.Unlock()
	client := self.EvsClient()
	if client == nil {
		return ErrWakeLeasesNoEvs
	}
	if err := client.subscriber.load(); err != nil {
		return err
	}
	leases.letGo(self)
	client.subscriber.endWaking()
	return nil
}

// Forgets what this process holds, once no call takes any more. evs keeps the leases: they wake the closed app.
func (self *sidecarWakeLeases) end(sidecar *Sidecar) {
	self.holdLock.Lock()
	defer self.holdLock.Unlock()
	self.letGo(sidecar)
}

func (self *sidecarWakeLeases) letGo(sidecar *Sidecar) {
	if phone := sidecar.ApprovalPhone(); phone != nil {
		phone.Close()
	}
	self.mailboxId, self.mailboxLease = Id{}, nil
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

// Leases mailboxId's messages, ending the lease of another; zero ends it.
func (self *sidecarWakeLeases) holdMailbox(ctx context.Context, mailboxId Id) error {
	if self.mailboxLease != nil && self.mailboxId == mailboxId {
		// the client's rounds renew it
		return nil
	}
	if self.mailboxLease != nil {
		self.mailboxLease.Close()
		self.mailboxId, self.mailboxLease = Id{}, nil
	}
	if mailboxId == (Id{}) {
		return nil
	}
	lease, err := self.client.Repo(mailboxId).Subscribe(ctx, &EvsSubscribeArgs{RefName: EvsMainRefName, Paths: []string{mailMessageFamily}, Wakes: true})
	if err != nil {
		return err
	}
	self.mailboxId, self.mailboxLease = mailboxId, lease
	return nil
}

// ApprovalPhoneLeaser over an EvsClient's subscriptions, each made to wake the closed app.
type approvalPhoneEvsLeaser struct {
	ctx    context.Context
	client *EvsClient
}

var _ ApprovalPhoneLeaser = (*approvalPhoneEvsLeaser)(nil)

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

// The kept subscriptions of repoId's approval leases, by the lease each is. The mailbox's are none of them.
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
		if !state.kept || state.repoId != repoId {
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
