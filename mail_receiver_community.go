//go:build !sidecar_http && !ios_extension

// Community's one mail receiver (§15.4, §15.5's listener row, D-MAIL-17, D-MAIL-18; owner decision 816's answers 8
// and 23; FS-137; STORAGE-814 T58): on a Community network the holder of the store holding the mail repos is its one
// receiver, the device listening on smtp/25/mx as §9.6's listeners list shows it, with no api row naming it. Sockets
// and §12 check only that a receiver is the network's client (§8.10), so each device holds itself to these rules.
//
//	admit      before each listen (MailReceiverArgs.Community): the storage reads island or network, else the rule
//	           does not hold (Pro and Team); this device holds the current store (Holder); that store holds the mail
//	           repos (Store); the record below names no withdrawal from that store and no move out of it; and the
//	           list of smtp/25/mx shows no other device of the network. A list that did not read whole refuses, closed.
//	           A refusal asks no listen, and the receiver's Problem names it, which the mail component's status shows,
//	           so passReceive needs no edit; one for another device listed is asked again each RelistInterval, the
//	           others each ListenRetryInterval
//	settle     the receiver lists again as soon as it has registered, every SettleInterval while its key is not live,
//	           and once more right before it first serves (keyPass): while it does not serve it withdraws where another
//	           device of the network listed there serves, or serves neither and has the lower sidecar_id bytewise, an
//	           order every device reads alike from the list. A list that did not read serves nothing yet
//	withdraw   the listener closes and the store's key goes into the record before anything else, so the receiver
//	           never listens from that store again: its mail repos take no more mail and stay readable until a store
//	           indexer's designation brings both mailboxes into the network store, whose wizard merges them, or the
//	           person deletes them
//	serving    a serving receiver never yields, so a client that registers later takes no mail. Every RelistInterval
//	           it checks again that it holds the store and the store the mail repos, ending its listen where either
//	           ended, and lists smtp/25/mx, raising mail_receiver_alarm{listed} once for each other device of the
//	           network listed there
//	record     receiver-community.json in the receiver's sealed store: the stores it withdrew from and the stores its
//	           mail repos moved out of (mail_receiver_move.go), each by mailCommunityStoreKey; with no store, in memory
//	readers    every device's mail component raises not_holder on internet mail a sidecar other than its store's holder
//	           received (mail_indexer.go), and as mail arrives lists smtp/25/mx at most once a RelistInterval, raising
//	           listed for each device of the network listed there where more than one is
//	choose     ChooseReceiverHere: the person's confirmed choice in mail settings, on a device holding its store, of
//	           this device as the receiver once the old one is gone, which makes the mail repos here though GET
//	           /mail/status reads mail enabled; refused while the list shows another device there, whose mail repos
//	           move only by the wizard's migration
//
// Nothing here logs a name, an address or a key (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// The receiver's record of its Community stores, in its sealed store.
const mailReceiverCommunityFileName = "receiver-community.json"

// The record's format.
const mailReceiverCommunityFormat = 1

var (
	// Community's one-receiver rule refuses the listen (the file header's admit row): the receiver's Problem says why.
	ErrMailReceiverCommunity = errors.New("mail receiver: not the network's one receiver")
	// ChooseReceiverHere was not the person's confirmed act, or was asked of a device that does not hold its store, or
	// while another device of the network is listed on smtp/25/mx, or with a list that did not read.
	ErrMailReceiverChoice = errors.New("mail: this device cannot be chosen as the receiver now")
	// The record of the stores a receiver withdrew from or moved out of does not decode: nothing is taken as absent.
	errMailReceiverCommunityFormat = errors.New("mail receiver: the Community record does not decode")
)

// A reader's re-list on the legs that list.
func init() {
	mailCommunityReaderRelist = mailCommunityReaderRelistOver
}

// What MailReceiverArgs.Community holds a receiver to (see the file header).
type MailReceiverCommunity struct {
	// This device's sidecar_id, which §15.4's order compares and by which the list's own entry is passed over.
	SidecarId Id
	// §9.6's listeners list on address, smtp/25/<host> (Sidecar.ListSocketListeners), each entry checked against its
	// listener's binding and claim.
	ListListeners func(ctx context.Context, address string) (*SocketListeners, error)
	// The network's storage as this device sees it now (Sidecar.StorageStatus): the rule holds on island and network
	// modes, and only a device whose HolderThis is set receives.
	Holder func() *SidecarStorageState
	// Whether the current store holds the mail repos, and that store's key, which the record keeps a withdrawal by.
	Store func(ctx context.Context) (*MailCommunityStore, error)
	// Raises mail_receiver_alarm for one other device listed; nil only logs.
	Alarm func(reason SidecarMailReceiverAlarm, sidecarId Id)
	// Whether a device of the network runs in a browser, which YieldsToReceivers alone asks. Nil takes none for one.
	InBrowser func(sidecarId Id) bool
	// Whether this device's listen is granted already, which YieldsToReceivers alone asks. Nil takes it for granted.
	Granted func() bool
	// Nil takes DefaultMailCommunitySettings.
	Settings *MailCommunitySettings
}

// What MailReceiverCommunity.Store answers.
type MailCommunityStore struct {
	// The current store holds the mail repos: the network's mailcfg stands in its verified state, and no migration
	// this device knows of has cut them over to another store.
	HoldsMail bool
	// The store's key (mailCommunityStoreKey), never empty where HoldsMail is set.
	Key string
}

// The key a store is kept by in the record: its Signed Genesis's SHA-256, else its holder where the device has not
// read that yet, else "".
func mailCommunityStoreKey(ref StorageStoreRef) string {
	if len(ref.GenesisSha256) != 0 {
		return "genesis:" + hex.EncodeToString(ref.GenesisSha256)
	}
	if ref.HolderId != nil {
		return "holder:" + ref.HolderId.String()
	}
	return ""
}

// The rule's refusal of a listen, which the Problem says.
type mailReceiverCommunityRefusal struct {
	why string
	// another device of the network is listed: asked again each RelistInterval
	listed bool
}

// "community: " and why, naming no device (I-13).
func (self *mailReceiverCommunityRefusal) Error() string {
	return "community: " + self.why
}

// ErrMailReceiverCommunity.
func (self *mailReceiverCommunityRefusal) Unwrap() error {
	return ErrMailReceiverCommunity
}

// The record (see the file header).
type mailReceiverCommunityFile struct {
	Format int `json:"format"`
	// The stores the receiver withdrew from at §15.4's race.
	Withdrawn []string `json:"withdrawn,omitempty"`
	// The stores its mail repos moved out of at a migration's cut-over.
	MovedOut []string `json:"moved_out,omitempty"`
}

// The receiver's Community settings: its args', else the defaults.
func (self *MailReceiver) communitySettings() *MailCommunitySettings {
	if community := self.args.Community; community != nil && community.Settings != nil {
		return community.Settings
	}
	return DefaultMailCommunitySettings()
}

// The record, read once. A file that does not decode is a failure, never absence (D-CORE-15).
func (self *MailReceiver) readCommunityRecordWithLock() (*mailReceiverCommunityFile, error) {
	if self.communityRecord != nil {
		return self.communityRecord, nil
	}
	record := &mailReceiverCommunityFile{Format: mailReceiverCommunityFormat}
	if self.args.Store != nil {
		reader, err := self.args.Store.Open(mailReceiverCommunityFileName)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
		case err != nil:
			return nil, err
		default:
			data, err := io.ReadAll(reader)
			reader.Close()
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(data, record); err != nil || record.Format != mailReceiverCommunityFormat {
				return nil, errMailReceiverCommunityFormat
			}
		}
	}
	self.communityRecord = record
	return record, nil
}

// A copy of the record.
func (self *MailReceiver) readCommunityRecord() (*mailReceiverCommunityFile, error) {
	self.communityLock.Lock()
	defer self.communityLock.Unlock()
	record, err := self.readCommunityRecordWithLock()
	if err != nil {
		return nil, err
	}
	copied := *record
	copied.Withdrawn = slices.Clone(record.Withdrawn)
	copied.MovedOut = slices.Clone(record.MovedOut)
	return &copied, nil
}

// Changes the record by update and keeps it, durably where the receiver has a store, before answering.
func (self *MailReceiver) keepCommunityRecord(update func(record *mailReceiverCommunityFile)) error {
	self.communityLock.Lock()
	defer self.communityLock.Unlock()
	record, err := self.readCommunityRecordWithLock()
	if err != nil {
		return err
	}
	next := *record
	next.Withdrawn = slices.Clone(record.Withdrawn)
	next.MovedOut = slices.Clone(record.MovedOut)
	update(&next)
	if self.args.Store != nil {
		data, err := json.Marshal(&next)
		if err != nil {
			return err
		}
		writer, err := self.args.Store.Create(mailReceiverCommunityFileName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if _, err := writer.Write(data); err != nil {
			return err
		}
		if err := writer.Commit(); err != nil {
			return err
		}
	}
	self.communityRecord = &next
	return nil
}

// The other devices of the network the list shows on smtp/25/<host>, each once: an error where the list did not
// read whole, which every caller takes as unknown, never as none.
func (self *MailReceiver) communityListed(ctx context.Context) ([]*SocketListenerInfo, error) {
	community := self.args.Community
	listing, err := community.ListListeners(ctx, mailReceiverListenPrefix+self.args.Host)
	if err != nil {
		return nil, err
	}
	if listing == nil || !listing.Complete {
		return nil, errors.New("the listeners list did not read whole")
	}
	return mailCommunityOthers(listing.Listeners, community.SidecarId), nil
}

// listeners less self's own entries, each other sidecar once, its first entry kept (a serving one where it has one).
func mailCommunityOthers(listeners []*SocketListenerInfo, self Id) []*SocketListenerInfo {
	others := []*SocketListenerInfo{}
	for _, entry := range listeners {
		if entry == nil || entry.SidecarId == self {
			continue
		}
		index := slices.IndexFunc(others, func(other *SocketListenerInfo) bool { return other.SidecarId == entry.SidecarId })
		switch {
		case index < 0:
			others = append(others, entry)
		case entry.Serving && !others[index].Serving:
			others[index] = entry
		}
	}
	return others
}

// The listed device §15.4's order puts before self while self does not serve: one that serves, else one that serves
// neither and has the lower sidecar_id bytewise. Nil where self comes first.
func mailCommunityYieldsTo(others []*SocketListenerInfo, self Id) *SocketListenerInfo {
	for _, other := range others {
		if other.Serving {
			return other
		}
	}
	for _, other := range others {
		if bytes.Compare(other.SidecarId[:], self[:]) < 0 {
			return other
		}
	}
	return nil
}

// The rule's admission of a listen (the file header's admit row): the store it was admitted from, nil where the
// rule does not hold, or a *mailReceiverCommunityRefusal.
func (self *MailReceiver) communityAdmit(ctx context.Context) (*MailCommunityStore, error) {
	community := self.args.Community
	storage := community.Holder()
	if !mailCommunityStorage(storage) {
		return nil, nil
	}
	if !storage.HolderThis {
		return nil, &mailReceiverCommunityRefusal{why: "this device does not hold the network's store, so it does not receive"}
	}
	store, err := community.Store(ctx)
	if err != nil {
		return nil, &mailReceiverCommunityRefusal{why: "whether the store holds the mail repos could not be read: " + err.Error()}
	}
	if store == nil || !store.HoldsMail || store.Key == "" {
		return nil, &mailReceiverCommunityRefusal{why: "this device's store holds no mail repos"}
	}
	record, err := self.readCommunityRecord()
	if err != nil {
		return nil, &mailReceiverCommunityRefusal{why: "the receiver's record could not be read: " + err.Error()}
	}
	if slices.Contains(record.Withdrawn, store.Key) {
		return nil, &mailReceiverCommunityRefusal{why: "this device withdrew for another device of the network, which receives; its mail repos take no more mail"}
	}
	if slices.Contains(record.MovedOut, store.Key) {
		return nil, &mailReceiverCommunityRefusal{why: "the mail repos moved to another store"}
	}
	testHookBarrier("mail.receiver.community.list.before", "")
	others, err := self.communityListed(ctx)
	testHookBarrier("mail.receiver.community.list.after", "")
	if err != nil {
		return nil, &mailReceiverCommunityRefusal{why: "the listeners list on smtp/25/mx could not be read: " + err.Error()}
	}
	if 0 < len(others) {
		return nil, &mailReceiverCommunityRefusal{why: "another device of the network listens on smtp/25/mx", listed: true}
	}
	return store, nil
}

// Withdraws the held listen from store (the file header's withdraw row): the record first, then the listener closed.
// A record that could not be written still closes the listener, and the Problem says so.
func (self *MailReceiver) communityWithdraw(listener MailReceiverListener, store *MailCommunityStore) {
	why := "community: withdrew for another device of the network, which receives; its mail repos take no more mail"
	if err := self.keepCommunityRecord(func(record *mailReceiverCommunityFile) {
		if !slices.Contains(record.Withdrawn, store.Key) {
			record.Withdrawn = append(record.Withdrawn, store.Key)
		}
	}); err != nil {
		why += " (the withdrawal was not kept: " + err.Error() + ")"
	}
	self.endCommunityListen(listener, why)
	self.log.Infof("[mail]the receiver withdrew from smtp/25/mx for another device of the network")
}

// Ends the held listen under Community's rule: nothing serves from here, and the listener closes, which ends the
// accept loop; the next listen goes through the admission again.
func (self *MailReceiver) endCommunityListen(listener MailReceiverListener, why string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.communityEnded = true
		self.served = nil
		self.problem = why
	}()
	listener.SetServing(false)
	listener.Close()
}

// The last list right before the held listen first serves (keyPass): false where it withdrew, or the list did not
// read. True where the rule does not hold for the listen.
func (self *MailReceiver) communityMayServe(ctx context.Context, listener MailReceiverListener) bool {
	store, ended := func() (*MailCommunityStore, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.communityStore, self.communityEnded
	}()
	if ended {
		return false
	}
	if store == nil {
		return !self.args.YieldsToReceivers || self.yieldMayServe(ctx, listener)
	}
	others, err := self.communityListed(ctx)
	if err != nil {
		return false
	}
	if mailCommunityYieldsTo(others, self.args.Community.SidecarId) != nil {
		self.communityWithdraw(listener, store)
		return false
	}
	return true
}

// Whether this device still holds a store holding the mail repos under store's key: what a serving receiver checks at
// each re-list. A read that failed keeps it, since a serving receiver yields to nothing it cannot read.
func (self *MailReceiver) communityStillHolds(ctx context.Context, store *MailCommunityStore) bool {
	community := self.args.Community
	storage := community.Holder()
	if !mailCommunityStorage(storage) {
		// an upgrade's hosted store: the rule ends with it (§15.4)
		return true
	}
	if !storage.HolderThis {
		return false
	}
	current, err := community.Store(ctx)
	if err != nil {
		return true
	}
	return current != nil && current.HoldsMail && current.Key == store.Key
}

// The held listen's settle and re-list (the file header's settle and serving rows), until ctx ends or the listen
// withdraws: at once, then each SettleInterval while it does not serve and each RelistInterval once it serves, or when
// a move's hook wakes it.
func (self *MailReceiver) runCommunity(ctx context.Context, listener MailReceiverListener, store *MailCommunityStore) {
	settings := self.communitySettings()
	for ctx.Err() == nil {
		serving, ended := func() (bool, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.served != nil, self.communityEnded
		}()
		if ended {
			return
		}
		wait := settings.SettleInterval
		if !serving {
			testHookBarrier("mail.receiver.community.settle.before", "")
			others, err := self.communityListed(ctx)
			testHookBarrier("mail.receiver.community.settle.after", "")
			if err == nil && mailCommunityYieldsTo(others, self.args.Community.SidecarId) != nil {
				self.communityWithdraw(listener, store)
				return
			}
		} else {
			wait = settings.RelistInterval
			if !self.communityStillHolds(ctx, store) {
				self.endCommunityListen(listener, "community: this device no longer holds the store holding the mail repos")
				return
			}
			testHookBarrier("mail.receiver.community.relist.before", "")
			others, err := self.communityListed(ctx)
			testHookBarrier("mail.receiver.community.relist.after", "")
			if err == nil {
				// a serving receiver never yields: it alarms while another is listed
				for _, other := range others {
					self.communityAlarm(SidecarMailReceiverAlarmListed, other.SidecarId)
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-self.clock.After(wait):
		case <-self.communityWake:
		}
	}
}

// Raises one alarm through the args' Alarm, and logs its id, never an address (I-13).
func (self *MailReceiver) communityAlarm(reason SidecarMailReceiverAlarm, sidecarId Id) {
	self.log.Warningf("[mail]%s %s: %s", SidecarEventMailReceiverAlarm, reason, sidecarId)
	if alarm := self.args.Community.Alarm; alarm != nil {
		alarm(reason, sidecarId)
	}
}

// Wakes the listen loop's wait and the Community pass.
func (self *MailReceiver) wakeCommunity() {
	select {
	case self.communityWake <- struct{}{}:
	default:
	}
}

// A MailClient's Community parts on the legs that list: the reader's last list and a test's list.
type mailClientCommunity struct {
	stateLock sync.Mutex
	// when the reader last listed smtp/25/mx, zero before the first
	listedTime time.Time
	// a test's list in place of the bound Sidecar's; nil lists through the Sidecar
	list func(ctx context.Context, address string) (*SocketListeners, error)
}

// The client's Community parts, made at first use.
func (self *MailClient) communityParts() *mailClientCommunity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if parts, ok := self.community.(*mailClientCommunity); ok {
		return parts
	}
	parts := &mailClientCommunity{}
	self.community = parts
	return parts
}

// The client's Community settings: its own, else the defaults.
func (self *MailClient) communitySettings() *MailCommunitySettings {
	if self.settings.Community != nil {
		return self.settings.Community
	}
	return DefaultMailCommunitySettings()
}

// Lists smtp/25/mx in this device's own network: a test's list, else the bound Sidecar's.
func (self *MailClient) listMailReceivers(ctx context.Context) (*SocketListeners, error) {
	if list := self.communityParts().list; list != nil {
		return list(ctx, mailReceiverListenPrefix+"mx")
	}
	if self.sidecar == nil {
		return nil, ErrMailUnbound
	}
	return self.sidecar.ListSocketListeners(ctx, &SocketAddress{Name: mailReceiverListenPrefix + "mx"})
}

// Whether another device of the network receives its mail now, what a person hears before and after they turn mail off
// on one device. Format values: ur and the apps read them.
type MailOtherReceivers string

const (
	// Not known: the list did not read whole, or the only others are still starting. No word that nobody does.
	MailOtherReceiversUnknown MailOtherReceivers = ""
	// Another device serves, whoever's it is.
	MailOtherReceiversSome MailOtherReceivers = "some"
	// None listens now. A computer that is asleep or off is none either.
	MailOtherReceiversNone MailOtherReceivers = "none"
)

// Reads the live list of smtp/25/mx for the devices beside this one that serve it.
func (self *MailClient) OtherReceivers(ctx context.Context) (MailOtherReceivers, error) {
	others, _, err := self.otherReceiver(ctx)
	return others, err
}

// OtherReceivers, and the first device that serves, nil where none is known to.
func (self *MailClient) otherReceiver(ctx context.Context) (MailOtherReceivers, *SocketListenerInfo, error) {
	listing, err := self.listMailReceivers(ctx)
	if err != nil {
		return MailOtherReceiversUnknown, nil, err
	}
	if listing == nil || !listing.Complete {
		return MailOtherReceiversUnknown, nil, nil
	}
	others := mailCommunityOthers(listing.Listeners, self.sidecarId)
	if len(others) == 0 {
		return MailOtherReceiversNone, nil, nil
	}
	index := slices.IndexFunc(others, func(other *SocketListenerInfo) bool { return other.Serving })
	if index < 0 {
		return MailOtherReceiversUnknown, nil, nil
	}
	return MailOtherReceiversSome, others[index], nil
}

// A reader's re-list as mail arrives (the file header's readers row): at most once a RelistInterval, within
// ListTimeout, raising listed for each device of the network on smtp/25/mx where more than one is. A list that did not
// read whole raises nothing.
func mailCommunityReaderRelistOver(client *MailClient) {
	settings := client.communitySettings()
	parts := client.communityParts()
	now := client.clock.Now()
	due := func() bool {
		parts.stateLock.Lock()
		defer parts.stateLock.Unlock()
		if !parts.listedTime.IsZero() && now.Sub(parts.listedTime) < settings.RelistInterval {
			return false
		}
		parts.listedTime = now
		return true
	}()
	if !due {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := client.clock.AfterFunc(settings.ListTimeout, cancel)
	defer stop()
	listing, err := client.listMailReceivers(ctx)
	if err != nil || listing == nil || !listing.Complete {
		return
	}
	listed := mailCommunityOthers(listing.Listeners, Id{})
	if len(listed) < 2 {
		return
	}
	for _, entry := range listed {
		client.raiseListedAlarm(entry.SidecarId)
	}
}

// Raises mail_receiver_alarm{listed} naming sidecarId on the bound Sidecar, and logs its id (I-13).
func (self *MailClient) raiseListedAlarm(sidecarId Id) {
	binding := func() *MailBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.binding
	}()
	self.log.Warningf("[mail]%s %s: %s", SidecarEventMailReceiverAlarm, SidecarMailReceiverAlarmListed, sidecarId)
	if binding != nil && binding.Event != nil {
		binding.Event(SidecarEvent{Kind: SidecarEventMailReceiverAlarm, SidecarId: &sidecarId, MailReceiverAlarm: SidecarMailReceiverAlarmListed})
	}
}

// The person's choice in mail settings of this device as the network's receiver (the file header's choose row): on
// Community, only as origin SidecarActConfirmed, only on a device holding its store, and only while the list of
// smtp/25/mx shows no other device of the network, whose mail repos move only by the wizard's migration; then Enable,
// making the mail repos here though GET /mail/status reads mail enabled. On Pro and Team it is Enable.
func (self *MailClient) ChooseReceiverHere(ctx context.Context, origin SidecarActOrigin) (*MailEnabled, error) {
	return self.ChooseReceiverFiledBy(ctx, origin, nil)
}

// ChooseReceiverHere, its statements filed by fileStatement, which `ur mail enable --here` brings after its person's yes
// as EnableFiledBy's does.
func (self *MailClient) ChooseReceiverFiledBy(ctx context.Context, origin SidecarActOrigin, fileStatement EvsFileStatementFunction) (*MailEnabled, error) {
	if origin != SidecarActConfirmed {
		return nil, fmt.Errorf("%w: %w", ErrMailReceiverChoice, ErrStorageRefused)
	}
	storage := self.storageState()
	if !mailCommunityStorage(storage) {
		return self.EnableFiledBy(ctx, fileStatement)
	}
	if !storage.HolderThis {
		return nil, fmt.Errorf("%w: this device does not hold its store", ErrMailReceiverChoice)
	}
	listing, err := self.listMailReceivers(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: the listeners list on smtp/25/mx could not be read: %w", ErrMailReceiverChoice, err)
	}
	if listing == nil || !listing.Complete {
		return nil, fmt.Errorf("%w: the listeners list on smtp/25/mx did not read whole", ErrMailReceiverChoice)
	}
	if 0 < len(mailCommunityOthers(listing.Listeners, self.sidecarId)) {
		return nil, fmt.Errorf("%w: another device of the network receives; move the mail repos through the wizard", ErrMailReceiverChoice)
	}
	return self.enableFiledBy(ctx, true, nil, fileStatement)
}
