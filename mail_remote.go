//go:build !ios_extension

// Remote mail on a Community device whose store holds no mail repos (§15.4's paired mail, D-MAIL-19, D-MAIL-22,
// D-MCP-41; owner decision 816's answer 25; STORAGE-814.md T60): its mail calls go to the network's one receiver, the
// device listening on smtp/25/mx, as POST /mail/v1/remote/<call> over the receiver's evs/store, where this device is
// paired with it, and answer MAIL_ON_RECEIVER where it is not.
//
//	place     MailClient.Place: where this device's mail is. local: the store this device reads holds the mail repos,
//	          or the network is no Community island without a store indexer, so the calls run here as they always
//	          have. remote: this island holds no mail repos and the receiver listed on smtp/25/mx is a device this
//	          island is paired with (or, the list showing none, the last receiver it read through, while still
//	          paired), so the calls go to it. on_receiver: neither, so every call answers *MailOnReceiverError naming
//	          the receiver where the list shows it (the app resolves its name by client id, the CLI showing a short
//	          sidecar id; STORAGE-814.md section 7's reading)
//	calls     the reads (list, list_address, list_selected, read, read_message, read_sent, read_sent_picture, open_file,
//	          erased, unread, aliases, status, coverage, changes, kept, lookup), the searches of the receiver's mailbox
//	          (find, search) and the acts (flags, alias_create, alias_delete, send): one route each under
//	          MailRemoteRoutePrefix (mail_remote_wire.go). The apps' calls beside them (D-SDK-41; STORAGE-814.md
//	          T63): the burners, the vault, the one-time codes, the groups and the people, read and changed through
//	          the receiver alike (mail_remote_wire.go's app calls; their paired halves beside each call's own code)
//	acts      an act's approval stays with the device it starts on: this device's own gate passes the act before
//	          it asks, and the receiver takes the call as this device's act carrying the use's effect_key, checking
//	          only that its policy lets this device do it (mail_remote_server.go). Never queued: an act while the
//	          receiver is away answers EVS_HOLDER_OFFLINE naming it
//	cache     reads are kept sealed in this device's mail directory within the cache cap, least recently used out
//	          first (mail_remote_cache.go); while the receiver is away a read answers from it and Place says
//	          offline, a read the cache lacks answers EVS_HOLDER_OFFLINE, and a search covers what the cache holds
//	          (mail_search_messages.go). A kept message goes once the receiver erased it or its flags changed there, as
//	          each ask for changes finds
//	unpair    the place is looked at each call: once this island no longer lists the receiver among its paired peers,
//	          the cache is purged and every call answers MAIL_ON_RECEIVER, so remote mail ends at once
//	sends     an internet send, or a tainted run's, passes this device's own gate as one mail_send action and goes by
//	          the route mailRemoteSendModeFor answers: the receiver's outbox, or this desktop proving it while the
//	          receiver files its copies (mail_remote_prover.go; STORAGE-814.md T77)
//
// Nothing here logs an address, a subject or a receiver (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The prefix of the receiver's remote mail routes, mounted on its island's evs/store with StorageRoutePairedMail.
const MailRemoteRoutePrefix = "/mail/v1/remote/"

// The remote mail calls, each a route under MailRemoteRoutePrefix: identifiers, format values both ends share.
const (
	MailRemoteCallList        = "list"
	MailRemoteCallListAddress = "list_address"
	// The apps' lists: MailClient.ListSelected's page (mail_inbox.go)
	MailRemoteCallListSelected = "list_selected"
	MailRemoteCallRead         = "read"
	MailRemoteCallReadMessage  = "read_message"
	// A message as it was sent, and one picture that came inside it (mail_sent.go): blocks and a copy the receiver makes
	MailRemoteCallReadSent        = "read_sent"
	MailRemoteCallReadSentPicture = "read_sent_picture"
	// Its pictures from the web once the person asks (mail_sent_web.go), which are never cached: a load the receiver
	// begins, and one picture of it
	MailRemoteCallLoadPictures      = "load_pictures"
	MailRemoteCallReadLoadedPicture = "read_loaded_picture"
	// One of its files, its bytes the reply's body (mail_file.go)
	MailRemoteCallOpenFile = "open_file"
	// Which of some messages an erasure names (mail_draft.go)
	MailRemoteCallErased = "erased"
	// A search of the receiver's mail (mail_find.go), whose answer is never cached
	MailRemoteCallFind        = "find"
	MailRemoteCallUnread      = "unread"
	MailRemoteCallFlags       = "flags"
	MailRemoteCallAliases     = "aliases"
	MailRemoteCallAliasCreate = "alias_create"
	MailRemoteCallAliasDelete = "alias_delete"
	MailRemoteCallSend        = "send"
	MailRemoteCallStatus      = "status"
	MailRemoteCallCoverage    = "coverage"
	MailRemoteCallChanges     = "changes"
	// Which of the message reads this device keeps no longer stand as it read them (mailRemoteCall.settleMessages)
	MailRemoteCallKept   = "kept"
	MailRemoteCallLookup = "lookup"
	// The record an alias_delete names, read fresh before this device's gate holds the act (mailRemoteCall.deleteAlias):
	// never cached, since an approval of a removal names the record's head as it stands
	MailRemoteCallAliasRecord = "alias_record"
	// A search of the receiver's mailbox (MailClient.SearchMessages): never cached, a query being no read of the mailbox
	MailRemoteCallSearch = "search"
	// One attachment's bytes, for the file a person saves (MailClient.SaveAttachment): never cached, the file being theirs
	// to keep
	MailRemoteCallAttachment = "attachment"
)

// Whether call is a read, which the paired device caches and may answer from its cache while the receiver is away.
// Every other call is an act, never cached and never queued.
func mailRemoteCallIsRead(call string) bool {
	switch call {
	case MailRemoteCallList, MailRemoteCallListAddress, MailRemoteCallListSelected, MailRemoteCallRead, MailRemoteCallReadMessage,
		MailRemoteCallReadSent, MailRemoteCallReadSentPicture, MailRemoteCallLoadPictures, MailRemoteCallReadLoadedPicture, MailRemoteCallOpenFile,
		MailRemoteCallErased, MailRemoteCallFind,
		MailRemoteCallUnread, MailRemoteCallAliases, MailRemoteCallStatus, MailRemoteCallCoverage:
		return true
	}
	return mailRemoteAppCallIsRead(call)
}

// Whether call is one of the remote mail calls.
func mailRemoteCallKnown(call string) bool {
	switch call {
	case MailRemoteCallFlags, MailRemoteCallAliasCreate, MailRemoteCallAliasDelete, MailRemoteCallSend, MailRemoteCallChanges,
		MailRemoteCallKept, MailRemoteCallLookup, MailRemoteCallAliasRecord, MailRemoteCallSearch,
		MailRemoteCallAttachment:
		return true
	}
	return mailRemoteCallIsRead(call) || mailRemoteAppCallKnown(call) || mailRemoteSendCallKnown(call)
}

// Where a device's mail is (see the file header's place row). Format values: the sdk and `ur mail place` show them.
type MailPlaceKind string

const (
	// The calls run on this device's own store.
	MailPlaceLocal MailPlaceKind = "local"
	// The calls go to the receiver this island is paired with.
	MailPlaceRemote MailPlaceKind = "remote"
	// The mail is on the receiver, which this island is not paired with: every call answers MAIL_ON_RECEIVER.
	MailPlaceOnReceiver MailPlaceKind = "on_receiver"
)

// The receiver a place names.
type MailPlaceReceiver struct {
	// The receiver's sidecar_id.
	SidecarId Id `json:"sidecar_id"`
	// The client its smtp/25/mx listing names, which the app resolves to the device's name through its own api session;
	// zero where no listing named it yet.
	ClientId Id `json:"client_id,omitempty"`
	// The device's name where this device has read it, "" otherwise.
	Name string `json:"name,omitempty"`
}

// Where this device's mail is now (MailClient.Place).
type MailPlace struct {
	Kind MailPlaceKind `json:"kind"`
	// The receiver: remote's always, on_receiver's where the list shows one, nil for local.
	Receiver *MailPlaceReceiver `json:"receiver,omitempty"`
	// remote: the receiver answered the last call, or nothing has failed yet. False while it is away: reads answer from
	// the cache, `on <receiver>, offline`, and every act answers EVS_HOLDER_OFFLINE.
	Online bool `json:"online"`
	// remote and away: when the receiver was first found unreachable since its last answer; zero otherwise.
	OfflineSince time.Time `json:"offline_since,omitempty"`
}

// The code of a *MailOnReceiverError, as a tool, the sdk and the cli name it (§16.5, D-MCP-41).
const MailOnReceiverCode = "MAIL_ON_RECEIVER"

// A mail call on a device whose store holds no mail repos and which is not paired with the receiver (D-MAIL-19): the
// mail is on the receiver, whose pairing, or a store indexer, would let this device read it. errors.Is matches it to
// ErrMailOnReceiver (mail_client.go), which Enable answers bare where it names no receiver. Its text names the code
// alone, never the receiver (I-13).
type MailOnReceiverError struct {
	// The receiver the smtp/25/mx list shows, nil where it shows none: "another of your devices, offline".
	Receiver *MailPlaceReceiver
}

// The code and what it means, with nothing of the receiver's.
func (self *MailOnReceiverError) Error() string {
	return MailOnReceiverCode + ": the mail is on the receiver: pair with it or set up a store indexer"
}

// Whether target is ErrMailOnReceiver.
func (self *MailOnReceiverError) Is(target error) bool {
	return target == ErrMailOnReceiver
}

// MailOnReceiverCode.
func (self *MailOnReceiverError) Code() string {
	return MailOnReceiverCode
}

// The *MailOnReceiverError err holds, and false for any other error.
func MailOnReceiverOf(err error) (*MailOnReceiverError, bool) {
	var onReceiver *MailOnReceiverError
	if errors.As(err, &onReceiver) && onReceiver != nil {
		return onReceiver, true
	}
	return nil, false
}

// An internet send from a paired device that neither it nor the receiver proves (mailRemoteSendModeFor): the queued wait
// for a prover host is not built (QD-1683). Nothing was sent.
var ErrMailRemoteSendInternet = errors.New("mail: neither this device nor the receiver it is paired with proves internet mail")

// A remote call the receiver refused, or answered in a shape this device does not read. Nothing names the call's input.
var ErrMailRemoteRefused = errors.New("mail: the receiver refused the remote call")

// What remote mail is tuned by, both ends. Every value must be positive.
type MailRemoteSettings struct {
	// How often a paired device asks the receiver for changes while its mail view is open (§15.4: every 30 s).
	PollInterval time.Duration
	// How long a place's smtp/25/mx listing is used before it is read again; a call that met the receiver away reads
	// it again at once.
	ListingInterval time.Duration
	// The longest one remote call waits for the receiver's answer, its body too, but for an attachment's, which may take
	// longer: there it is the longest wait for the answer and then for each further part of it.
	CallTimeout time.Duration
	// The longest open_file takes, its bytes included: 10 minutes, a 50 MiB file at under 1 Mbit/s. The person can close
	// its page before.
	FileTimeout time.Duration
	// The most bytes of a call's JSON body: a send's text and its envelope (MailSendSettings.TextMaxByteCount plus
	// room for the rest).
	RequestMaxByteCount int
	// The most bytes of a reply's JSON part: a page of entries and their flags.
	ReplyJsonMaxByteCount int
	// The most bytes of a reply's body part: a message's text (MailSettings.ReadMaxByteCount).
	ReplyBodyMaxByteCount int64
	// The mail cache's own cap within this device's storage cache, which the person's cache cap may lower
	// (MailRemoteCacheArgs.CapByteCount).
	CacheByteCount int64
	// The most entries the cache keeps, so its index stays one small file.
	CacheEntryMaxCount int
	// The most bytes of the cache's index file read back: CacheEntryMaxCount entries of about 300 bytes each.
	CacheIndexMaxByteCount int64
	// The kept message reads one call has the receiver compare: a receiver reads their months within CallTimeout.
	KeptCheckMessageCount int
	// The most bytes of an act's effect key: the gate's keys are 32 bytes.
	EffectKeyMaxByteCount int
	// The most bytes of a refusal's JSON, and of the last receiver's record, read back.
	SmallJsonMaxByteCount int
	// How long a paired desktop waits before it proves a send of its own again whose domains are not all ended
	// (paired_proves; mail_remote_prover.go), where no deferred domain names a later retry_after.
	ProverRetryInterval time.Duration
	// The most attempts a paired desktop makes at one proved send in its process before it leaves the send's domains
	// as or/ last holds them: a day of ProverRetryInterval's 5 min.
	ProverAttemptMaxCount int
	// The files of a paired device's messages, nil for DefaultMailRemoteFileSettings.
	Files *MailRemoteFileSettings
}

// §15.4's values.
func DefaultMailRemoteSettings() *MailRemoteSettings {
	return &MailRemoteSettings{
		PollInterval:          30 * time.Second,
		ListingInterval:       30 * time.Second,
		CallTimeout:           30 * time.Second,
		FileTimeout:           10 * time.Minute,
		RequestMaxByteCount:   8*1024*1024 + 64*1024,
		ReplyJsonMaxByteCount: 1024 * 1024,
		ReplyBodyMaxByteCount: 64 * 1024 * 1024,
		CacheByteCount:        256 * 1024 * 1024,
		CacheEntryMaxCount:    4096,
		// 4096 entries of about 300 bytes
		CacheIndexMaxByteCount: 2 * 1024 * 1024,
		KeptCheckMessageCount:  128,
		EffectKeyMaxByteCount:  64,
		SmallJsonMaxByteCount:  4096,
		ProverRetryInterval:    5 * time.Minute,
		ProverAttemptMaxCount:  288,
	}
}

// Whether every value is in range.
func (self *MailRemoteSettings) valid() bool {
	return self != nil && 0 < self.PollInterval && 0 < self.ListingInterval && 0 < self.CallTimeout && 0 < self.FileTimeout &&
		0 < self.RequestMaxByteCount && 0 < self.ReplyJsonMaxByteCount && 0 < self.ReplyBodyMaxByteCount &&
		0 < self.CacheByteCount && 0 < self.CacheEntryMaxCount && 0 < self.CacheIndexMaxByteCount &&
		0 < self.KeptCheckMessageCount && self.KeptCheckMessageCount <= self.CacheEntryMaxCount &&
		0 < self.EffectKeyMaxByteCount && 0 < self.SmallJsonMaxByteCount && 0 < self.ProverRetryInterval &&
		0 < self.ProverAttemptMaxCount
}

// The remote settings, the default where none is set.
func (self *MailClient) remoteSettings() *MailRemoteSettings {
	if self.settings.Remote == nil {
		return DefaultMailRemoteSettings()
	}
	return self.settings.Remote
}

// What a host binds for remote mail (MailBinding.Remote): where the place is read and how a call reaches the
// receiver. The Sidecar's is mail_remote_client.go's, on the legs that dial evs/store.
type MailRemoteBinding interface {
	// The place now. holdsMail says whether this device's store holds the mail repos, which the client reads itself.
	Place(ctx context.Context, holdsMail bool) (*MailPlace, error)
	// One call to the receiver place names; the transport is the binding's. An *EvsHolderOfflineError when the
	// receiver cannot be reached.
	Caller(place *MailPlace) (MailRemoteCaller, error)
	// The receiver this island no longer pairs with: what the binding kept of it goes, as the cache does.
	Forget(receiverId Id)
}

// One remote call's transport: request is the call's JSON; the reply's JSON part and its body, which the caller
// closes. An *EvsHolderOfflineError while the receiver is away; ErrMailRemoteRefused, wrapped, for a refusal.
type MailRemoteCaller interface {
	Call(ctx context.Context, call string, request []byte) (*MailRemoteReply, error)
}

// The paired device's side of a MailClient: its cache and its last place.
type mailRemoteState struct {
	stateLock sync.Mutex
	// the last place a call looked at
	place *MailPlace
	cache *MailRemoteCache
	// the receiver the cache holds reads of; a change of receiver purges it
	cacheReceiver Id
	// when the receiver was first found away since its last answer, zero while it answers
	offlineSince time.Time
	// the receiver's revision at the last poll, which a poll compares
	revision     uint64
	revisionSeen bool
	// the receiver's side: the acts it served to paired devices, which its changes revision counts, over the number
	// this client began at
	served uint64
	// the Sidecar's binding, made once per client (mail_remote_dial.go)
	sidecarBinding MailRemoteBinding
	// the paired desktop's prover of its own sends, made at the first (mail_remote_prover.go), and whether the
	// client closed, after which none is made
	prover       mailRemoteProverCloser
	proverClosed bool
}

// What the client closes of a remote prover (mail_remote_prover.go) at its own Close.
type mailRemoteProverCloser interface {
	close()
}

// Ends the paired desktop's prover, if one was made, and makes none after.
func (self *MailClient) closeRemoteProver() {
	state := self.remoteState()
	state.stateLock.Lock()
	prover := state.prover
	state.prover, state.proverClosed = nil, true
	state.stateLock.Unlock()
	if prover != nil {
		prover.close()
	}
}

// Whether this device's store holds the network's mail repos: its mailcfg stands in the state this device reads. A
// client bound to nothing reads false, and its calls answer as they always have.
func (self *MailClient) holdsMailRepos() (bool, error) {
	repos, _, err := self.mailRepos()
	if err != nil {
		return false, err
	}
	_, ok := repos.MailConfigRepo()
	return ok, nil
}

// The remote binding: the host's, else the Sidecar's on the legs that dial evs/store; nil where neither is.
func (self *MailClient) remoteBinding() MailRemoteBinding {
	self.stateLock.Lock()
	binding := self.binding
	sidecar := self.sidecar
	self.stateLock.Unlock()
	if binding != nil && binding.Remote != nil {
		return binding.Remote
	}
	if sidecar == nil || mailRemoteSidecarBindingFor == nil {
		return nil
	}
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.sidecarBinding == nil {
		state.sidecarBinding = mailRemoteSidecarBindingFor(sidecar, self)
	}
	return state.sidecarBinding
}

// The Sidecar's remote binding, set by mail_remote_client.go on the legs that dial evs/store; nil elsewhere, where
// every place is local.
var mailRemoteSidecarBindingFor func(sidecar *Sidecar, client *MailClient) MailRemoteBinding

// Where this device's mail is (see the file header's place row). A device with no remote binding, or bound to nothing
// yet, is local, its calls answering as they always have.
func (self *MailClient) Place(ctx context.Context) (*MailPlace, error) {
	place, _, err := self.placeNow(ctx, self.remoteBinding())
	return place, err
}

// The place with this device's word on the last call, and whether the binding lists the receiver now, which an act
// goes by: a receiver listed again is asked even though the last call failed.
func (self *MailClient) placeNow(ctx context.Context, remote MailRemoteBinding) (*MailPlace, bool, error) {
	if remote == nil {
		return &MailPlace{Kind: MailPlaceLocal, Online: true}, true, nil
	}
	holds, err := self.holdsMailRepos()
	if err != nil {
		if errors.Is(err, ErrMailUnbound) {
			return &MailPlace{Kind: MailPlaceLocal, Online: true}, true, nil
		}
		return nil, false, err
	}
	place, err := remote.Place(ctx, holds)
	if err != nil {
		return nil, false, err
	}
	self.notePlace(remote, place)
	return self.placeWithState(place), place.Online, nil
}

// Keeps place, and purges the cache once the receiver it held reads of is no longer the remote one, so an unpairing
// or a new receiver ends what was kept at once.
func (self *MailClient) notePlace(remote MailRemoteBinding, place *MailPlace) {
	state := self.remoteState()
	state.stateLock.Lock()
	previous := state.cacheReceiver
	keep := place.Kind == MailPlaceRemote && place.Receiver != nil && place.Receiver.SidecarId == previous
	if place.Kind == MailPlaceRemote && place.Receiver != nil {
		state.cacheReceiver = place.Receiver.SidecarId
	} else {
		state.cacheReceiver = Id{}
	}
	if !keep {
		state.offlineSince = time.Time{}
	}
	state.place = place
	cache := state.cache
	state.stateLock.Unlock()
	if previous != (Id{}) && !keep {
		if cache != nil {
			cache.Purge()
		}
		remote.Forget(previous)
	}
}

// place with this device's own word on whether the receiver answered the last call: a remote place the binding
// reads as listed is still offline while the last call met the receiver away.
func (self *MailClient) placeWithState(place *MailPlace) *MailPlace {
	copied := *place
	if place.Receiver != nil {
		receiver := *place.Receiver
		copied.Receiver = &receiver
	}
	if copied.Kind != MailPlaceRemote {
		return &copied
	}
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if !copied.Online && state.offlineSince.IsZero() {
		state.offlineSince = self.clock.Now()
	}
	if !state.offlineSince.IsZero() {
		copied.Online = false
		copied.OfflineSince = state.offlineSince
	}
	return &copied
}

// Notes whether the receiver answered a call: an answer makes the place online again, and the first failure since
// the last answer dates the offline state.
func (self *MailClient) noteRemoteAnswer(answered bool) {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if answered {
		state.offlineSince = time.Time{}
	} else if state.offlineSince.IsZero() {
		state.offlineSince = self.clock.Now()
	}
}

// When the receiver was first found away since its last answer; zero while it answers.
func (self *MailClient) remoteOfflineSince() time.Time {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	return state.offlineSince
}

// The client's remote state, made at first use.
func (self *MailClient) remoteState() *mailRemoteState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.remote == nil {
		// from a number of this client's own, so a receiver that restarted never answers the revision another life of
		// it did
		id := NewId()
		self.remote = &mailRemoteState{served: binary.BigEndian.Uint64(id[8:])>>2 + 1}
	}
	return self.remote
}

// The remote cache over the client's sealed directory, opened at first use. nil where it cannot be opened: every read
// then goes to the receiver alone, and none answers while it is away.
func (self *MailClient) remoteCache() *MailRemoteCache {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.cache != nil {
		return state.cache
	}
	directory, err := self.store.Directory(mailRemoteCacheDirectoryName, "")
	if err != nil {
		return nil
	}
	cache, err := NewMailRemoteCache(&MailRemoteCacheArgs{
		Store:        directory,
		Settings:     self.remoteSettings(),
		CapByteCount: self.remoteCacheCap(),
		Clock:        self.clock,
	})
	if err != nil {
		return nil
	}
	state.cache = cache
	return cache
}

// The person's storage cache cap as the remote cache keeps to it, less what §11.11's cache already holds of it, so the
// two count together (§15.4); nil, none, for a client no Sidecar made. The evs cache's own eviction does not count
// this cache's bytes yet.
func (self *MailClient) remoteCacheCap() func() int64 {
	sidecar := self.sidecar
	if sidecar == nil {
		return nil
	}
	return func() int64 {
		status := sidecar.StorageStatus()
		if status == nil || status.CacheCapBytes <= 0 {
			return 0
		}
		// a cap the evs cache already fills leaves this one a byte, so every read goes uncached
		return max(status.CacheCapBytes-status.CacheBytes, 1)
	}
}

// The remote call's path for this client: nil with a local place, so the caller runs the call itself; a
// *MailOnReceiverError with an unpaired one; else the call's way to the receiver.
func (self *MailClient) remoteFor(ctx context.Context) (*mailRemoteCall, error) {
	remote := self.remoteBinding()
	if remote == nil {
		return nil, nil
	}
	place, listed, err := self.placeNow(ctx, remote)
	if err != nil {
		return nil, err
	}
	switch place.Kind {
	case MailPlaceLocal:
		return nil, nil
	case MailPlaceOnReceiver:
		return nil, &MailOnReceiverError{Receiver: place.Receiver}
	case MailPlaceRemote:
		// A local one-use action loses its authority if its mailbox moves to another host while pending.
		if mailCompletionOf(ctx) != nil {
			return nil, ErrMailRemoteRefused
		}
		if place.Receiver == nil {
			return nil, &MailOnReceiverError{}
		}
		return &mailRemoteCall{client: self, remote: remote, place: place, listed: listed}, nil
	}
	return nil, fmt.Errorf("%w: an unknown place", ErrMailRemoteRefused)
}

// A paired device's act as the receiver runs it (mail_remote_server.go): the call it came in, the effect key the paired
// device's gate reserved for the use, and the outcome its effect came to.
type mailRemoteAct struct {
	// the action kind the call may run, and no other
	kind      SidecarActionKind
	effectKey []byte
	outcome   *SidecarOutcome
	// a send's: the approval's not_after on the paired device, whence its o/ entry's retry window; zero for none
	notAfter time.Time
	// The paired sender and its request, kept in the receiver's send checkpoint.
	origin *mailRemoteSendOrigin
	// a proved send's (file_sent): what takes the internet part in place of the outbox, nil for every other act
	filing mailRemoteSendFiling
}

// What a proved send's filing makes of the member's outbox queue (mail_remote_server.go): a queue of its own that
// files or/ queued under the act's key and keeps the message for the paired desktop, which proves it, rather than
// writing an o/ entry no prover host of the receiver's would take (paired_proves; QD-1683).
type mailRemoteSendFiling interface {
	queueFor(queue mailSendQueue) mailSendQueue
}

// The approval's not_after a send's o/ entry is queued with: a paired device's act's where ctx carries one, else the
// decisions ctx's own spend names (mailSendApprovalNotAfter).
func mailSendNotAfterOf(ctx context.Context) time.Time {
	if act, ok := mailRemoteActOf(ctx); ok && act.kind == SidecarActionMail {
		return act.notAfter
	}
	return mailSendApprovalNotAfter(ctx)
}

// The context key a remote act rides under.
type mailRemoteActContextKey struct{}

// ctx carrying act, which only the remote route sets, after it judged the peer.
func withMailRemoteAct(ctx context.Context, act *mailRemoteAct) context.Context {
	return context.WithValue(ctx, mailRemoteActContextKey{}, act)
}

// The remote act ctx carries, false for none.
func mailRemoteActOf(ctx context.Context) (*mailRemoteAct, bool) {
	act, ok := ctx.Value(mailRemoteActContextKey{}).(*mailRemoteAct)
	return act, ok && act != nil
}

// The receiver's mailcfg gate: an act a paired device's call carries runs its effect under that call's effect key,
// since the act's approval stays with the device it started on (§15.4, D-MAIL-22), and every other act goes to gate.
// Lookups register on gate. A nil gate stays nil, so a client with none refuses as before.
func mailRemoteActGateOf(gate MailConfigGate) MailConfigGate {
	if gate == nil {
		return nil
	}
	return &mailRemoteActGate{gate: gate}
}

// See mailRemoteActGateOf.
type mailRemoteActGate struct {
	gate MailConfigGate
}

// See MailConfigGate. A remote act of another kind than its call's is refused, nothing run, and so is an
// alias_delete whose action, built at this device's head, names another record than the one the paired device's gate
// approved removing (mailRemoteAliasRecord), so the removal is of the version that was approved or none.
func (self *mailRemoteActGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	act, remote := mailRemoteActOf(ctx)
	if !remote {
		return self.gate.Authorize(ctx, action, decision)
	}
	if action == nil || action.Effect == nil || action.Kind != act.kind || len(act.effectKey) == 0 {
		return fmt.Errorf("%w: a remote act of another kind", ErrMailRemoteRefused)
	}
	if action.Kind == SidecarActionAliasDelete && !mailRemoteAliasRecordOf(ctx).names(action.Canonical) {
		// the record moved since the paired device's gate approved removing it, or the act names another: nothing
		// removed, and the paired device reads the record again
		return fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrEvsPathMoved)
	}
	effectRef, err := action.Effect.Run(ctx, act.effectKey)
	outcome := &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: effectRef}
	switch {
	case err == nil:
	case errors.Is(err, ErrSidecarEffectNotDone):
		outcome = &SidecarOutcome{State: ApprovalOutcomeNotDone, Err: err}
	default:
		outcome = &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: err}
	}
	action.Outcome = outcome
	act.outcome = outcome
	return nil
}

// See MailConfigGate.
func (self *mailRemoteActGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	return self.gate.RegisterEffectLookup(kind, lookup)
}

// The context key an alias_delete's record rides under beside its act (mailRemoteAliasRecord).
type mailRemoteAliasRecordContextKey struct{}

// ctx carrying record, the one a paired device's alias_delete names, which only the remote route sets.
func withMailRemoteAliasRecord(ctx context.Context, record *mailRemoteAliasRecord) context.Context {
	return context.WithValue(ctx, mailRemoteAliasRecordContextKey{}, record)
}

// The alias_delete record ctx carries, nil for none, which names no action.
func mailRemoteAliasRecordOf(ctx context.Context) *mailRemoteAliasRecord {
	record, _ := ctx.Value(mailRemoteAliasRecordContextKey{}).(*mailRemoteAliasRecord)
	return record
}
