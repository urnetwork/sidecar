//go:build !ios_extension

// §15's mail on a device (R-MAIL-1, R-MAIL-3, R-MAIL-4, R-MAIL-10, R-MAIL-13, D-MAIL-6, I-7, I-9; MAIL-M7-17):
// MailClient is the root's mail component, as EvsClient is evs's, and the sdk's SidecarMail stays its wrapper. A
// Sidecar has one (Sidecar.Mail), which the "mail" component attaches to its client generations (mail_component.go).
//
//	bind      what it works on: the network's EvsClient, the AclEngine of its verified state, the core's statement
//	          poster, the zone's row, the outward-action gate and the mail routes (MailBinding). The component fills
//	          it from the Sidecar as each piece stands, and a host such as the page Worker binds its own. Until an
//	          EvsClient and an engine with a state are there, a call answers ErrMailUnbound, never a guess
//	mailbox   the member's mailbox (§15.7): an untagged device's own member's, by MailRepos.Mailbox. A tagged device
//	          has no mailbox of its own here. An agents' enclave reads its sponsor's and does nothing else of mail's
//	          (mailReaderOf; DESIGN-COMPUTE §11.4)
//	enable    ensures mailcfg (a config writer creates it, §8.8), the member's mailbox and this device's RepoAdmin of
//	          it, then POST /mail/enable, which turns on §12's mail records. Mail is on from there, or once GET
//	          /mail/status says so: it keeps a daemon from idling out (§5.8) and starts the receiver where policy
//	          grants this device the listen. On Community the repos are made in the current store, and a store that
//	          holds no mail repos makes none while GET /mail/status reads mail enabled, the mailbox living on another
//	          device's island (ErrMailOnReceiver; §15.4, D-MAIL-17), but at the person's choice in mail settings once
//	          the old receiver is gone (ChooseReceiverHere, mail_receiver_community.go)
//	disable   mail off on this device alone (mail_disable.go): it stops receiving and sending at once and gives its
//	          permission to receive back
//	aliases   through MailConfig, whose creations and deletions are outward actions (I-8) that Authorize runs, each
//	          created only if absent and carrying its use's effect_key (§15.8)
//	read      List and Read on every leg (mail_read.go)
//	status    GET /mail/status, this device's receiver and sender, and whether a mail indexer stands, with §15.6's
//	          prompt
//	sends     Send (mail_send.go), CheckSend and SendResult (§14.5, §18.5; QD-1122), and the component's mail_send from
//	          the member's or/ (mail_send_result.go)
//	remote    on a Community device whose store holds no mail repos, the reads, aliases, status and same-network sends
//	          are the receiver's through remote mail where this device is paired with it, and MAIL_ON_RECEIVER where
//	          it is not (mail_remote.go); so are a group's members' adds and its address's removal (STORAGE-814.md
//	          T63), while a group's creation is not offered through the receiver and refuses on a paired device,
//	          nothing changed (ErrMailRemoteGroupAddress; QD-1891)
//
// Nothing here logs an address, an alias or a label (I-13), and no credential leaves through Read or Status (I-7).
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mail component's name, its keychain namespace and its sealed directory (§5.4, §5.9).
const mailComponentName = "mail"

// The sealed directory's file that says mail is on for this device's network.
const mailEnabledFileName = "enabled.json"

// POST /mail/burned's answer.
type MailBurnedResult struct {
	// The statement's labels that DNS refuses mail at now, in the statement's order.
	Published []string `json:"published"`
	// Those DNS takes mail at because their burn was taken back: by this statement, or before it and for good where this
	// device's own burn was.
	TakenBack []string `json:"taken_back,omitempty"`
}

// What it holds: one of the two times, the other 0.
type mailEnabledRecord struct {
	EnabledTimeMillis int64 `json:"enabled_time_ms,omitempty"`
	// when a person turned mail off on this device (Disable)
	OffTimeMillis int64 `json:"off_time_ms,omitempty"`
}

// §15.6's prompt, which `ur status` and the apps show until a mail indexer stands: §15.9's and §18.5's foreground-only
// copy too (MailCoverageForegroundOnlyCopy), one text. Product copy, so a fixed text.
const MailIndexerPrompt = "A phone alone cannot reliably receive mail: an indexer, an always-on device (a desktop ur daemon, a NAS or VPS), is needed; time-sensitive codes may not arrive"

var (
	// No EvsClient, or no engine with a verified state, is there to work on yet.
	ErrMailUnbound = errors.New("mail: nothing to work on yet")
	// This device's member has no mailbox, or this device is a tagged sidecar, which has none of its own.
	ErrMailNoMailbox = errors.New("mail: no mailbox here")
	// The network has no mailcfg yet: mail is not enabled.
	ErrMailNoConfig = errors.New("mail: the network has no mailcfg")
	// What a call was given is out of shape. Names no address.
	ErrMailClientInvalid = errors.New("mail: invalid")
	// On Community, mail is enabled and this device's store holds no mail repos: the mailbox lives on the receiver's
	// island (§15.4, D-MAIL-17; §18.5's MAIL_ON_RECEIVER), so this device makes none. Pairing with the receiver, a
	// store indexer, the wizard's move of the mail repos, or once that receiver is gone the person's choice
	// (ChooseReceiverHere) is the way on.
	ErrMailOnReceiver = errors.New("mail: MAIL_ON_RECEIVER: mail lives on another of this network's devices")
)

// POST /mail/enable, GET /mail/status and GET /sidecar/limits, which *SidecarApi answers.
type MailApi interface {
	MailEnable(ctx context.Context) (*MailEnabled, error)
	MailStatus(ctx context.Context) (*MailNetworkStatus, error)
	Limits(ctx context.Context) (*QuotaLimits, error)
}

// What a MailClient works on. A nil field leaves what it serves refused.
type MailBinding struct {
	// Present only when the device may read the owner's contacts. Addresses never leave this device. An app hands its own
	// over with SetContactAddresses, which Block Wizard reads beside these.
	ContactAddresses func(context.Context) ([]string, error)
	// The network's EvsClient.
	Evs *EvsClient
	// §8's verified state, through the device's own engine.
	Engine *AclEngine
	// The core's poster of RepoCreate, RepoAdmin and RepoGrant (EvsClientArgs.FileStatement).
	FileStatement EvsFileStatementFunction
	// Whether this device holds a repo's key.
	Gkm GkmClient
	// The network's row under its root, read at each use: its label spells addresses.
	Network func() NetworkLabelRow
	// §5.4's gate, which *Sidecar is.
	Gate MailConfigGate
	// The mail routes, which *SidecarApi answers.
	Api MailApi
	// The time now by our server's clock (SidecarApi.serverTime), false before its first answer: what a flag is dated by
	// where it is known (MailClient.flagClock), and what the trash's shred judges by (MailEraserArgs.ServerTime). Nil
	// knows none, and shreds no trash.
	ServerTime func() (time.Time, bool)
	// Whether the mail repos stand in our servers' storage, or in the network's own, and false for known until api told
	// it since the app started (Sidecar.mailStorageHosted): whose clock dated what is in trash
	// (MailEraserArgs.HostedStorage). Nil knows nothing, and shreds no trash.
	HostedStorage func() (hosted bool, known bool)
	// Api's last answered limits (Sidecar.StorageLimits), which a burner made with Api out of reach is held to. Nil, or
	// false, keeps none, and limits that were never read refuse nothing.
	KeptLimits func() (*QuotaLimits, bool)
	// Whether a mail indexer stands for the network (§7.9's IndexerSet for mail, §15.6); nil reads unknown.
	MailIndexer func() (bool, error)
	// §7.9's verified config, which the designations and team_mail are read from (mail_indexer.go); nil leaves the
	// designations unknown, so nothing gates on them or alarms over them.
	Config func() (*ConfigState, error)
	// Opens a designation's sealed services; nil opens none, so the designations are unknown (mail_indexer.go).
	IndexerServices MailIndexerServices
	// What this device tells of the network's indexer enclave (MailClientStatus.IndexerNotice); nil tells nothing.
	IndexerNotice func(ctx context.Context) (*MailIndexerNotice, error)
	// The network's Team scopes in the verified state (mail_scope.go); nil knows none, so every scope deposit alarms.
	Scopes MailScopeSource
	// Raises an event on the Sidecar, mail_receiver_alarm's; nil only logs it.
	Event func(event SidecarEvent)
	// What SetReceiverEnabled files a designation through, and the config generation's key its services are sealed
	// to (mail_host.go); nil refuses it, and a nil key refuses the designation itself.
	Designator MailIndexerDesignator
	ConfigKey  func(ctx context.Context) (*EvsRepoKey, error)
	// The labels directly under the network's apex it publishes a host at, which a burner label must not shadow
	// (mail_burner_labels.go); nil for none.
	PublishedHosts func() []string
	// This device's identity key's signature over an outbox entry (Sidecar.Sign): nil queues no internet mail, its
	// recipients answered failed (mail_outbox.go).
	Sign func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)
	// The network's §21.7 standing (GET /abuse/status), read before internet mail is queued; nil queues none.
	Standing func(ctx context.Context) (*AbuseStatus, error)
	// Whether a run read untrusted content or lost hook coverage (Sidecar.RunTainted, I-9): its sends each take the
	// gate, records approving none. Nil reads every run untainted, as a host that runs no agents binds.
	RunTainted func(runId Id) bool
	// The local ledger and the top run that owns a connected harness.
	agentMailInbox   func() (*ApprovalInbox, error)
	agentMailSession func(runId Id) (Id, error)
	// P, for re-verifying an approved recipient's record at each use (mail_approved.go): nil approves no record. A
	// running Sidecar answers with what its installed approval gate reads, and with no gate approves none.
	SpendState func() (SpendState, error)
	// Whether the installed gate holds a use of exactly this send. The same draft sent again after its answer was lost
	// takes the gate and answers that use's outcome, where an approved recipient's record alone would send it twice.
	// Nil holds none.
	SendReserved func(action *StoredCanonicalAction, runId *Id, agentId *Id) bool
	// Retires a burner's DKIM selector at its burn (SmtpDkimKeys.Retire, MAIL-M9-03): nil retires nothing here, and
	// the device that published the selector retires its own once it reads the burn.
	BurnerSelectors MailBurnerSelectors
	// Has DNS refuse mail at burned labels for good, or with takenBack take it at labels that aren't burned
	// (mail_burner_bounce.go): at most MailBurnedLabelsMaxCount a call. Nil publishes none.
	PublishBurned func(ctx context.Context, labels []string, takenBack bool) (*MailBurnedResult, error)
	// The labels the zone read at this binding refuses mail at, those it shows this device.
	BouncingLabels []string
	// §5.4's search, which *Sidecar answers on its installed engine (Sidecar.Search): nil searches nothing, so a mail
	// search and IMAP's text terms answer unavailable (mail_search.go).
	Search func(ctx context.Context, request *SearchRequest) (*SearchStream, error)
	// The sender this host sends the member's internet mail with (§14's SmtpSender, a host's composition of it), whose
	// Check prices a send at this host's own cap and measure where it proves (CheckSend). Nil, as on any host that
	// composes no sender: CheckSend checks through the member's p/ records instead (mail_send_result.go).
	Sender MailSendChecker
	// Remote mail on a Community device whose store holds no mail repos (mail_remote.go): where the place is read and
	// how a call reaches the receiver. Nil takes the Sidecar's on the legs that dial evs/store, and elsewhere every
	// place is local.
	Remote MailRemoteBinding
	// What a paired desktop proves its own internet sends with where the receiver is a phone or a page (paired_proves;
	// mail_remote_prover.go), made once over the receiver's filing. Nil takes the Sidecar's composition on a host with
	// a prover, and elsewhere this device proves nothing.
	RemoteSender func(filing MailRemoteFiling) (MailRemoteSender, error)
	// A downgrade's grace as it holds the mail repos this device reaches (mail_grace.go), read at each use: nil, or an
	// answer of nil, is no grace, so nothing waits.
	Grace func() *MailGrace
}

// What checks the message a send would make, per recipient domain (§14.5's Check): SmtpSender is one.
type MailSendChecker interface {
	Check(ctx context.Context, message *SmtpOutboundMessage) (*SmtpSendCheck, error)
}

// A replying burner's selectors on this device (§15.9, D-DNS-11): SmtpDkimKeys is one.
type MailBurnerSelectors interface {
	// Retires this device's selectors for domain, a burner's <blabel>.<net>.<root>, through POST /smtp/dkim-keys,
	// whose server write deletes the label's copies with its last selector. No selector is no error.
	Retire(ctx context.Context, domain string) error
}

// How a MailClient reaches a repo's parts: over the bound EvsClient, or a test's stand-ins.
type mailClientParts interface {
	store(repoId Id) mailStore
	config(repoId Id, args *MailConfigArgs) (*MailConfig, error)
	repos(args *MailReposArgs) *MailRepos
	ingestor(repoId Id, args *MailIngestArgs) (*MailIngestor, error)
	groupRefs(groupId, mailboxId Id) (*MailGroupRefs, error)
	eraser(repoId Id, args *MailEraserArgs) (*MailEraser, error)
	// The newest push time this device has verified in the repo, zero for none.
	pushTime(repoId Id) time.Time
	// Calls wake, which never blocks, at each change of the repo's refs until stop, as an ingestor's watch does
	// (mailIngestRepo.Watch); an error where no watch stands.
	watch(ctx context.Context, repoId Id, wake func()) (stop func(), err error)
}

// The parts over an EvsClient.
type mailEvsClientParts struct {
	evs      *EvsClient
	settings *MailSettings
}

// The repo's file-mode ref by path.
func (self *mailEvsClientParts) store(repoId Id) mailStore {
	return newMailEvsStore(self.evs.Repo(repoId), nil, self.settings.Store)
}

// A MailConfig following the repo.
func (self *mailEvsClientParts) config(repoId Id, args *MailConfigArgs) (*MailConfig, error) {
	args.Repo = self.evs.Repo(repoId)
	return NewMailConfig(args)
}

// The network's MailRepos.
func (self *mailEvsClientParts) repos(args *MailReposArgs) *MailRepos {
	args.Evs = self.evs
	return newMailRepos(self.evs, args)
}

// Tracks the group's index in the member's own mailbox.
func (self *mailEvsClientParts) groupRefs(groupId, mailboxId Id) (*MailGroupRefs, error) {
	return NewMailGroupRefs(&MailGroupRefsArgs{Group: self.evs.Repo(groupId), Mailbox: self.evs.Repo(mailboxId), Settings: self.settings.GroupRefs})
}

// The repo's ingestor.
func (self *mailEvsClientParts) ingestor(repoId Id, args *MailIngestArgs) (*MailIngestor, error) {
	args.Repo = self.evs.Repo(repoId)
	return NewMailIngestor(args)
}

// See mailClientParts.
func (self *mailEvsClientParts) pushTime(repoId Id) time.Time {
	return self.evs.newestPushTime(repoId)
}

// The repo's eraser.
func (self *mailEvsClientParts) eraser(repoId Id, args *MailEraserArgs) (*MailEraser, error) {
	args.Repo = self.evs.Repo(repoId)
	return NewMailEraser(args)
}

// A subscription to every ref of the repo, as its ingestor holds one.
func (self *mailEvsClientParts) watch(ctx context.Context, repoId Id, wake func()) (func(), error) {
	return (&mailIngestEvsRepo{repo: self.evs.Repo(repoId)}).Watch(ctx, wake)
}

// What this device's receiver says of itself, as the component last saw it.
type MailClientReceiverStatus struct {
	// This device runs a receiver: policy grants it the listen, or lets it ask, and its settings say receive.
	Running bool
	// A registration is held, and a key is live so it serves.
	Listening bool
	Serving   bool
	// While no key is live, when the first one goes live and mail comes in; senders try again until then. Zero where that
	// isn't known.
	ServeTime time.Time
	// When the permission it receives under ends, zero where it has no end: until mail is turned off here (Disable), this
	// device is removed or an admin takes it back.
	GrantEndTime time.Time
	// The listen waits on this approval (§5.4), nil when it does not.
	ApprovalId *Id
	// When that request lapses unanswered, zero where that isn't known.
	ApprovalEndTime time.Time
	// A person said no to this device receiving, or took its grant back. It asks nothing more until mail is turned on
	// here again (Enable), or it is chosen again (ChooseReceiverHere).
	Refused bool
	// Nobody answered the request of ur.io's page in time. It asks nothing more until it is chosen again.
	Lapsed bool
	// This device is not one to receive now: mail is off or received elsewhere, policy lets others, or the app is not
	// open. Problem says which, and nothing is wrong with the device.
	NotReceiver bool
	// The component runs and has nothing to work on yet, as right after its keychain opened, or its first listen is not
	// answered yet. Problem names it, and nothing is wrong.
	Starting bool
	// Why the receiver does not run or serve, empty when it does. Names no host or key (I-13).
	Problem string
	// How many sending servers' sessions it took without the post-quantum key exchange, their software lacking it, since
	// it started (MailReceiver.OlderTlsSessionCount). A count alone, with nothing of a sender.
	OlderTlsSessionCount uint64
}

// Whether both say the same, the approval by its id.
func (self MailClientReceiverStatus) equal(other *MailClientReceiverStatus) bool {
	another := *other
	if self.ApprovalId != nil && another.ApprovalId != nil && *self.ApprovalId == *another.ApprovalId {
		another.ApprovalId = self.ApprovalId
	}
	if self.GrantEndTime.Equal(another.GrantEndTime) && self.ApprovalEndTime.Equal(another.ApprovalEndTime) && self.ServeTime.Equal(another.ServeTime) {
		another.GrantEndTime, another.ApprovalEndTime, another.ServeTime = self.GrantEndTime, self.ApprovalEndTime, self.ServeTime
	}
	return self == another
}

// MailClientSenderStatus's problem on ur's daemon where the network's mail was turned on from another device: the
// daemon sends nothing outside the network until its own enable.
const MailSenderNotEnabledHere = "mail was enabled on another device: ur mail enable on this one sends from it"

// What this device's sender says of itself, as the component last saw it: §14's SmtpSender, which the component
// composes over the member's mailbox on a consented prover host that sends (smtpSendsHere, mail_component_smtp.go), sending
// the member's internet mail from its outbox.
type MailClientSenderStatus struct {
	// The sender is composed and its workers run.
	Running bool
	// Why no sender runs, empty when one does: a gate this device does not pass, such as being no prover host, whose
	// internet mail waits in the outbox for one (D-SMTP-18), or the error its composition answered, a test binary's
	// refusal of the public resolvers (ErrMailSenderPublicResolver) among them. Names no host or key (I-13).
	Problem string
	// The gate is that this device is no prover host.
	NoProver bool
}

// What MailClient.Status answers.
type MailClientStatus struct {
	// Mail is on for the network: this device enabled it, or GET /mail/status says so.
	Enabled bool
	// A person turned mail off on this device (Disable), whatever the network has: it neither receives nor sends.
	DisabledHere bool
	// GET /mail/status's answer, nil where it could not be read.
	Network *MailNetworkStatus
	// This device's receiver.
	Receiver MailClientReceiverStatus
	// This device's sender.
	Sender MailClientSenderStatus
	// The network's standing (GET /abuse/status), which says whether it may mail the internet and from when. Nil where
	// it could not be read, on a paired device, and while mail is off.
	Standing *AbuseStatus
	// Whether a mail indexer stands for the network, and whether that could be told at all.
	MailIndexer      bool
	MailIndexerKnown bool
	// §15.6's prompt while mail is on and no mail indexer stands; empty once one does, or where that cannot be told.
	Prompt string
	// Why this device's person can have no address (mail_rules.go), nil where they can.
	// Each device tells it of its own person, so a paired device's receiver never does.
	Rules *MailRulesStatus `json:"-"`
	// What another device began of turning mail on here and never finished, which a person may have this device start
	// again (EnableOver); nil for nothing, and where that can't be told.
	Unfinished *MailUnfinished
	// Where the trash isn't emptied as promised, on the device whose mail this is; nil where it is
	// (mail_trash_status.go).
	Trash *MailTrashStatus
	// What this device tells its person of an indexer enclave that reads the network's incoming mail, nil without one
	// (DESIGN-COMPUTE §11.10; Q-ENC-10). It is this device's own reading, never the receiver's word.
	IndexerNotice *MailIndexerNotice
}

// The network's indexer enclave as each member's device tells of it, from its designation on, which is before it takes
// any mail. ur mail status and the sdk give it as it is.
type MailIndexerNotice struct {
	EnclaveId Id `json:"enclave_id"`
	// The device that set it up, its member, and the name the network's configuration gives them, empty for none.
	SetUpBy       Id     `json:"set_up_by"`
	SetUpByMember *Id    `json:"set_up_by_member,omitempty"`
	SetUpByName   string `json:"set_up_by_name,omitempty"`
	// When it was designated, and from when it may take the network's mail.
	DesignatedMillis int64 `json:"designated_ms"`
	ReadsFromMillis  int64 `json:"reads_from_ms"`
	// Who runs the machine and that provider's disclosure line, both empty while they cannot be read.
	Provider   string `json:"provider,omitempty"`
	Disclosure string `json:"disclosure,omitempty"`
	// What it reads.
	MailAccess string `json:"mail_access"`
}

// The notice as one line of text: what the enclave reads, who set it up and where, from when, and who may read along.
func (self *MailIndexerNotice) Text() string {
	by := self.SetUpByName
	if by == "" && self.SetUpByMember != nil {
		by = "member " + self.SetUpByMember.String()
	}
	device := "device " + self.SetUpBy.String()
	if by != "" {
		device = by + " on " + device
	}
	at := "at a provider that cannot be read now"
	if self.Provider != "" {
		at = "at " + self.Provider
	}
	text := fmt.Sprintf("An indexer in an enclave %s was set up by %s and may take the network's mail from %s. %s", at, device,
		time.UnixMilli(self.ReadsFromMillis).UTC().Format("2006-01-02 15:04 UTC"), self.MailAccess)
	if self.Disclosure != "" {
		text += " " + self.Disclosure
	}
	return text
}

// What NewMailClient builds on.
type MailClientArgs struct {
	NetworkId Id
	SidecarId Id
	// The mail component's sealed directory: whether mail is on, the receiver's TLSA times and spool, and IMAP's
	// UIDs.
	Store SidecarStore
	// The mail component's keychain namespace: the local credential's verifier (mail_local_credential.go). Nil leaves
	// IMAP and submission with no credential to match.
	Secrets SidecarSecrets
	// Nil takes DefaultMailSettings.
	Settings *MailSettings
	// Nil is real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// The mail on one device for one network. See the file header.
type MailClient struct {
	blocks mailBlockCache
	// holds one value while this device publishes its mailbox's block set (publishMailBlocksInTurn)
	blockPublishTurn chan struct{}
	fillMark         mailFillMark
	listRules        mailListRuleParts
	spam             mailSpamParts
	networkId        Id
	sidecarId        Id
	store            SidecarStore
	// the files of messages that are being written (mail_draft_file.go)
	draftFiles SidecarStore
	// the files of paired devices' messages (mail_remote_files_server.go)
	remoteFiles mailRemoteFiles
	secrets     SidecarSecrets
	settings    *MailSettings
	clock       Clock
	log         Logger
	// the Sidecar the component binds from, nil for a client a host binds itself
	sidecar *Sidecar
	// rises at each message this device's ingest writes, and once its keys are here: IDLE's hint (mail_imap.go)
	imapHints *MonitorValue[uint64]
	// goes up when what this device's receiver says of itself changed (FollowReceiving)
	receivingHints *MonitorValue[uint64]
	// the unsubscribe requests on their way (Unsubscribing)
	unsubscribing *MonitorValue[MailUnsubscribing]
	// how many domains this device is sending mail to outside the network now (OutsideSending)
	outsideSends *MonitorValue[int]
	// rises at each local credential made, which ends the sessions of the one before (mail_local_credential.go)
	credentialInstalls *MonitorValue[uint64]
	// held across one registration of the mailcfg reader's Lookups on its gate, so a reader the client no longer
	// keeps never registers after the one that replaced it (registerConfigLookups); never taken with stateLock held
	configLookupLock sync.Mutex
	// held from a read of outboxLookupGate to its setting, so a caller that comes on kind mail's registration in
	// flight waits for it to end rather than going to a gate whose Lookup is not there yet (registerOutboxLookup);
	// never taken with stateLock held
	outboxLookupLock sync.Mutex

	stateLock sync.Mutex
	binding   *MailBinding
	// the addresses in the person's contacts, as an app handed them over last (mail_block_client.go)
	contactAddresses []string
	// A review belongs to one device and binding. A new request consumes
	// the previous offer before any report is read.
	guidedSequence uint64
	guidedReview   *mailGuidedReview
	// One-use mail actions still able to be withdrawn on this device, under stateLock.
	completions map[*mailCompletion]struct{}
	// The embedded requester reuses one inbox per verified local binding. Never taken with stateLock held.
	completionGateLock sync.Mutex
	completionGate     *mailNativeGate
	// a test's stand-ins, else the bound EvsClient's
	partsOverride mailClientParts
	// a test's grant filer; nil files through the Sidecar (mail_disable.go)
	grantsOverride *AclGrantFiler
	// built over the binding, dropped when it changes
	repos        *MailRepos
	config       *MailConfig
	configRepoId Id
	views        map[Id]*MailView
	// the messages agents have just read (mail_read_kept.go)
	keptReads *mailKeptReads
	// The drafts that this run attached a file to (mail_draft_file.go), nil for none.
	draftAttached map[Id]bool
	// held by the one read of a message as it was sent, or of a picture of one, that runs on this device (mail_sent.go)
	sentTurn chan struct{}
	// the loads of messages' pictures from the web, the oldest first (mail_sent_web.go)
	sentLoads []mailSentLoading
	// the search join of each mailbox's view, built at first use and made again when its view is (mail_search.go)
	searchJoins map[Id]*MailSearchJoin
	// the mailbox's store as IMAP sees it, by mailbox, built at first use over the binding (mail_imap_store.go)
	imapStores map[Id]*MailImapStore
	// the member's vault, by mailbox, built at first use over the binding (mail_codes.go)
	vaults map[Id]*MailVault
	// the last end of each login that this process ran, or runs, and when it last looked for logins whose time in Trash
	// ended (mail_login_end.go)
	loginEnds   map[Id]*MailLoginEndState
	trashPurged time.Time
	// whether mail is on: this device's enable, kept in the store, or the network's status as last read
	enabledLoaded  bool
	enabledLocally bool
	enabledNetwork bool
	// the network's status, read since mail was last turned on here, says that mail is off for the whole network, over
	// this device's own enable, which stays: turned on again, the device receives as before (mail_disable.go)
	networkOff bool
	// whether that status was read at all since this client opened
	enabledNetworkRead bool
	// how often mail was turned on here, which a status read that began before it is told by
	enableSequence uint64
	// a person turned mail off on this device, over both (mail_disable.go)
	disabledLocally bool
	receiverStatus  MailClientReceiverStatus
	senderStatus    MailClientSenderStatus
	// what this device's receiver asked a person, which a new choice of this device asks again
	receiverAsks *mailReceiverAsks
	// an app host's app is in the background, where a foreground-only host registers no listener (mail_host.go)
	background bool
	// the zone's row as the component last read it, its retiring aliases with their tombstone times, which Network
	// answers where the Sidecar binds (networkRow)
	zoneRow NetworkLabelRow
	// closed and replaced at each change the component looks at
	changed chan struct{}
	closed  bool
	// the component's running generation and a test's seams, on the legs that run a component (mail_component.go)
	componentRun   any
	componentSeams any
	// a test's storage in place of the bound Sidecar's (storageState); nil reads the Sidecar's
	storageStateOverride func() *SidecarStorageState
	// Community's reader re-list and a test's listeners list, on the legs that list (mail_receiver_community.go)
	community any
	// the gate kind mail's Lookup is registered on, set only once the registration has returned, and what removes it
	// (mail_send_queue.go)
	outboxLookupGate   MailConfigGate
	outboxLookupRemove func()
	// the domains the person lets mail go to without an authenticated server, on the legs that send internet mail
	// (mail_tls_allow.go), made at first use
	tlsAllowed any
	// the send watch, which raises mail_send from the member's or/, on the legs that run a component
	// (mail_send_result.go)
	sendWatch any
	// remote mail's state on a paired device: its place, cache and poll (mail_remote.go), made at first use
	remote *mailRemoteState
	// the gate the alias kinds' remote lookups are registered on, and what removes them (mail_remote_client.go)
	remoteLookupGate    MailConfigGate
	remoteLookupRemoves []func()
	// one-click unsubscribe's effect keys and Lookup registration, on the legs that send one (mail_unsubscribe.go)
	unsubscribe any
	// what the trash's looks left, by repo, nil before the first look, under stateLock (mail_trash_status.go)
	trashNotes map[Id]*mailTrashNote
	// the receiver's wake for its paired devices' closed apps, on the legs that run a component, made at first use and
	// closed with the client (mail_remote_wake.go)
	pairedWake any
	// when api last answered that DNS refuses mail at a burned label, and until when the next publish and the next
	// take-back wait, under stateLock (mail_burner_bounce.go)
	burnedKnownTimes map[string]time.Time
	burnedWaitTime   time.Time
	takeBackWaitTime time.Time
}

// The unsubscribe requests this device sends (mail_unsubscribe.go).
type MailUnsubscribing struct {
	// on their way now
	Running int
	// ever begun by this client: one that ended between two looks is seen by it
	Started uint64
}

// The unsubscribe requests on their way, and a channel that closes at the next change. One that waits to be tried again
// is on no way.
func (self *MailClient) Unsubscribing() (MailUnsubscribing, chan struct{}) {
	return self.unsubscribing.Get()
}

// Whether this device is sending a mail outside the network now, from its proof's turn to the mail server's answer or
// the end of the try, and a channel that closes at the next change. The end of the process would start that send over.
// Mail that waits, for its next try or for a computer, is not being sent.
func (self *MailClient) OutsideSending() (bool, chan struct{}) {
	count, changed := self.outsideSends.Get()
	return 0 < count, changed
}

// hold, counted as one of outsideSends until its release.
func (self *MailClient) holdOutsideSend(hold func() (release func())) func() (release func()) {
	return func() func() {
		release := hold()
		self.outsideSends.Update(func(count int) int { return count + 1 })
		var once sync.Once
		return func() {
			once.Do(func() {
				self.outsideSends.Update(func(count int) int { return count - 1 })
				release()
			})
		}
	}
}

// A client over args, bound to nothing yet.
func NewMailClient(args *MailClientArgs) (*MailClient, error) {
	if args == nil || args.Store == nil {
		return nil, fmt.Errorf("%w: a mail client needs its store", ErrMailClientInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailSettings()
	}
	if !settings.valid() {
		return nil, fmt.Errorf("%w: settings out of range", ErrMailClientInvalid)
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	client := &MailClient{
		networkId:          args.NetworkId,
		sidecarId:          args.SidecarId,
		store:              args.Store,
		secrets:            args.Secrets,
		settings:           settings,
		clock:              clockOrReal(args.Clock),
		log:                log,
		imapHints:          NewMonitorValue(uint64(0)),
		credentialInstalls: NewMonitorValue(uint64(0)),
		blockPublishTurn:   make(chan struct{}, 1),
		unsubscribing:      NewMonitorValue(MailUnsubscribing{}),
		outsideSends:       NewMonitorValue(0),
		views:              map[Id]*MailView{},
		keptReads:          newMailKeptReads(settings.AgentRead, args.Clock),
		sentTurn:           make(chan struct{}, 1),
		imapStores:         map[Id]*MailImapStore{},
		vaults:             map[Id]*MailVault{},
		changed:            make(chan struct{}),

		receiverAsks:   newMailReceiverAsks(args.Store),
		receivingHints: NewMonitorValue(uint64(0)),
	}
	client.draftFiles = args.Store
	if client.draftSettings().FilesInMemory {
		client.draftFiles = newSearchMemoryStore()
	}
	client.receiverAsks.once = func() bool { return client.Profile() == MailHostProfilePage }
	return client, nil
}

// This Sidecar's mail, made at the first call on DefaultMailSettings. ErrSidecarStoreLocked before the network is
// known, and ErrSidecarNoIdentity before an identity.
func (self *Sidecar) Mail() (*MailClient, error) {
	return self.MailWith(nil)
}

// This Sidecar's mail, made at the first call on settings, nil taking the defaults; a later call answers the one
// made, whatever settings it names.
func (self *Sidecar) MailWith(settings *MailSettings) (*MailClient, error) {
	if held, ok := self.mail.Load().(*MailClient); ok {
		return held, nil
	}
	networkId := self.knownNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	identity := self.Identity()
	if identity == nil && !self.instance.networkRestored(networkId) {
		// a host starts mail as an enrollment returns, before the run loop has moved to the identity it wrote
		identity = self.boundIdentity()
	}
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	store, err := self.LocalStore().Directory(mailComponentName, mailComponentName)
	if err != nil {
		return nil, err
	}
	clock := self.settings.ClockOrReal()
	if settings != nil && settings.clock != nil {
		clock = settings.clock
	}
	client, err := NewMailClient(&MailClientArgs{
		NetworkId: *networkId,
		SidecarId: identity.SidecarId,
		Store:     store,
		Secrets:   self.instance.secrets(*networkId, mailComponentName),
		Settings:  settings,
		Clock:     clock,
		Log:       self.log,
	})
	if err != nil {
		return nil, err
	}
	client.sidecar = self
	if !self.mail.CompareAndSwap(nil, client) {
		return self.mail.Load().(*MailClient), nil
	}
	return client, nil
}

// Binds what the client works on, replacing what was bound; what was built over the old binding is dropped and built
// again at its next use. The component calls it as the Sidecar's pieces stand; a host may call it itself.
func (self *MailClient) Bind(binding *MailBinding) {
	self.bindWhen(binding, nil)
}

// A generation can decline a stale binding, or supply its sender, under the same lock that installs it. Barriers
// mail.client.bind.before and .after, keyed by this device's sidecar, sit around the install, .after ahead of the
// close of the mailcfg reader a change of repos or state dropped, so a schedule can hold a rebind between dropping a
// reader and closing it, where only registerConfigLookups' check keeps that reader from registering.
func (self *MailClient) bindWhen(binding *MailBinding, accept func(*MailBinding) bool) {
	if binding == nil {
		return
	}
	copied := *binding
	var closeConfig *MailConfig
	bound := false
	testHookBarrier("mail.client.bind.before", self.sidecarId.String())
	applied := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if accept != nil && !accept(&copied) {
			return false
		}
		self.guidedReview = nil
		if self.binding != nil && self.binding.Evs == copied.Evs && self.binding.Engine == copied.Engine {
			// the same repos and state: keep what is built, take the rest
			filled := self.binding
			self.binding = &copied
			if !self.standsWithLock(filled) {
				// a fill binds its readers alone (bindForegroundFill), and a mailcfg reader built over them knows no gate for as
				// long as it is kept
				closeConfig = self.config
				self.config = nil
				self.configRepoId = Id{}
				// the fill told nobody that it bound, since that would start a pass
				self.notifyWithLock()
			}
			return true
		}
		self.binding = &copied
		bound = copied.Evs != nil && copied.Engine != nil
		self.repos = nil
		closeConfig = self.config
		self.config = nil
		self.configRepoId = Id{}
		self.views = map[Id]*MailView{}
		self.keptReads.close()
		self.keptReads = newMailKeptReads(self.settings.AgentRead, self.clock)
		self.endSentLoadsWithLock()
		self.searchJoins = nil
		self.imapStores = map[Id]*MailImapStore{}
		self.vaults = map[Id]*MailVault{}
		self.notifyWithLock()
		return true
	}()
	testHookBarrier("mail.client.bind.after", self.sidecarId.String())
	if closeConfig != nil {
		closeConfig.Close()
	}
	if bound && self.sidecar != nil {
		// a screen that waits for the mail reads again at once (sidecar_starting.go)
		self.sidecar.memberReplicaChanged()
	}
	if applied && copied.Gate != nil {
		// so a restart reconciles a reserved send with no caller alive
		self.registerOutboxLookup(copied.Gate)
	}
}

// Ends every load of pictures: they are of the mail this device had.
func (self *MailClient) endSentLoadsWithLock() {
	for _, load := range self.sentLoads {
		load.end()
	}
	self.sentLoads = nil
}

// Whether what a caller built over binding may be kept: the client is still bound to its repos and its state, and holds no
// label or gate that binding lacked. A bind may come between a caller's read of the binding and its install, and what it
// built over the old one would else be kept until the next change of repos.
func (self *MailClient) standsWithLock(binding *MailBinding) bool {
	bound := self.binding
	return bound != nil && bound.Evs == binding.Evs && bound.Engine == binding.Engine &&
		(binding.Network != nil || bound.Network == nil) && (binding.Gate != nil || bound.Gate == nil)
}

// Has the component look now at what this device's own act changed in the group repos, landed whole or in part. evs
// hints no device of its own push, and the group a device just made is its to ingest, so with no look before
// CheckInterval nobody would read the group's first letters until then.
func (self *MailClient) lookAgain() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notifyWithLock()
}

// Wakes whoever waits on a change.
func (self *MailClient) notifyWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// The binding and the parts over it, or ErrMailUnbound with no EvsClient or engine.
func (self *MailClient) bound() (*MailBinding, mailClientParts, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.binding == nil || self.binding.Engine == nil || (self.binding.Evs == nil && self.partsOverride == nil) {
		return nil, nil, ErrMailUnbound
	}
	parts := self.partsOverride
	if parts == nil {
		parts = &mailEvsClientParts{evs: self.binding.Evs, settings: self.settings}
	}
	return self.binding, parts, nil
}

// Waits up to EnableBindTimeout for the component's first binding with a verified state: a person turns mail on as soon
// as she is signed in, before her network's configuration stands on the device. ErrMailUnbound past it, and at once for
// a client no component binds.
func (self *MailClient) awaitBound(ctx context.Context) error {
	var timeout <-chan time.Time
	for {
		changed := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.changed
		}()
		configMoved := self.configMoved()
		_, _, _, err := self.state()
		if !errors.Is(err, ErrMailUnbound) || self.sidecar == nil || self.settings.EnableBindTimeout <= 0 {
			return err
		}
		if timeout == nil {
			timeout = self.clock.After(self.settings.EnableBindTimeout)
		}
		select {
		case <-changed:
		case <-configMoved:
		case <-timeout:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Waits up to EnableBindTimeout for the detail of the rows engine holds, which names the addresses a device may send as:
// a device that has just started, or taken a new configuration, stands on the rows first and reads their detail from the
// config repo after, and until then every From looks refused. ErrMailUnbound past it, and nil at once where no detail is
// on its way.
func (self *MailClient) awaitPolicyDetail(ctx context.Context, engine *AclEngine) error {
	if self.sidecar == nil || self.settings.EnableBindTimeout <= 0 {
		return nil
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil || follower.AclEngine() != engine {
		return nil
	}
	aclFollower := follower.AclFollower()
	if aclFollower == nil {
		return nil
	}
	var timeout <-chan time.Time
	for {
		pending, changed := aclFollower.localPending()
		if !pending {
			return nil
		}
		if timeout == nil {
			timeout = self.clock.After(self.settings.EnableBindTimeout)
		}
		select {
		case <-changed:
		case <-timeout:
			return ErrMailUnbound
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Closed when the network's config follower moves to another state, which is what an unbound client waits for: a person
// turns mail on as soon as she is signed in, not a check interval later. Nil while no follower runs.
func (self *MailClient) configMoved() <-chan struct{} {
	if self.sidecar == nil {
		return nil
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil
	}
	_, moved := follower.state.Get()
	return moved
}

// The newest verified state, or ErrMailUnbound.
func (self *MailClient) state() (*MailBinding, mailClientParts, *AclState, error) {
	binding, parts, err := self.bound()
	if err != nil {
		return nil, nil, nil, err
	}
	state := binding.Engine.State()
	if state == nil {
		return nil, nil, nil, ErrMailUnbound
	}
	return binding, parts, state, nil
}

// The member whose mailbox this device works on: an untagged device's own member. False for a tagged sidecar, or
// one the state does not hold.
func mailMemberOf(state *AclState, sidecarId Id) (Id, bool) {
	sidecar := state.sidecarState(sidecarId)
	if sidecar == nil || !sidecar.valid || sidecar.tagged {
		return Id{}, false
	}
	return sidecar.memberId, true
}

// The member whose mail this device reads: mailMemberOf's, and on a standing agents' enclave its sponsor, one of whose
// devices it is (DESIGN-COMPUTE §11.4). The rest of mail, its ingest, sends and addresses, is an untagged device's.
func mailReaderOf(state *AclState, sidecarId Id, now time.Time) (Id, bool) {
	if memberId, ok := mailMemberOf(state, sidecarId); ok {
		return memberId, true
	}
	if !state.AgentsEnclaveStanding(sidecarId, now.UnixMilli()) {
		return Id{}, false
	}
	return state.sidecarState(sidecarId).memberId, true
}

// The network's MailRepos over the binding, built once a binding.
func (self *MailClient) mailRepos() (*MailRepos, *AclState, error) {
	binding, parts, state, err := self.state()
	if err != nil {
		return nil, nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.repos == nil {
		engine := binding.Engine
		repos := parts.repos(&MailReposArgs{
			State:         engine.State,
			FileStatement: binding.FileStatement,
			MailIndexerTag: func(state *AclState) (Id, bool) {
				view := engine.installed.Load()
				if view != nil && view.state == state && view.local != nil {
					for _, name := range view.local.Names {
						if name.Text == "tag:"+aclMailIndexerTag {
							return name.Id, true
						}
					}
				}
				return Id{}, false
			},
			Gkm:       binding.Gkm,
			SidecarId: self.sidecarId,
			Store:     self.store,
			Log:       self.log,
		})
		if !self.standsWithLock(binding) {
			return repos, state, nil
		}
		self.repos = repos
	}
	return self.repos, state, nil
}

// This device's member's mailbox, or ErrMailNoMailbox.
func (self *MailClient) mailboxId() (Id, error) {
	return self.mailboxOf(mailMemberOf)
}

// The mailbox this device reads (mailReaderOf), or ErrMailNoMailbox.
func (self *MailClient) readMailboxId() (Id, error) {
	return self.mailboxOf(func(state *AclState, sidecarId Id) (Id, bool) {
		return mailReaderOf(state, sidecarId, self.clock.Now())
	})
}

// The mailbox of the member memberOf names for this device.
func (self *MailClient) mailboxOf(memberOf func(state *AclState, sidecarId Id) (Id, bool)) (Id, error) {
	repos, state, err := self.mailRepos()
	if err != nil {
		return Id{}, err
	}
	memberId, ok := memberOf(state, self.sidecarId)
	if !ok {
		return Id{}, ErrMailNoMailbox
	}
	mailboxId, ok := repos.Mailbox(memberId)
	if !ok {
		return Id{}, ErrMailNoMailbox
	}
	return mailboxId, nil
}

// The network's MailConfig, built over its mailcfg repo once that stands, or ErrMailNoConfig; ErrMailUnbound once the
// client is closed. Two first uses may each build one: the client keeps the one installed first and closes the other. One
// built over a binding that a bind replaced meanwhile is closed too, and built again over what is bound now.
// Only the kept one registers its alias Lookups on the gate, and before any caller has it, since §16.6's gate refuses a
// kind with no registered Lookup before its Reserve (record_effect.go): a build that registered at construction would
// take the kept one's Lookups off the gate as it closed, and the gate would refuse every alias and burner creation.
func (self *MailClient) mailConfig() (*MailConfig, error) {
	repos, _, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	repoId, ok := repos.MailConfigRepo()
	if !ok {
		return nil, ErrMailNoConfig
	}
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	held, closed := func() (*MailConfig, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, true
		}
		if self.config != nil && self.configRepoId == repoId {
			return self.config, false
		}
		return nil, false
	}()
	if closed {
		return nil, fmt.Errorf("%w: the client is closed", ErrMailUnbound)
	}
	if held != nil {
		// installed by a caller that may not have registered it yet
		self.registerConfigLookups(held)
		return held, nil
	}
	config, err := parts.config(repoId, &MailConfigArgs{
		Network:   binding.Network,
		SidecarId: self.sidecarId,
		Authority: &MailConfigAclAuthority{Engine: binding.Engine},
		// a paired device's act runs under the effect key its own gate reserved (mail_remote_server.go)
		Gate: mailRemoteActGateOf(binding.Gate),
		Alarm: func(alarm *MailConfigAlarm) {
			self.raiseReceiverAlarm(SidecarMailReceiverAlarmRecord, alarm.SidecarId, alarm.RepoId)
		},
		BurnerLabels:     self.burnerLabels(),
		Clock:            self.clock,
		Log:              self.log,
		Settings:         self.settings.Config,
		lookupsOnInstall: true,
	})
	if err != nil {
		return nil, err
	}
	testHookBarrier("mail.client.config.install.before", repoId.String())
	var replaced *MailConfig
	winner, closed := func() (*MailConfig, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, true
		}
		if !self.standsWithLock(binding) {
			return nil, false
		}
		if self.config != nil && self.configRepoId == repoId {
			return self.config, false
		}
		replaced = self.config
		self.config = config
		self.configRepoId = repoId
		return config, false
	}()
	testHookBarrier("mail.client.config.install.after", repoId.String())
	if closed {
		config.Close()
		return nil, fmt.Errorf("%w: the client is closed", ErrMailUnbound)
	}
	if winner == nil {
		// a bind came while it was built
		config.Close()
		return self.mailConfig()
	}
	// the kept one's Lookups before another closes, so the gate never lacks them while a reader stands
	self.registerConfigLookups(winner)
	if winner != config {
		config.Close()
	}
	if replaced != nil {
		replaced.Close()
	}
	return winner, nil
}

// Registers config's Lookups on its gate (MailConfig.registerLookups) while it is the reader this client keeps, so one
// a racing build or a rebind left behind never registers after, and in place of, the one that stands.
func (self *MailClient) registerConfigLookups(config *MailConfig) {
	self.configLookupLock.Lock()
	defer self.configLookupLock.Unlock()
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.config == config
	}()
	if kept {
		config.registerLookups()
	}
}

// The network's MailConfig synced at least once; ErrMailConfigUnseated while its key is on its way to this device, which
// an act a person asks for waits out first (awaitSeat).
func (self *MailClient) syncedConfig(ctx context.Context) (*MailConfig, error) {
	config, err := self.mailConfig()
	if err != nil {
		return nil, err
	}
	if _, err := config.Addresses(); errors.Is(err, ErrMailConfigNotSynced) {
		if err := config.Sync(ctx); err != nil {
			if gkmKeyOnItsWay(err) {
				return nil, fmt.Errorf("mail is still being set up on this device, try again in a moment: %w: %w", ErrMailConfigUnseated, err)
			}
			return nil, err
		}
	}
	return config, nil
}

// The mailbox address leads to as this device reads mailcfg, zero for one that leads nowhere: burned, paused, or of a
// record no reader honors (MailConfig.Resolve). A network with no mailcfg has no address.
func (self *MailClient) addressMailbox(ctx context.Context, address MailRecipient) (Id, error) {
	config, err := self.syncedConfig(ctx)
	if errors.Is(err, ErrMailNoConfig) {
		return Id{}, nil
	}
	if err != nil {
		return Id{}, err
	}
	lookup, err := config.Resolve(ctx, address)
	if err != nil || !lookup.Known {
		return Id{}, err
	}
	return lookup.MailboxRepoId, nil
}

// Whether mail is on: this device enabled it, or the network's status last said so, and it was not turned off since, here
// or for the network.
func (self *MailClient) Enabled() bool {
	self.loadEnabled()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.disabledLocally && !self.networkOff && (self.enabledLocally || self.enabledNetwork)
}

// The store's word on this device's enable, read once.
func (self *MailClient) loadEnabled() {
	loaded := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.enabledLoaded
	}()
	if loaded {
		return
	}
	enabled, disabled := false, false
	if reader, err := self.store.Open(mailEnabledFileName); err == nil {
		data, readErr := io.ReadAll(reader)
		reader.Close()
		record := &mailEnabledRecord{}
		if readErr == nil && json.Unmarshal(data, record) == nil {
			enabled, disabled = 0 < record.EnabledTimeMillis, 0 < record.OffTimeMillis
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.enabledLoaded {
		self.enabledLoaded = true
		self.enabledLocally = self.enabledLocally || enabled
		self.disabledLocally = disabled
	}
}

// Keeps this device's enable at enabledTime, durably, and wakes the component.
func (self *MailClient) setEnabledLocally(enabledTime time.Time) error {
	if err := self.writeEnabled(&mailEnabledRecord{EnabledTimeMillis: enabledTime.UnixMilli()}); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.enabledLoaded = true
	self.enableSequence += 1
	self.enabledLocally, self.disabledLocally, self.networkOff = true, false, false
	// also where it was on already: a press asks again what lapsed or was refused
	self.notifyWithLock()
	return nil
}

// Saves the record that mail is on.
func (self *MailClient) writeEnabled(record *mailEnabledRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(mailEnabledFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// Reads the network's status and takes its word on mail. A read that began before mail was turned on here says nothing
// of what holds since.
func (self *MailClient) networkStatus(ctx context.Context, api MailApi) (*MailNetworkStatus, error) {
	sequence := self.currentEnableSequence()
	network, err := api.MailStatus(ctx)
	if err != nil {
		return nil, err
	}
	self.takeNetworkStatus(sequence, network)
	return network, nil
}

// Whether the network's status, as this device last read it, says that mail is off, which it says too of a network that
// never turned mail on.
func (self *MailClient) readsNetworkOff() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.networkOff
}

// Takes the network's status as read, waking the component when it turns mail on or off.
func (self *MailClient) setNetworkEnabledWithLock(enabled bool) {
	self.enabledNetworkRead = true
	if self.enabledNetwork != enabled || self.networkOff == enabled {
		self.enabledNetwork, self.networkOff = enabled, !enabled
		self.notifyWithLock()
	}
}

// This device's enables so far, read before a status is asked for (takeNetworkStatus).
func (self *MailClient) currentEnableSequence() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.enableSequence
}

// Takes a status asked for at sequence, unless mail was turned on here since. One that reads off stops this device's
// receiver and sender too, and leaves its own enable for when mail is on again (mail_disable.go).
func (self *MailClient) takeNetworkStatus(sequence uint64, status *MailNetworkStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.enableSequence == sequence {
		self.setNetworkEnabledWithLock(status.Enabled)
	}
}

// Turns mail on for the network (see the file header's enable row): mailcfg, the member's mailbox and this device's
// RepoAdmin of it, then, on a config writer, the base that names the network's tag:mail indexers where they wait for
// one (Sidecar.foldForMailIndexers), then POST /mail/enable. A step that cannot land refuses with its own error, and
// each resumes on the next call: a creation is taken up again under its id, never filed twice (MailRepos). Over another
// device's mailcfg this device has no key of, mail that is off stays off (ErrMailConfigUnseated); where that device broke
// off before it had one, the error is ErrMailBegunElsewhere too, and EnableOver is the way on. On Community a store with
// no mail repos makes none while mail reads enabled (ErrMailOnReceiver). Mail that an Owner or Admin turned off for the
// whole network is ErrMailTurnedOff (owner decision 1257), with nothing made where the status says so.
func (self *MailClient) Enable(ctx context.Context) (*MailEnabled, error) {
	return self.enable(ctx, false, nil)
}

// Enable, its statements filed by fileStatement, which `ur mail enable` brings after its person's yes
// (Sidecar.ConfirmedStatements): a daemon's evs client files none by itself. Nil files by the binding's own.
func (self *MailClient) EnableFiledBy(ctx context.Context, fileStatement EvsFileStatementFunction) (*MailEnabled, error) {
	return self.enableFiledBy(ctx, false, nil, fileStatement)
}

// Enable, chosen where the person chose this device as the receiver (ChooseReceiverHere), which makes the mail repos
// here on Community whatever GET /mail/status reads. over is the repo a person said to replace (EnableOver), nil for none.
func (self *MailClient) enable(ctx context.Context, chosen bool, over *Id) (*MailEnabled, error) {
	return self.enableFiledBy(ctx, chosen, over, nil)
}

// See enable. fileStatement files its statements (EnableFiledBy), nil for the binding's own.
func (self *MailClient) enableFiledBy(ctx context.Context, chosen bool, over *Id, fileStatement EvsFileStatementFunction) (*MailEnabled, error) {
	if err := self.awaitBound(ctx); err != nil {
		return nil, err
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	if binding.Api == nil {
		return nil, fmt.Errorf("%w: no api to enable through", ErrMailUnbound)
	}
	if self.readsNetworkOff() {
		// asked again, since it may be on again by now; the enable below has the last word
		if status, err := self.networkStatus(ctx, binding.Api); err != nil {
			return nil, err
		} else if !status.TurnedOffTime.IsZero() {
			return nil, ErrMailTurnedOff
		}
	}
	repos, state, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	repos = repos.FiledBy(fileStatement)
	if _, ok := repos.MailConfigRepo(); (!ok || over != nil) && !chosen {
		if err := self.communityMayCreate(ctx, binding); err != nil {
			return nil, err
		}
	}
	if over != nil {
		if !self.oneStore() {
			return nil, ErrMailNotUnfinished
		}
		if err := repos.ReplaceUnfinished(ctx, *over); err != nil {
			return nil, err
		}
	}
	// also where the log names one: this device may have filed it and broken off before it had a key
	mailConfigRepo, err := repos.EnsureMailConfig(ctx)
	if err != nil {
		return nil, err
	}
	if keyErr := repos.keyStands(ctx, mailConfigRepo.RepoId()); keyErr != nil {
		// another device's mailcfg, which that device alone gives a key. Where mail is not on yet it may never have
		// got one, and mail turned on over it would have addresses nobody can read
		status, err := binding.Api.MailStatus(ctx)
		if err != nil {
			return nil, err
		}
		if status == nil || !status.Enabled {
			return nil, self.begunElsewhere(ctx, keyErr)
		}
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return nil, ErrMailNoMailbox
	}
	mailbox, err := repos.EnsureMailbox(ctx, memberId)
	if err != nil {
		return nil, err
	}
	if keyErr := repos.keyStands(ctx, mailbox.RepoId()); keyErr != nil {
		// another device's too, whose key this one may only wait for: mail goes on over it, but for one that was left
		// before it had any
		if begunErr := self.begunElsewhere(ctx, keyErr); errors.Is(begunErr, ErrMailBegunElsewhere) {
			return nil, begunErr
		}
	}
	if _, err := repos.EnsureRepoAdmin(ctx, mailbox.RepoId()); err != nil {
		return nil, err
	}
	if self.sidecar != nil {
		if err := self.sidecar.foldForMailIndexers(ctx); err != nil {
			return nil, err
		}
	}
	enabled, err := binding.Api.MailEnable(ctx)
	if err != nil {
		return nil, err
	}
	if err := self.receiverAsks.askAgain(self.clock.Now(), self.unansweredAskTimeout()); err != nil {
		return nil, err
	}
	if err := self.setEnabledLocally(enabled.EnabledTime); err != nil {
		return nil, err
	}
	return enabled, nil
}

// On Community, whether this device may make the mail repos in its current store, which holds none: only while GET
// /mail/status reads mail off, so a mailbox stays on its one receiver's island (§15.4, D-MAIL-17). A status that does
// not read refuses, closed. Nil on Pro and Team, whose repos are hosted.
func (self *MailClient) communityMayCreate(ctx context.Context, binding *MailBinding) error {
	if !mailCommunityStorage(self.storageState()) {
		return nil
	}
	status, err := binding.Api.MailStatus(ctx)
	if err != nil {
		return err
	}
	if status == nil || status.Enabled {
		return ErrMailOnReceiver
	}
	return nil
}

// The network's storage as this device sees it: the bound Sidecar's (Sidecar.StorageStatus), or a test's where it set
// one; nil where the client is bound to no Sidecar, which reads as hosted.
func (self *MailClient) storageState() *SidecarStorageState {
	override := func() func() *SidecarStorageState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.storageStateOverride
	}()
	if override != nil {
		return override()
	}
	if self.sidecar == nil {
		return nil
	}
	return self.sidecar.StorageStatus()
}

// Whether state is Community's, an island or a network store (owner decision 816), where §15.4's one receiver holds.
func mailCommunityStorage(state *SidecarStorageState) bool {
	return state != nil && (state.Mode == string(StorageModeIsland) || state.Mode == string(StorageModeNetwork))
}

// The holder a same-network deposit the write queue keeps waits for, as its outcome names it (MailSendRecipient's
// WaitingFor): the holder's config device name, else "holder".
func (self *MailClient) storageHolderName() string {
	if state := self.storageState(); state != nil && state.Holder != "" {
		return state.Holder
	}
	return "holder"
}

// Every address record a reader honors (mail_aliases, `ur id ls`), each Known only while policy grants its creator.
func (self *MailClient) Aliases(ctx context.Context) ([]*MailAddressLookup, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.aliases(ctx)
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	return config.Addresses()
}

// The verified group inboxes, for the MCP recipient guard and for the room that the network's mail indexer needs. An
// unreadable record leaves a general repo unclassified.
//
// Each pass of the mail component binds the client again, and anybody's statement may move the log, while this reads.
// What was read is then no state's that stands, though nothing of it is unknown: it is read again under the newest one,
// within ctx and EnableBindTimeout, and answered only where one state stood from its first look to its last. Past that
// bound the last reading's error, ErrMailConfigNotSynced for none, and at once where the state that stands can't say.
func (self *Sidecar) MailGroupInboxes(ctx context.Context) (map[Id]bool, error) {
	mail, err := self.Mail()
	if err != nil {
		return nil, err
	}
	began := mail.clock.Now()
	for {
		groups, moved, err := self.readMailGroupInboxes(ctx, mail)
		if !moved {
			return groups, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if mail.settings.EnableBindTimeout <= mail.clock.Now().Sub(began) {
			if err == nil {
				err = ErrMailConfigNotSynced
			}
			return nil, err
		}
	}
}

// One reading of MailGroupInboxes, which has no groups where it has an error or moved. moved where the policy, the
// binding or mailcfg's reader was replaced while it ran, an error then being perhaps only that of a reader which the new
// binding closed.
func (self *Sidecar) readMailGroupInboxes(ctx context.Context, mail *MailClient) (groups map[Id]bool, moved bool, returnErr error) {
	binding, _, state, err := mail.state()
	if err != nil {
		return nil, false, err
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, false, ErrMailConfigNotSynced
	}
	engine, _ := follower.StandingPolicy()
	if engine != binding.Engine {
		return nil, false, ErrMailConfigNotSynced
	}
	for _, repo := range state.Rows().GetRepos() {
		if repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG && mailRepoStands(repo) && !mailRepoNetworkConfig(repo) {
			// The network mailcfg alone cannot rule out a group in a Team scope's mailcfg.
			return nil, false, ErrMailConfigNotSynced
		}
	}
	config, err := mail.mailConfig()
	if err != nil {
		return nil, false, err
	}
	err = config.Sync(ctx)
	if err == nil {
		groups, err = config.groupInboxes(state.Rows().GetRepos())
	}
	standing, _ := follower.StandingPolicy()
	moved = standing != engine || engine.State() != state || func() bool {
		mail.stateLock.Lock()
		defer mail.stateLock.Unlock()
		return mail.binding != binding || mail.config != config
	}()
	if err != nil || moved {
		return nil, moved, err
	}
	return groups, false, nil
}

// What CreateAlias creates.
type MailAliasCreateArgs struct {
	// <LocalPart>@<net>.<root>.
	LocalPart string
	// A group address this mailcfg holds, whose repo the alias delivers to, for mail_alias_create's group; empty
	// delivers to this device's member's mailbox.
	Group string
	// The address is an agent's own, LocalPart its name (CreateAgentAddress): never beside Group.
	Agent bool
	// What the outward action carries to the gate (I-8).
	Action MailConfigActionArgs
}

// An id or a group alias (`ur id create`, mail_alias_create): an outward action, which Authorize runs once its use is
// reserved and which may answer *ApprovalPendingError, created only if absent (§15.8).
func (self *MailClient) CreateAlias(ctx context.Context, args *MailAliasCreateArgs) (*MailAddressLookup, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no alias", ErrMailClientInvalid)
	}
	if args.Agent && args.Group != "" {
		return nil, fmt.Errorf("%w: an agent's address in a group", ErrMailClientInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.createAlias(ctx, args)
	}
	if args.Agent {
		return self.CreateAgentAddress(ctx, &MailAgentAddressArgs{Agent: args.LocalPart, Action: args.Action})
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	create := &MailCreateAddressArgs{LocalPart: args.LocalPart, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Action: args.Action}
	if args.Group != "" {
		create.Group = args.Group
	} else {
		mailboxId, err := self.mailboxId()
		if err != nil {
			return nil, err
		}
		create.MailboxRepoId = mailboxId
	}
	lookup, err := config.CreateAddress(ctx, create)
	return lookup, err
}

// Deletes an alias (`ur id rm`, mail_alias_delete), an outward action as its creation is.
func (self *MailClient) DeleteAlias(ctx context.Context, localPart string, action MailConfigActionArgs) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.deleteAlias(ctx, localPart, action)
	}
	return self.deleteAlias(ctx, localPart, nil, action)
}

// Deletes the address of the selected group through the alias approval gate.
func (self *MailClient) DeleteGroupAddress(ctx context.Context, localPart string, expectedGroupRepoId Id, action MailConfigActionArgs) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.deleteGroupAddress(ctx, localPart, expectedGroupRepoId, action)
	}
	return self.deleteAlias(ctx, localPart, &expectedGroupRepoId, action)
}

// Uses the member's mail configuration for alias and group removal.
func (self *MailClient) deleteAlias(ctx context.Context, localPart string, expectedGroupRepoId *Id, action MailConfigActionArgs) error {
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	return config.deleteAddress(ctx, &MailDeleteAddressArgs{LocalPart: localPart, Action: action}, expectedGroupRepoId)
}

// What CreateAgentAddress creates.
type MailAgentAddressArgs struct {
	// The agent's name, the address's local part: <agent>@<net>.<root>.
	Agent string
	// The member who sponsors the agent, whose mailbox the address delivers to (§15.8's agent row); zero for this
	// device's own.
	SponsorMemberId Id
	Action          MailConfigActionArgs
}

// An agent's address, made in its sponsor's mailbox once a person decides on it (§15.8's agent row; 1593): an outward
// action as an alias is, and removed as one (DeleteAlias). The agent's mail is the sponsor's to read, and is untrusted
// input to the agent as any mail is. ErrMailConfigAddressTaken where the name is another address of the network.
func (self *MailClient) CreateAgentAddress(ctx context.Context, args *MailAgentAddressArgs) (*MailAddressLookup, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no agent", ErrMailClientInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return nil, err
	}
	mailboxId, err := self.sponsorMailboxId(args.SponsorMemberId)
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	lookup, err := config.CreateAddress(ctx, &MailCreateAddressArgs{
		LocalPart:     args.Agent,
		Kind:          protocol.MailAddressKind_MAIL_ADDRESS_AGENT,
		MailboxRepoId: mailboxId,
		Action:        args.Action,
	})
	if err != nil {
		return nil, err
	}
	return mailAgentAddressOf(lookup)
}

// The mailbox of memberId, a zero one this device's own member.
func (self *MailClient) sponsorMailboxId(memberId Id) (Id, error) {
	if memberId == (Id{}) {
		return self.mailboxId()
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return Id{}, err
	}
	mailboxId, ok := repos.Mailbox(memberId)
	if !ok {
		return Id{}, ErrMailNoMailbox
	}
	return mailboxId, nil
}

// lookup as an agent's address: ErrMailConfigAddressTaken where the use that a decision let run before made the person's
// own address of that name, since the action names the address and not whose it is.
func mailAgentAddressOf(lookup *MailAddressLookup) (*MailAddressLookup, error) {
	if lookup.Kind != protocol.MailAddressKind_MAIL_ADDRESS_AGENT {
		return nil, ErrMailConfigAddressTaken
	}
	return lookup, nil
}

// A group's creation on a device paired with the Community receiver (the file header's remote row), which a paired
// device does not offer (QD-1891), so nothing changed (fails closed): D-MAIL-22's remote calls make aliases and
// burners, not groups, whose signed inbox repo, deposit grant, statement and creation journal would be the receiver's
// to make, making the receiver, not the person's device, the group repo's creating device and admin
// (mail_repos_group.go). A group is made on the receiver itself, or on any device once a store indexer holds the mail
// repos; a group address's removal goes through the receiver as an alias's does.
var ErrMailRemoteGroupAddress = errors.New("mail: a paired device does not create a group through the receiver")

// The admin inbox's creation on a device paired with the Community receiver, for ErrMailRemoteGroupAddress's reasons: it is
// made on the receiver itself, or on any device once a store indexer holds the mail repos.
var ErrMailRemoteAdminInbox = errors.New("mail: a paired device does not make the admin inbox through the receiver")

// Creates the signed group inbox and its address on a confirmed command.
func (self *MailClient) CreateGroup(ctx context.Context, args *MailCreateGroupArgs) (*EvsRepo, error) {
	return self.createGroup(ctx, args, nil)
}

// CreateGroup, its statements filed by fileStatement, nil for the binding's own (MailClientFiledBy).
func (self *MailClient) createGroup(ctx context.Context, args *MailCreateGroupArgs, fileStatement EvsFileStatementFunction) (*EvsRepo, error) {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return nil, ErrMailRemoteGroupAddress
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	defer self.lookAgain()
	repo, err := repos.FiledBy(fileStatement).CreateGroup(ctx, config, args)
	return repo, err
}

// A member joined to a group (`ur id group-add`, the only way in, §16.11): the mailcfg record and the RepoGrant.
func (self *MailClient) AddGroupMember(ctx context.Context, group string, memberId Id) error {
	return self.addGroupMember(ctx, group, nil, memberId, nil)
}

// Adds a member and their reader grant for the selected group.
func (self *MailClient) AddGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId Id, memberId Id) error {
	return self.addGroupMember(ctx, group, &expectedGroupRepoId, memberId, nil)
}

// Runs add with the member's mail configuration and optional selected repo, its grant filed by fileStatement, nil for
// the binding's own.
func (self *MailClient) addGroupMember(ctx context.Context, group string, expectedGroupRepoId *Id, memberId Id, fileStatement EvsFileStatementFunction) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.groupMemberAct(ctx, MailRemoteCallGroupMemberAdd, group, expectedGroupRepoId, memberId)
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	defer self.lookAgain()
	return repos.FiledBy(fileStatement).addGroupMember(ctx, config, group, expectedGroupRepoId, memberId)
}

// The zone's row as the component last read it. Before any was read it is the row the network's label table holds, which
// api's label read feeds too (dns_label_refresh.go), so a device that can't reach the dns block still knows its own mail
// domain. Each retiring alias whose tombstone time has come on the client's clock is left out, since from then on it names
// no network (§12.5): mail under it is refused then, with no pass between.
func (self *MailClient) networkRow() NetworkLabelRow {
	row := func() NetworkLabelRow {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.zoneRow
	}()
	if row.Label == "" {
		row = self.sidecar.networkLabelTableRow()
	}
	return networkLabelRowAt(row, self.clock.Now()).forMail()
}

// The domain whose mail a receiver of socketName takes, smtp/25/mx or a Team scope's beneath it, by the network's alias
// where it has one: what a prompt says a yes is for. The names are the zone's row as this device last read it from api,
// and false before it has, or for any other socket. A receiver takes the network's own custom domains' mail too.
func (self *MailClient) ReceiverDomain(socketName string) (string, bool) {
	scope := ""
	if socketName != aclMailReceiverName {
		var scoped bool
		if scope, scoped = strings.CutPrefix(socketName, aclMailReceiverName+"."); !scoped || scope == "" || strings.Contains(scope, ".") {
			return "", false
		}
	}
	row := self.networkRow()
	net := row.Alias
	if net == "" {
		net = row.Label
	}
	if net == "" || row.Root == "" {
		return "", false
	}
	return MailZone{Root: row.Root, Net: net, Scope: scope}.Domain(), true
}

// Keeps the zone's row the component read.
func (self *MailClient) setNetworkRow(row NetworkLabelRow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.zoneRow = row
}

// Takes what generation run last saw of this device's receiver, where run's word stands (runReportsWithLock).
func (self *MailClient) setReceiverStatus(run any, status MailClientReceiverStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runReportsWithLock(run) && !self.receiverStatus.equal(&status) {
		self.receiverStatus = status
		self.receivingHints.Update(func(revision uint64) uint64 { return revision + 1 })
	}
}

// Takes what generation run last saw of this device's sender, where run's word stands (runReportsWithLock).
func (self *MailClient) setSenderStatus(run any, status MailClientSenderStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runReportsWithLock(run) {
		self.senderStatus = status
	}
}

// Whether generation run (a *mailComponentRun, on the legs that run a component) still says what this device's parts
// are: the running generation does, and one another has replaced does not, since its teardown joins its workers and can
// end after the new generation's first pass, which its last word would then stand over. With none running, as after
// Close, the generation that ran keeps the last word, which its stop gives.
func (self *MailClient) runReportsWithLock(run any) bool {
	return self.componentRun == nil || self.componentRun == run
}

// Mail's status for `ur mail status`, `ur status` and the apps: see the file header's status row. A part that could
// not be read is left unknown, never guessed.
func (self *MailClient) Status(ctx context.Context) (*MailClientStatus, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		// the receiver's word on the network's mail, its own receiver and sender among it; the rules and the notice are
		// this device's own
		status, err := remote.status(ctx)
		if err != nil {
			return nil, err
		}
		status.Rules, status.IndexerNotice = self.rulesStatus(), self.indexerNotice(ctx)
		return status, nil
	}
	status := &MailClientStatus{Rules: self.rulesStatus()}
	binding := func() *MailBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		status.Receiver = self.receiverStatus
		status.Sender = self.senderStatus
		return self.binding
	}()
	if binding != nil && binding.Api != nil {
		if network, err := self.networkStatus(ctx, binding.Api); err == nil {
			status.Network = network
		}
	}
	if binding != nil && binding.MailIndexer != nil {
		if standing, err := binding.MailIndexer(); err == nil {
			status.MailIndexer = standing
			status.MailIndexerKnown = true
		}
	}
	status.Enabled, status.DisabledHere = self.networkHasMail(), self.DisabledHere()
	if status.Enabled && binding != nil && binding.Standing != nil {
		if standing, err := binding.Standing(ctx); err == nil {
			status.Standing = standing
		}
	}
	// the prompt stands while no mail indexer is known to stand; where that cannot be told it is left out, never
	// shown over an indexer that may stand
	if status.Enabled && status.MailIndexerKnown && !status.MailIndexer {
		status.Prompt = MailIndexerPrompt
	}
	if unfinished, err := self.Unfinished(ctx); err == nil {
		status.Unfinished = unfinished
	}
	status.Trash = self.trashStatus()
	status.IndexerNotice = self.indexerNotice(ctx)
	return status, nil
}

// See MailClientStatus.IndexerNotice. One that cannot be made now is logged: the status says the rest.
func (self *MailClient) indexerNotice(ctx context.Context) *MailIndexerNotice {
	binding := func() *MailBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.binding
	}()
	if binding == nil || binding.IndexerNotice == nil {
		return nil
	}
	notice, err := binding.IndexerNotice(ctx)
	if err != nil {
		self.log.Infof("[mail]what this device tells of the network's indexer enclave cannot be read: %v", err)
		return nil
	}
	return notice
}

// The check of the message Send would make of args (§14.5's Check, §18.5's CheckSend; QD-1122): per recipient domain
// of its internet recipients, in the order each first appears, its mode, the message's encoded bytes, the DATA cap, the
// expected delay and ok, too_large or unknown. The bound sender (MailBinding.Sender) checks it at this host's own cap
// where it proves; a host with none checks through the p/ records of the member's hosts that do
// (mail_send_result.go). It signs, keeps, deposits and queues nothing and asks no gate, so an app may call it on
// each change of a draft; a draft Send would refuse is refused alike, and mail to the network's own addresses alone
// answers no domain, since none of it goes through §14. ErrMailSendUnavailable on the page Worker's leg, which sends
// no mail.
func (self *MailClient) CheckSend(ctx context.Context, args *MailSendArgs) (*SmtpSendCheck, error) {
	if err := self.awaitSeat(ctx, mailSeatBound); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		// the receiver's check, as its send will go (STORAGE-814.md T77)
		return remote.checkSend(ctx, args)
	}
	return self.checkSend(ctx, args)
}

// The outcomes of the send sendId names (§14.5's outcomes, §18.5's GetSendResult; QD-1122), per recipient domain as the
// member's or/ holds them, found by the send_id its record names, so every device of the member answers alike, after
// the send's o/ entry is gone too. A send still in o/ that no prover host has written outcomes for answers queued at
// each of its domains (mail_send_result.go). ErrMailSendUnknown where the member's mailbox holds neither, as for mail
// to the network's own addresses alone, which queues nothing; ErrMailSendUnavailable on the page Worker's leg. A domain
// that waits because the network has used up a daily limit names it (smtp_day_limit.go).
func (self *MailClient) SendResult(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return nil, err
	}
	var result *SmtpSendResult
	if remote != nil {
		// the receiver's or/, where a paired device's sends file their outcomes (STORAGE-814.md T77)
		result, err = remote.sendResult(ctx, sendId)
	} else {
		result, err = self.sendResult(ctx, sendId)
	}
	if err != nil {
		return nil, err
	}
	self.nameDayLimit(ctx, result)
	return result, nil
}

// Who sends the member's mail to addresses outside the network (D-SMTP-18).
type MailOutsideSender string

const (
	// It could not be told, which is no word that nobody does.
	MailOutsideSenderUnknown MailOutsideSender = ""
	// This device.
	MailOutsideSenderHere MailOutsideSender = "here"
	// A computer of the member's, which sends it once it runs.
	MailOutsideSenderComputer MailOutsideSender = "computer"
	// None: such mail waits until the member turns mail on at a computer running `ur`.
	MailOutsideSenderNone MailOutsideSender = "none"
)

// Who sends the member's mail to addresses outside the network, read as it stands (mail_send_outside.go), for an app to
// say before the person writes. On a paired device the receiver's answer for an internet send.
func (self *MailClient) OutsideSender(ctx context.Context) (MailOutsideSender, error) {
	remote, err := self.remoteFor(ctx)
	if err != nil {
		return MailOutsideSenderUnknown, err
	}
	if remote == nil {
		return self.outsideSender(ctx)
	}
	mode, err := remote.sendMode(ctx)
	switch {
	case errors.Is(err, ErrMailRemoteSendInternet):
		return MailOutsideSenderNone, nil
	case err != nil:
		return MailOutsideSenderUnknown, err
	case mode == MailRemoteSendPairedProves:
		return MailOutsideSenderHere, nil
	}
	return MailOutsideSenderComputer, nil
}

// One send of the member's with mail outside the network that has not ended: it waits for a prover host, or one sends it.
type MailWaitingSend struct {
	SendId Id
	// The From header's address, empty where it does not read.
	From string
	// The recipients outside the network, those of Bcc among them.
	Recipients []string
	Subject    string
	CreateTime time.Time
}

// The member's sends with mail outside the network that has not ended, the newest first, from any of their devices
// (mail_send_cancel.go). None on a paired device, whose receiver holds them, nor on the page Worker's leg.
func (self *MailClient) WaitingSends(ctx context.Context) ([]*MailWaitingSend, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		return nil, err
	}
	return self.waitingSends(ctx)
}

// Takes back the internet mail of the send sendId names while it waits for a prover host, and answers its outcomes,
// cancelled at each domain that waited (mail_send_cancel.go). ErrMailSendNotWaiting once it went, ended or a host is
// sending it and ErrMailSendUnknown as SendResult answers it, each with nothing taken back. ErrEvsHolderOffline while a
// Community mailbox's holder is away or its answer was lost, after which SendResult tells whether it was taken back. A
// person's act; what the network's own addresses received stays.
func (self *MailClient) CancelSend(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.cancelSend(ctx, sendId)
	}
	return self.cancelSend(ctx, sendId)
}

// Ends what the client built: mailcfg's follower, and kind mail's Lookup on its gate, which a registration still in
// flight takes back itself as it ends (registerOutboxLookup). The component's Close calls it.
func (self *MailClient) closeParts() {
	config := func() *MailConfig {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		for completion := range self.completions {
			close(completion.withdrawn)
			delete(self.completions, completion)
		}
		config := self.config
		self.config = nil
		self.repos = nil
		self.views = map[Id]*MailView{}
		self.keptReads.close()
		self.endSentLoadsWithLock()
		self.searchJoins = nil
		self.imapStores = map[Id]*MailImapStore{}
		self.vaults = map[Id]*MailVault{}
		self.notifyWithLock()
		return config
	}()
	if config != nil {
		config.Close()
	}
	// a paired desktop's proved sends end with the client (mail_remote_prover.go)
	self.closeRemoteProver()
	remove := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		remove := self.outboxLookupRemove
		self.outboxLookupGate, self.outboxLookupRemove = nil, nil
		return remove
	}()
	if remove != nil {
		remove()
	}
}
