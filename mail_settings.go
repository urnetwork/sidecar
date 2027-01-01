//go:build !ios_extension

// What a device's mail is tuned by (MAIL-M7-17): MailSettings, one object for every part of §15 on a device, the
// mailcfg table, ingest, the mailbox view and its writers, the component's own waits, and on the legs a receiver
// builds on its receiver, sessions and checks (MailReceiveSettings, mail_settings_receive.go). DefaultMailSettings is
// the one default, the leg's: a daemon's, and on the phone legs their app's and on a Worker ur.io's page's, which
// ApplyMobileMailSettings makes of it rather than keeping a second copy of a number (owner decisions 815, 1150).

package sidecar

import (
	"time"
)

// What a device's mail is tuned by. Every duration and count must be positive.
type MailSettings struct {
	// mailcfg's table and writes.
	Config *MailConfigSettings
	// Ingest, with its parse, spam and store bounds.
	Ingest *MailIngestSettings
	// Reconciliation of shared messages into the member mailbox.
	GroupRefs *MailGroupRefSettings
	// The mailbox view's and the i/ and f/ writers' bounds.
	Store *MailStoreSettings
	// A receiver's parts, on the legs a receiver builds on; nothing on the page Worker's.
	Receive *MailReceiveSettings
	// What IMAP's store lists and keeps (mail_imap_store.go).
	Imap *MailImapSettings
	// What a send is held to (mail_send.go).
	Send *MailSendSettings
	// The outbox and the sender's way into the mailbox (mail_outbox.go, mail_smtp_mailbox.go).
	Outbox *MailOutboxSettings
	// Forwarding and its codes (mail_forward.go).
	Forward *MailForwardSettings
	// The member's vault (mail_vault.go) and what OneTimeCodes reads (mail_codes.go).
	Vault *MailVaultSettings
	Codes *MailCodeSettings
	// The bounds of the password generator's draws for the vault's entries (mail_password.go); nil takes
	// DefaultMailPasswordSettings.
	Password *MailPasswordSettings
	// Burners' labels, limits and sites (mail_burner.go, mail_burner_labels.go).
	Burner *MailBurnerSettings
	// Mail's search join (mail_search.go); nil takes DefaultMailSearchSettings.
	Search *MailSearchSettings
	// A search of the mail wherever it is, on Burner's page (mail_find.go); nil takes DefaultMailFindSettings.
	Find *MailFindSettings
	// The apps' inbox calls (mail_inbox.go): their scans and flag changes; nil takes DefaultMailInboxSettings.
	Inbox *MailInboxSettings
	// Remote mail on a Community device paired with the receiver, and the receiver's route (mail_remote.go); nil takes
	// DefaultMailRemoteSettings.
	Remote *MailRemoteSettings
	// Community's one receiver and its readers' re-list (mail_receiver_community.go).
	Community *MailCommunitySettings
	// The receiver's wakes for the closed apps of the devices paired with it (mail_remote_wake.go); nil takes
	// DefaultMailRemoteWakeSettings.
	RemoteWake *MailRemoteWakeSettings
	// The host this runs on, which says when it receives and whether it may be a mail indexer (mail_host.go): a daemon
	// unless ApplyMobileMailSettings names an app, as the phone legs' DefaultMailSettings does.
	Profile MailHostProfile
	// The most bytes Read takes of one message: the largest mail_inbound_message_bytes (50 MiB, §20.4) and the
	// headers ingest adds, as ingest's own bound holds a deposit.
	ReadMaxByteCount int
	// What agents' reads of messages keep and hold in memory (mail_read_kept.go); nil takes
	// DefaultMailAgentReadSettings.
	AgentRead *MailAgentReadSettings
	// A message as it was sent, on the person's screen (mail_sent.go); nil takes DefaultMailSentSettings.
	Sent *MailSentSettings
	// The messages a person has not sent (mail_draft.go); nil takes DefaultMailDraftSettings.
	Draft *MailDraftSettings
	// The header fields Read returns of a message, the most of each field's bytes, and the most fields.
	ReadHeaderValueMaxByteCount int
	// The names SaveAttachment tries in a folder that holds the attachment's own, "report (2).pdf" after "report.pdf",
	// before it refuses.
	AttachmentNameTryMaxCount int
	ReadHeaderMaxCount        int
	// The most entries a list for one address reads through to fill a page (ur://mail/{alias}), so a mailbox of
	// other mail costs a bounded read.
	AddressScanMaxCount int
	// The most one-use sends and address creations waiting in memory on this device (QD-2011).
	ApprovalPendingMaxCount int
	// How often the component looks again at what it runs: the mailbox, mailcfg and whether policy grants this
	// device the receiver's listen. A change it hears of wakes it sooner.
	CheckInterval time.Duration
	// Desktop DNS checks on held keys. A nonpositive interval suppresses the daily timer.
	RecordsCheckInterval time.Duration
	// How often the component erases what has stood its days in a repo's trash (mail_component_trash.go), and the
	// shortest wait after a shred that failed or was cut off.
	TrashShredInterval time.Duration
	TrashRetryInterval time.Duration
	// How often the component asks whether a mail repo's index still needs its one whole build, at most
	// (mail_component_index.go).
	IndexLookInterval time.Duration
	// Local report and approval bounds. Nil disables guided suggestions.
	Guided *MailGuidedSettings
	// How often it looks while the Sidecar holds nothing to bind yet, no evs component or no verified state, beside each
	// time that the Sidecar tells of its config follower or replica (Sidecar.WatchMemberReplica).
	UnboundCheckInterval time.Duration
	// How long turning mail on waits for the first binding on a device that was just enrolled, a send for the detail of
	// the policy that names its From (awaitPolicyDetail), and a read of the group inboxes for a binding and a state that
	// stand while it reads (Sidecar.MailGroupInboxes). Nonpositive asks once.
	EnableBindTimeout time.Duration
	// How many times one approval to replace a mail key is taken up where the mail component bound the client again to the
	// same network meanwhile, each a full look at the records and the person's authority: 3.
	RecordReplaceAttemptCount int
	// How long an act a person asks for on a device enrolled a moment ago waits in all for the first binding and for the
	// first keys of mailcfg and the mailbox (mail_seat.go), before it answers that mail is not ready here.
	// Nonpositive asks once.
	SeatTimeout time.Duration
	// The most group repos whose hints the component watches at once (mail_component_group.go). Each watch is a
	// subscription to its repo's refs, and evs lets a device subscribe to 500 repos (§20.4's evs_repos_per_client), so
	// groups take at most 64 of them and leave the rest to the config repo, the mailbox and what else the device
	// follows. A group past it is ingested and referenced at the component's looks alone, CheckInterval apart.
	GroupWatchMaxCount int
	// The longest the component's opener of a designation's services waits for the config repo's key of the
	// generation they are sealed to, which its GkmClient may fetch (mail_indexer.go): past it that designation reads
	// unknown for that look. 10 s, the config follower's own wait for a config key (RepoKeyTimeout).
	IndexerKeyTimeout time.Duration
	// A test's clock for the device's mail alone (SetClockForTest); nil for the device's.
	clock Clock
	// A test's reading of our server's time for the device's mail alone (SetServerTimeForTest); nil for api's answers'.
	serverTime func() (time.Time, bool)
}

// The one default: a daemon's, and on the phone legs the iOS or the Android app's (owner decision 815).
func DefaultMailSettings() *MailSettings {
	ingest := DefaultMailIngestSettings()
	settings := &MailSettings{
		Config:                      DefaultMailConfigSettings(),
		Ingest:                      ingest,
		GroupRefs:                   DefaultMailGroupRefSettings(),
		Store:                       DefaultMailStoreSettings(),
		Receive:                     defaultMailReceiveSettings(),
		Imap:                        DefaultMailImapSettings(),
		Send:                        DefaultMailSendSettings(),
		Outbox:                      DefaultMailOutboxSettings(),
		Forward:                     DefaultMailForwardSettings(),
		Vault:                       DefaultMailVaultSettings(),
		Codes:                       DefaultMailCodeSettings(),
		Password:                    DefaultMailPasswordSettings(),
		Burner:                      DefaultMailBurnerSettings(),
		Search:                      DefaultMailSearchSettings(),
		Inbox:                       DefaultMailInboxSettings(),
		Remote:                      DefaultMailRemoteSettings(),
		Community:                   DefaultMailCommunitySettings(),
		RemoteWake:                  DefaultMailRemoteWakeSettings(),
		Profile:                     MailHostProfileDaemon,
		ReadMaxByteCount:            int(ingest.DepositMaxByteCount),
		ReadHeaderValueMaxByteCount: 4 * 1024,
		AttachmentNameTryMaxCount:   1000,
		ReadHeaderMaxCount:          32,
		AddressScanMaxCount:         4096,
		ApprovalPendingMaxCount:     8,
		CheckInterval:               5 * time.Minute,
		RecordsCheckInterval:        24 * time.Hour,
		TrashShredInterval:          24 * time.Hour,
		TrashRetryInterval:          10 * time.Minute,
		IndexLookInterval:           time.Hour,
		Guided:                      DefaultMailGuidedSettings(),
		UnboundCheckInterval:        30 * time.Second,
		EnableBindTimeout:           20 * time.Second,
		RecordReplaceAttemptCount:   3,
		SeatTimeout:                 20 * time.Second,
		GroupWatchMaxCount:          64,
		IndexerKeyTimeout:           10 * time.Second,
	}
	switch sidecarSettingsLeg {
	case sidecarLegIos:
		ApplyMobileMailSettings(settings, MailHostProfileIos)
	case sidecarLegAndroid:
		ApplyMobileMailSettings(settings, MailHostProfileAndroid)
	case sidecarLegWorker:
		ApplyMobileMailSettings(settings, MailHostProfilePage)
	}
	return settings
}

// Whether every value is in range.
func (self *MailSettings) valid() bool {
	return self != nil && self.Config != nil && self.Ingest != nil && self.Store != nil && self.Receive != nil && self.Imap != nil &&
		self.Send.valid() && self.Outbox.valid() && self.Forward.valid() && self.Vault != nil && self.Vault.blockSettings().valid() && self.Codes.valid() && self.Burner.valid() &&
		(self.Inbox == nil || self.Inbox.valid()) && (self.Sent == nil || self.Sent.valid()) && (self.Draft == nil || self.Draft.valid()) && (self.Find == nil || self.Find.valid()) && (self.Password == nil || self.Password.valid()) && self.Community.valid() &&
		(self.Remote == nil || self.Remote.valid()) && (self.RemoteWake == nil || self.RemoteWake.valid()) &&
		0 < self.ReadMaxByteCount && 0 < self.ReadHeaderValueMaxByteCount && 0 < self.ReadHeaderMaxCount && 0 < self.AttachmentNameTryMaxCount &&
		0 < self.ApprovalPendingMaxCount && 0 < self.AddressScanMaxCount && 0 < self.CheckInterval && 0 < self.UnboundCheckInterval && 0 < self.GroupWatchMaxCount &&
		0 < self.IndexerKeyTimeout && 0 < self.TrashShredInterval && 0 < self.TrashRetryInterval && 0 < self.IndexLookInterval
}

// §18.4's values for an app host of profile (MAIL-M8-04): the profile, which listens only while the app is open and
// is never a mail indexer, and on the legs a receiver builds on its phone values: max_streams' 16 sessions and the 4
// check slots as §15.5 fixes them, and 2 deposits at once, the spool keeping every message off the heap
// (applyMobileMailSettings). The phone legs' DefaultMailSettings applies it with their app's profile (owner decision
// 815), a Worker's with ur.io's page's; exported so a host keeps no second copy of a number.
func ApplyMobileMailSettings(settings *MailSettings, profile MailHostProfile) {
	if settings == nil {
		return
	}
	settings.Profile = profile
	applyMobileMailSettings(settings)
}

// What Community's one receiver and its readers are held to (§15.4's one receiver, D-MAIL-17; owner decision 816's
// answer 23; STORAGE-814 T58). Every value must be positive.
type MailCommunitySettings struct {
	// How often a serving receiver lists smtp/25/mx again, raising mail_receiver_alarm{listed} while another device of
	// the network is listed there, and the shortest time between two of a reader's lists: §15.4's hourly re-list.
	RelistInterval time.Duration
	// While a registered receiver does not serve yet, its key not live, how often it lists smtp/25/mx again, so it
	// withdraws from a racing registration that §15.4's order puts first: a minute, well inside the 2 TTLs (600 s) a
	// key waits before it serves, which a last list right before serving closes.
	SettleInterval time.Duration
	// The longest a reader's list of smtp/25/mx waits as mail arrives, so a slow list holds up no ingest for longer.
	ListTimeout time.Duration
}

// The one default.
func DefaultMailCommunitySettings() *MailCommunitySettings {
	return &MailCommunitySettings{
		RelistInterval: time.Hour,
		SettleInterval: time.Minute,
		ListTimeout:    30 * time.Second,
	}
}

// Whether every value is in range.
func (self *MailCommunitySettings) valid() bool {
	return self != nil && 0 < self.RelistInterval && 0 < self.SettleInterval && 0 < self.ListTimeout
}

// The u32be length that leads an o/ file (plan-SMTP-wire-gaps#4): a format value.
const mailOutboxLengthByteCount = 4

// What the outbox and the sender's way into the mailbox are held to (MAIL-M9-02). Every value must be positive.
type MailOutboxSettings struct {
	// The most bytes of an o/ entry's Signed: a SmtpOutboxEntry of 100 recipients of at most 254 bytes, its TL4
	// domains and a signature fit 32 KiB, and 64 KiB leaves room for a newer writer's fields.
	OutboxSignedMaxByteCount int
	// The most bytes of an o/ file: the largest message a send takes, the deposit's 50 MiB (§20.4), with its Signed.
	OutboxFileMaxByteCount int
	// The most bytes of an or/ record: one MailOutcome a recipient domain, at most 100, each under 320 bytes.
	OutcomeRecordMaxByteCount int
	// The most bytes of a p/ record.
	ProverRecordMaxByteCount int
	// How many times a replacing write, of or/ or p/, or a removal reads again after another writer moved its path.
	WriteRetryCount int
	// How long an or/ record is kept from its last outcome's update (§15.7's 30 days).
	OutcomeKeepDuration time.Duration
	// How often the mail component sweeps the member's or/ for records past OutcomeKeepDuration: a day, so a record
	// outlives its 30 days by at most one more, and a listing of or/'s shards runs once a day a device.
	OutcomeSweepInterval time.Duration
	// How long the send watch, which raises mail_send from the member's or/ (mail_send_result.go), waits for a change
	// to or/ it hears of before it reads or/ again anyway: the component's 5 min CheckInterval, since a change its
	// subscription to or/ hears of, or a Resync, wakes it at once, and this only bounds one it missed.
	SendWatchInterval time.Duration
	// How soon the send watch asks again for a read of or/, or a subscription to it, that was refused, doubling to
	// SendWatchInterval while it stays refused: 5 s, since a device just admitted waits seconds for its mailbox's key.
	SendWatchRetryInterval time.Duration
	// The most bytes of the send watch's last read of or/ kept in the component's sealed store, which a restart reads
	// back so it raises only what changed since: a record's send and each domain's outcome take some 200 bytes, so 4 MiB
	// holds about 20,000 records, past a member's 30 days of internet mail. Past it the read is kept on disk for its
	// own process alone, never in memory (owner decision 815), and the next start reads or/ afresh, raising nothing for
	// what it finds then (the file header's baseline row).
	SendWatchStateMaxByteCount int
}

// The one default.
func DefaultMailOutboxSettings() *MailOutboxSettings {
	return &MailOutboxSettings{
		OutboxSignedMaxByteCount:   64 * 1024,
		OutboxFileMaxByteCount:     50*1024*1024 + 64*1024 + mailOutboxLengthByteCount,
		OutcomeRecordMaxByteCount:  64 * 1024,
		ProverRecordMaxByteCount:   4 * 1024,
		WriteRetryCount:            8,
		OutcomeKeepDuration:        30 * 24 * time.Hour,
		OutcomeSweepInterval:       24 * time.Hour,
		SendWatchInterval:          5 * time.Minute,
		SendWatchRetryInterval:     5 * time.Second,
		SendWatchStateMaxByteCount: 4 * 1024 * 1024,
	}
}

// Whether every value is in range.
func (self *MailOutboxSettings) valid() bool {
	return self != nil && 0 < self.OutboxSignedMaxByteCount && self.OutboxSignedMaxByteCount < self.OutboxFileMaxByteCount &&
		0 < self.OutcomeRecordMaxByteCount && 0 < self.ProverRecordMaxByteCount && 0 < self.WriteRetryCount &&
		0 < self.OutcomeKeepDuration && 0 < self.OutcomeSweepInterval && 0 < self.SendWatchInterval &&
		0 < self.SendWatchRetryInterval && 0 < self.SendWatchStateMaxByteCount
}

// What forwarding is held to (MAIL-M9-04; §15.10's forwarding, owner decision 53). Every value must be positive.
type MailForwardSettings struct {
	// The digits of the code that confirms a forwarding address: §15.10's 6.
	CodeDigitCount int
	// How long a code sent to an address stays good: 1 h, long enough for a person to read their mail, short enough
	// that a code found later confirms nothing.
	CodeLifetime time.Duration
	// How many wrong codes a pending address takes before its code is spent and another must be sent: 5, so a guesser
	// reaches at most 5 of the 10^6 codes a code sent.
	CodeAttemptMaxCount int
	// How long after a forward or a relay that could not be decided it is tried again (mail_forward_due.go): 1 minute, a
	// failed read's usual end, doubling up to DueRetryMaxInterval.
	DueRetryInterval time.Duration
	// The longest wait between two tries: 4 h, as §14.4's sending waits.
	DueRetryMaxInterval time.Duration
	// How long a message stays due: §14.4's 5 days, past which its forward would be news to nobody.
	DueLifetime time.Duration
	// How long a message due that the mailbox does not hold stays so: 1 h, longer than a push takes. Its deposit stands
	// if the push never committed, and is noted again with it.
	DueAbsentTimeout time.Duration
	// The most failed tries of one component pass: 16, so an outage that fails them all costs a pass 16 reads.
	DueFailureMaxCount int
	// The most messages a mailbox forwards a UTC day: 500, more than a person's mail and few enough that a flood let in
	// by a filter's mistake does little to the network's name.
	DayMaxCount int
	// The part of the plan's internet messages a day that forwards may take: one in 2, the rest a person's own.
	DayShareDivisor int
	// How many forwards in a row the target's server refuses for good before forwarding pauses: 3, past one odd message.
	RefusedMaxCount int
	// The newest forwards the entry names, whose results the pause reads and whose keys count once: 16.
	RecentMaxCount int
}

// The one default.
func DefaultMailForwardSettings() *MailForwardSettings {
	return &MailForwardSettings{
		CodeDigitCount:      6,
		CodeLifetime:        time.Hour,
		CodeAttemptMaxCount: 5,
		DueRetryInterval:    time.Minute,
		DueRetryMaxInterval: 4 * time.Hour,
		DueLifetime:         5 * 24 * time.Hour,
		DueAbsentTimeout:    time.Hour,
		DueFailureMaxCount:  16,
		DayMaxCount:         500,
		DayShareDivisor:     2,
		RefusedMaxCount:     3,
		RecentMaxCount:      16,
	}
}

// Whether every value is in range: a code of 4 to 9 digits, which a uint32 holds, a retry within its bounds, and the
// refusals that pause among those the entry names.
func (self *MailForwardSettings) valid() bool {
	return self != nil && 4 <= self.CodeDigitCount && self.CodeDigitCount <= 9 && 0 < self.CodeLifetime && 0 < self.CodeAttemptMaxCount &&
		0 < self.DueRetryInterval && self.DueRetryInterval <= self.DueRetryMaxInterval && self.DueRetryMaxInterval < self.DueLifetime &&
		0 < self.DueAbsentTimeout && 0 < self.DueFailureMaxCount && 0 < self.DayMaxCount && 0 < self.DayShareDivisor &&
		0 < self.RefusedMaxCount && self.RefusedMaxCount <= self.RecentMaxCount
}

// The receiver's wakes for the closed apps of the devices paired with it (mail_remote_wake.go; QD-1684). Every value
// must be positive.
type MailRemoteWakeSettings struct {
	// The least time between two wakes of one paired device: 5 minutes. The first new mail after it wakes the device at
	// once, and new mail within it waits, folded into one wake at its end.
	Interval time.Duration
	// How long after a paired device's last remote mail call its mail view counts as open, so no wake goes to it: 60 s,
	// two of the view's polls every 30 s (§15.4). New mail that its next call does not cover wakes it once this has
	// passed.
	PollQuietInterval time.Duration
	// The most paired devices whose wakes and calls are kept: 64. Past it the device named longest ago is forgotten,
	// and with it any wake it was waiting for.
	DeviceMaxCount int
}

// The one default.
func DefaultMailRemoteWakeSettings() *MailRemoteWakeSettings {
	return &MailRemoteWakeSettings{
		Interval:          5 * time.Minute,
		PollQuietInterval: time.Minute,
		DeviceMaxCount:    64,
	}
}

// Whether every value is in range.
func (self *MailRemoteWakeSettings) valid() bool {
	return self != nil && 0 < self.Interval && 0 < self.PollQuietInterval && 0 < self.DeviceMaxCount
}
