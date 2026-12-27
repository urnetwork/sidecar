//go:build !sidecar_http

// SmtpSender's tunables and the limits assembly holds a message to (§14.4, §14.5, D-SMTP-18, QD-702),
// which SidecarConnectSettings carries beside the prover, since only connect legs send. The issued
// headers' widths are identifiers of their formats and stay constants beside them (DESIGN-DETAILS
// 3.7). Every number here must be positive, as settings.go's header says.
//
// Off the sidecar_http leg, whose Worker sends no mail (§18.10).

package sidecar

import (
	"fmt"
	"reflect"
	"time"
)

// What one host's sender may do and how long it waits.
type SmtpSenderSettings struct {
	// The first retry of a held or failed send: 30 min after it, the interval doubling from there
	// (plan-SMTP-small-readings#9).
	RetryFirstTimeout time.Duration
	// The longest interval between retries, which the doubling stops at: 4 h.
	RetryMaxTimeout time.Duration
	// How long after its creation a message is retried before a DSN gives it up: 5 days. HALTED,
	// QUOTA and TRY_LATER honor retry_after_ms and still end here.
	RetryGiveUpTimeout time.Duration
	// The first retry of a send whose connection was lost, which says nothing of the receiving server: 15 s. A phone's
	// app is put away and a page is hidden in the middle of a send (owner decision 1214), and the mail goes on once the
	// person is back. Four times as long after each loss before the edge answered, to LostRetryMaxTimeout. A loss after
	// it answered may have cost a unit, so that one is retried soon once and then by the schedule.
	LostRetryTimeout time.Duration
	// The longest of those waits: 5 min.
	LostRetryMaxTimeout time.Duration
	// The connection units one message's retries that reach MAIL may spend in a UTC day, past which
	// the message waits for the next UTC day: 2 (plan-SMTP-small-readings#9).
	RetryUnitsPerMessagePerDay int
	// Sends proving at once on this host: 1, since a part's proving does not fit an 8 GB host twice
	// (plan-SMTP-small-readings#19). Proving sits outside MemoryBudgetByteCount.
	ProverConcurrency int
	// How long each MX host's best TLS level for each recipient domain, and each host's post-TLS mode,
	// stay pinned: 90 days (§14.4, §14.5, owner decision 438). Nothing is sent to a domain through a
	// host below its pin there while it holds.
	PinTimeout time.Duration
	// How many pins, counted by (recipient domain, MX host) pair, how many MX hosts' modes, and how many
	// recipient domains' last sessions the pin store keeps: 4,096 each, the one closest to lapsing
	// leaving first past it, so the sealed file stays small enough to rewrite on every send.
	PinMaxCount int
	// How many recipient domains' TL4 allowances the store keeps: 4,096. Past it a new domain's
	// allowance is refused until one ends, rather than another's dropped, since each is a person's
	// consent (§14.4, QD-729).
	TlsAllowanceMaxCount int
	// How long one of TL2's or TL3's DoH lookups, the _mta-sts TXT or the recipient domain's MX, may
	// take before that level counts as unavailable for the send: 15 s, well inside the 5 minutes an MX
	// waits for the ClientHello after STARTTLS's 220.
	TlsLookupTimeout time.Duration
	// How long the HTTPS fetch of an MTA-STS policy may take: 1 min, RFC 8461 §3.3's suggestion.
	MtaStsFetchTimeout time.Duration
	// The largest MTA-STS policy body taken: 64 KiB, RFC 8461 §3.3's suggestion.
	MtaStsPolicyMaxByteCount int
	// How long after a failed fetch for one policy id the next fetch waits: 5 min, RFC 8461 §3.3's
	// floor, so a broken policy host is not asked again on every send.
	MtaStsFetchRetryTimeout time.Duration
	// How many recipient domains' MTA-STS policies stay cached: 4,096, the one closest to its max_age
	// leaving first past it.
	MtaStsPolicyMaxCount int
	// How often a prover host rewrites or/ while a send it took runs: 5 min, so another host can see
	// it is alive (plan-SMTP-small-readings#10).
	OutboxProgressInterval time.Duration
	// How long an entry's or/ goes unchanged before the next host takes the send over: 10 min. A crash
	// can still send twice, which §22.7 allows.
	OutboxTakeoverTimeout time.Duration
	// How long a DKIM selector signs before one POST /smtp/dkim-keys publishes its successor and
	// retires it: 90 days (§14.6).
	DkimRotateTimeout time.Duration
	// How long a retired selector's private key stays in the keychain: 7 days, as long as the server
	// keeps the selector in DNS (§14.6), so a send that pinned it before a rotation still signs and
	// still verifies. A pinned selector outlives this until its send releases it. A Team custom domain,
	// whose rotation waits on its answer, rotates this long before DkimRotateTimeout (QD-1130), so it
	// must be shorter.
	DkimRetiredKeepTimeout time.Duration
	// How many retired selectors the post of a lost one retires again beside it, newest first: 31, so the call names 32
	// selectors, the most POST /smtp/dkim-keys takes. More go in calls of their own before it.
	DkimRepostRetireMaxCount int
	// How many selectors one call retires: 32, the most POST /smtp/dkim-keys takes. More go in further calls.
	DkimRetireMaxCount int
	// How long the device's own DoH lookup of a Team custom domain's new selector,
	// <sel>._domainkey.<domain>, may take before it counts as no answer: 15 s, as TL2's and TL3's
	// lookups take (QD-1130).
	DkimAnswerLookupTimeout time.Duration
	// How long after a lookup that did not find a custom domain's new selector the next one may run:
	// 10 min, so the sends meanwhile, signing under the selector it replaces or held as deferred, cost
	// no lookup each, and a resolver's negative answer (RFC 2308) has time to lapse (QD-1130).
	DkimAnswerRetryInterval time.Duration
	// How long a send is held whose selector URnetwork's own name servers do not serve yet, before it asks them again:
	// 5 s, the time a dns edge takes to load a published row, so a burner's first reply waits for the outbox's next pass
	// and not for RetryFirstTimeout.
	DkimServeRetryTimeout time.Duration
	// How long a send is held that way before it waits on the retry schedule, and how long a selector its sends posted
	// is not posted again while no name server serves it: 5 min, many times what a dns edge takes, so name servers that
	// never load the row cost no post and no try each outbox pass.
	DkimServeHoldTimeout time.Duration
	// How long a DKIM signature stays valid: x= is t= plus 7 days (§14.6), and a report about the
	// message joins on the fixed signature only while it holds.
	DkimExpireTimeout time.Duration
	// The octets the header block's head may fill, each line's CRLF included: X-UR-Ref, Feedback-ID,
	// From, Message-ID and, on a BULK message, List-Unsubscribe-Post, then the fixed signature's first
	// line, which carries its d= and s=. 720, under the 831 octets the shortest first record holds (an
	// AES-128-GCM msg shape's head under TLS 1.3), so the prover's cut by length alone leaves them all in
	// the header block's first record, where Z5 requires them (DESIGN-DETAILS 3.2.3, 3.2.4, 3.2.6).
	// Assembly refuses a message past it before the preamble: a long From display name, or a long
	// header-from domain, which From and the fixed signature's d= both carry. At the default, with a
	// Message-ID domain of up to 40 octets, a domain of up to 154 octets can still send BULK and one
	// of up to 180 any other mail, each with a one-octet local part and no display name.
	HeaderHeadMaxByteCount int
	// The longest header block assembly makes, its final CRLF CRLF and every issued value and signature
	// included: 16 KiB, the most the prover cuts into header records, as smtpproof's
	// ProofSettings.HeaderBlockMaxByteCount has it (DESIGN-DETAILS 3.2.8). Assembly refuses a message
	// past it before the preamble.
	HeaderBlockMaxByteCount int
	// How long a send the edge answered KEYS for, with no older ready key set to try, is held before it is
	// tried again: 6 h, leaving its outbox entry for a host whose proofs the edge accepts (DESIGN-DETAILS
	// 3.2.7, 3.5).
	KeysRetryTimeout time.Duration
	// How long a send is held whose preamble OK named an envelope other than its MAIL FROM's (QD-1154) before it
	// reads the strict domains again and is tried: 60 s, smtpedge's gate facts refresh, by which the edge holds the
	// set GET /mail/status names.
	EnvelopeRetryTimeout time.Duration
	// How often a prover host measures itself again with its key set unchanged: 7 days. It also measures
	// when a family becomes ready and when the key set changes (DESIGN-DETAILS 3.7's SMTP-M9-09).
	ProverMeasureInterval time.Duration
	// Whether a prover host measures itself only once a mail of its own waits for it, not at the first idle moment: ur.io's
	// page, whose prover is a program that it loads for that (owner decision 1340).
	ProverMeasureOnSend bool
	// The envelope group's most commands on the one retry after the MX's replies overflowed every shape:
	// 1, each command proven alone, and kept for the MX host beside its mode (DESIGN-DETAILS 3.2.4, 3.5).
	EnvelopeRetryGroupCount int
	// How long the sender waits for the edge's answer to a part, or to the SHTS, once its last octet has gone: 4 min,
	// under the 5 min an MX waits for the next command (RFC 5321 §4.5.3.2.7). A part verifies in a few seconds and
	// can wait its turn behind other sends' at a busy edge.
	ProofAnswerTimeout time.Duration
	// The most octets of the MX's records the sender's stream keeps ahead of the prover: 1 MiB. An edge relays at
	// most 256 KiB of them before a part has to cover them, so more is an edge outside the protocol.
	ProofStreamMaxByteCount int
	// How long the sender waits for SmtpPreambleResult once its preamble is written: 10 min, past the
	// edge's own MX resolution, dial and pre-TLS dialog, each of whose replies an MX may take 5 min over
	// (RFC 5321 §4.5.3.2). The stream is reset past it, and the send held for its next retry.
	PreambleResultTimeout time.Duration
	// How many more streams a send opens at once after one that ended before its preamble's answer,
	// as an edge crash ends it: 1, the §9 backup ticket (§14.9's failure row). One that ends later holds
	// the send for its next retry, since the MX may have seen MAIL.
	EdgeResetRetryCount int
	// How long the sender may spend handing off its self-report (§14.4's step 5), or recording
	// a domain's result when cancellation interrupted its mailbox write: 15 s per operation.
	OutcomeSendTimeout time.Duration
	// How often a prover host lists the member's o/ when nothing wakes it sooner: 1 min, under the 10 min
	// another host waits before taking over an entry (D-SMTP-18).
	OutboxPollInterval time.Duration
	// How often a prover host runs its idle work, the key checks and measures, when no send's end wakes it
	// sooner: 1 min (DESIGN-DETAILS 3.7's SMTP-M9-09).
	ProverIdleInterval time.Duration
	// How long a SmtpStatus of HALTED or QUOTA that names no retry_after_ms holds the queue: 24 h, a halt's
	// length (§14.8). One that names it holds that long.
	StatusHoldTimeout time.Duration
}

// A fresh value each call, sharing nothing mutable with any other (connect/CODESTYLE.md:151).
func DefaultSmtpSenderSettings() *SmtpSenderSettings {
	return &SmtpSenderSettings{
		RetryFirstTimeout:          30 * time.Minute,
		RetryMaxTimeout:            4 * time.Hour,
		RetryGiveUpTimeout:         5 * 24 * time.Hour,
		LostRetryTimeout:           15 * time.Second,
		LostRetryMaxTimeout:        5 * time.Minute,
		RetryUnitsPerMessagePerDay: 2,
		ProverConcurrency:          1,
		PinTimeout:                 90 * 24 * time.Hour,
		PinMaxCount:                4096,
		TlsAllowanceMaxCount:       4096,
		TlsLookupTimeout:           15 * time.Second,
		MtaStsFetchTimeout:         time.Minute,
		MtaStsPolicyMaxByteCount:   64 * 1024,
		MtaStsFetchRetryTimeout:    5 * time.Minute,
		MtaStsPolicyMaxCount:       4096,
		OutboxProgressInterval:     5 * time.Minute,
		OutboxTakeoverTimeout:      10 * time.Minute,
		DkimRotateTimeout:          90 * 24 * time.Hour,
		DkimRetiredKeepTimeout:     7 * 24 * time.Hour,
		DkimRepostRetireMaxCount:   31,
		DkimRetireMaxCount:         32,
		DkimAnswerLookupTimeout:    15 * time.Second,
		DkimAnswerRetryInterval:    10 * time.Minute,
		DkimServeRetryTimeout:      5 * time.Second,
		DkimServeHoldTimeout:       5 * time.Minute,
		DkimExpireTimeout:          7 * 24 * time.Hour,
		HeaderHeadMaxByteCount:     720,
		HeaderBlockMaxByteCount:    16 * 1024,
		KeysRetryTimeout:           6 * time.Hour,
		EnvelopeRetryTimeout:       60 * time.Second,
		ProverMeasureInterval:      7 * 24 * time.Hour,
		EnvelopeRetryGroupCount:    1,
		ProofAnswerTimeout:         4 * time.Minute,
		ProofStreamMaxByteCount:    1024 * 1024,
		PreambleResultTimeout:      10 * time.Minute,
		EdgeResetRetryCount:        1,
		OutcomeSendTimeout:         15 * time.Second,
		OutboxPollInterval:         time.Minute,
		ProverIdleInterval:         time.Minute,
		StatusHoldTimeout:          24 * time.Hour,
	}
}

// What validateLeg holds a sender's settings to: present, every number positive, the schedules in
// their order, so a retry never waits past giving up, a live host is never taken over and a custom
// domain's early rotation starts after its selector began to sign, and the header block's head inside
// the block.
func (self *SmtpSenderSettings) validate() error {
	if self == nil {
		return fmt.Errorf("%w: Connect.SmtpSender is nil", errInvalidSettings)
	}
	if err := checkSettingsNumbers("Connect.SmtpSender", reflect.ValueOf(self).Elem(), false); err != nil {
		return err
	}
	if self.RetryMaxTimeout < self.RetryFirstTimeout || self.RetryGiveUpTimeout < self.RetryMaxTimeout {
		return fmt.Errorf("%w: Connect.SmtpSender's retry timeouts are out of order", errInvalidSettings)
	}
	if self.LostRetryMaxTimeout < self.LostRetryTimeout {
		return fmt.Errorf("%w: Connect.SmtpSender's retry timeouts after a lost connection are out of order", errInvalidSettings)
	}
	if self.OutboxTakeoverTimeout <= self.OutboxProgressInterval {
		return fmt.Errorf("%w: Connect.SmtpSender takes a send over before its host could show progress", errInvalidSettings)
	}
	if self.DkimRotateTimeout <= self.DkimRetiredKeepTimeout {
		return fmt.Errorf("%w: Connect.SmtpSender rotates a custom domain's selector before it signs", errInvalidSettings)
	}
	if self.HeaderBlockMaxByteCount < self.HeaderHeadMaxByteCount {
		return fmt.Errorf("%w: Connect.SmtpSender's header head passes its header block", errInvalidSettings)
	}
	return nil
}
