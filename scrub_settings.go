// The redaction list's and the redactor's tunables (DESIGN-COMPUTE §37.5 to §37.8, §37.12; D-SCRUB-1 to D-SCRUB-5,
// D-SCRUB-10): how deep the redactor decodes, what the list keeps, what a card shows and where a fill may go. The
// redaction list (scrub_list.go) takes them at construction; SidecarIngestSettings.Scrub carries a Sidecar's.

package sidecar

import (
	"fmt"
	"time"
)

// The redaction list's and the live check's settings.
type ScrubSettings struct {
	// The daemon's environment at session start. Nil on hosts without an
	// environment. Only keyed fingerprints survive the read.
	Environment func() []string `json:"-"`
	// How many encodings deep the redactor decodes before it matches: 5, as §37.5's decodes row and gitleaks and
	// TruffleHog do. 0 decodes nothing, so only text as written is matched.
	DecodeDepth int
	// The shortest run of base64 or hex characters tried as an encoded form: 16, so a word or a short id is never
	// decoded. Non-positive takes 16.
	DecodeMinRunByteCount int
	// The most bytes every decoding of one text may produce together, as a multiple of the text's length: 8, a bound
	// on the work and memory one text costs; past it the rest is matched as written only. Non-positive decodes nothing.
	DecodeByteMultiple int
	// The share of printable characters a decoded form needs before the rules run over it: 0.85, so random bytes that
	// decode from an id are not scanned for words; a listed value is matched in every decoded form regardless.
	DecodePrintableFraction float64
	// Unfinished model text retained while a credential or encoded word may span deltas.
	// The default matches one whole daemon event, 4 MiB. A longer unfinished span
	// hides the rest of that text or reasoning block. Non-positive uses the default.
	StreamHoldByteCount int
	// How many of a vendor token's last characters its entry keeps, for the person's Settings alone: 4 (Q-SCRUB-6).
	LastCharacterCount int
	// The shortest vendor token whose last characters are kept: 20 (Q-SCRUB-6).
	LastCharacterMinByteCount int
	// The text a card shows on each side of a value, every match in it masked: 24 B (§37.7's card row).
	AskSurroundingByteCount int
	// `redact`'s sample: a string under this many bytes shows a sample of its matches first: 8 (Q-SCRUB-12).
	SampleUnderByteCount int
	// `redact`'s sample: a string found in more places than this shows one too: 100 (Q-SCRUB-12).
	SamplePlaceCount int
	// A string under this many bytes is matched only where it stands alone, between characters that are no letter or
	// digit: 4 (Q-SCRUB-12).
	StandaloneUnderByteCount int
	// The lines either side of a key pair's half the other half is sought in: 5 (§37.5's exact row).
	PairLineCount int
	// The shortest value of a secret-named variable matched exactly: 8 B, so an empty or a one-word value is never
	// matched everywhere it happens to appear (§37.5's exact row).
	ExactMinByteCount int
	// The names whose values the exact kind matches, by suffix, uppercase: _TOKEN, _KEY, _SECRET and _PASSWORD
	// (§37.5's exact row).
	ExactVariableSuffixes []string
	// Whether a new value is sealed as written until the person answers, as the owner chose (CO-75): false still, so a
	// new value is sealed as its marker and asked about, failing closed. The history rewrite that can take a value out
	// of what was sealed is built (§37.9, scrub_rewrite.go), and turning this on is a release's decision; the live check
	// sends a new value as written either way, as CO-75 has it (question scrub-redactor-live-check-keep-until-answered).
	KeepNewValuesUntilAnswered bool
	// The most detached local entries a history preview reads at once.
	HistoryPageCount int
	// How long a history preview reads the vault, its newest entries and then the bodies this device does not hold,
	// before it counts what it has: 10 s.
	HistorySyncTimeout time.Duration
	// The most versions of the list's entries one pass writes to the person's vault for their other devices: 256; the
	// next pass writes on (§37.6, scrub_share.go).
	ShareVersionCount int
	// How often the list and the key it is shared under are looked at with nothing new to say so, and the Team's record
	// for the flags on it (§37.21): 10 minutes.
	ShareInterval time.Duration
	// How soon a pass that could not read or write the vault or the key is tried again: 30 s.
	ShareRetryTimeout time.Duration
	// The most entries of the vault one erasure of the history rewrite takes: 64 (§37.9, scrub_rewrite.go).
	RewriteBatchCount int
	// The most of the vault's bodies the rewrite copies at once: 8.
	RewriteBodyCount int
	// How long the rewrite of a redaction is left to the device before this one in turn: 10 minutes, so a decision's own
	// device, or the first of the vault's admins, does it alone while it is there.
	RewriteTakeoverTimeout time.Duration
	// How far before the last finished scan of history the next one reads again: 1 hour, past any skew between the
	// clocks that stamped the two.
	RewriteScanOverlapTimeout time.Duration
	// How many bytes on each side of the cut between two pieces of a session part a rescan reads again, joined, for a value
	// that stands across it: 64 KiB, past any private key's block. Non-positive reads none (scrub_rescan_cut.go).
	RescanCutByteCount int
	// The most entries of a Team's record one notice names to one person: 256. The rest follow once some of these are
	// erased (§37.21, scrub_flag.go).
	TeamFlagEntryCount int
	// The most bytes of a notice: 48 KiB, within the 64 KiB one statement seals (AclApprovalDeliverySettings).
	TeamFlagByteCount int
	// How long a notice counts for its recipient: 30 days, so one from a device that is gone ends by itself.
	TeamFlagLifeTimeout time.Duration
	// How old a notice may be before its device sends it again, while it says anything: 14 days, well within its life.
	TeamFlagRenewTimeout time.Duration
	// The most entries the list keeps: 65,536, a bound on its file; a value met past it is asked about and redacted
	// at seal, failing closed, and never remembered.
	ListEntryCount int
	// The largest list file read whole: 32 MiB, past 65,536 entries' JSON.
	ListByteCount int64
	// The most runs one value's entry names as where it was seen again: 16, the newest kept.
	SeenAgainCount int
	// The hosts each kind's fill may go to (§37.8's service row), by rule id: a fill goes over https to one of these
	// hosts, or a subdomain of a host that starts with a dot.
	KindServiceHosts map[string][]string
	// The search and rewrite of an attached harness's own files (§37.13): nil takes DefaultScrubStoreSettings.
	Stores *ScrubStoreSettings
}

// The defaults, a new instance at each call.
func DefaultScrubSettings() *ScrubSettings {
	return &ScrubSettings{
		DecodeDepth:                5,
		DecodeMinRunByteCount:      16,
		DecodeByteMultiple:         8,
		DecodePrintableFraction:    0.85,
		StreamHoldByteCount:        4 * 1024 * 1024,
		LastCharacterCount:         4,
		LastCharacterMinByteCount:  20,
		AskSurroundingByteCount:    24,
		SampleUnderByteCount:       8,
		SamplePlaceCount:           100,
		StandaloneUnderByteCount:   4,
		PairLineCount:              5,
		ExactMinByteCount:          8,
		ExactVariableSuffixes:      []string{"_TOKEN", "_KEY", "_SECRET", "_PASSWORD"},
		KeepNewValuesUntilAnswered: false,
		HistoryPageCount:           64,
		HistorySyncTimeout:         10 * time.Second,
		ShareVersionCount:          256,
		ShareInterval:              10 * time.Minute,
		ShareRetryTimeout:          30 * time.Second,
		RewriteBatchCount:          64,
		RewriteBodyCount:           8,
		RewriteTakeoverTimeout:     10 * time.Minute,
		RewriteScanOverlapTimeout:  time.Hour,
		RescanCutByteCount:         64 * 1024,
		TeamFlagEntryCount:         256,
		TeamFlagByteCount:          48 * 1024,
		TeamFlagLifeTimeout:        30 * 24 * time.Hour,
		TeamFlagRenewTimeout:       14 * 24 * time.Hour,
		ListEntryCount:             65536,
		ListByteCount:              32 * 1024 * 1024,
		SeenAgainCount:             16,
		KindServiceHosts: map[string][]string{
			"github-pat":               {"api.github.com", "github.com", "uploads.github.com"},
			"github-fine-grained-pat":  {"api.github.com", "github.com", "uploads.github.com"},
			"github-oauth":             {"api.github.com", "github.com"},
			"github-app-token":         {"api.github.com", "github.com"},
			"gitlab-pat":               {"gitlab.com"},
			"gitlab-pat-routable":      {"gitlab.com"},
			"aws-access-token":         {".amazonaws.com"},
			"aws-secret-key":           {".amazonaws.com"},
			"slack-bot-token":          {"slack.com"},
			"slack-user-token":         {"slack.com"},
			"stripe-access-token":      {"api.stripe.com"},
			"openai-api-key":           {"api.openai.com"},
			"anthropic-api-key":        {"api.anthropic.com"},
			"npm-access-token":         {"registry.npmjs.org"},
			"huggingface-access-token": {"huggingface.co"},
			"digitalocean-pat":         {"api.digitalocean.com"},
			"linear-api-key":           {"api.linear.app"},
			"sendgrid-api-token":       {"api.sendgrid.com"},
		},
		Stores: DefaultScrubStoreSettings(),
	}
}

// The shortest run the decoders try, the default's where none is set.
func (self *ScrubSettings) decodeMinRun() int {
	if self.DecodeMinRunByteCount <= 0 {
		return DefaultScrubSettings().DecodeMinRunByteCount
	}
	return self.DecodeMinRunByteCount
}

// Lower a private decoder's minimum to include a known short value.
func (self *ScrubSettings) includeLength(length int) {
	self.DecodeMinRunByteCount = self.decodeMinRun()
	if length > 0 && length < self.DecodeMinRunByteCount {
		self.DecodeMinRunByteCount = min(self.DecodeMinRunByteCount, (length*8+5)/6)
	}
}

// Refuses settings the list cannot work with.
func (self *ScrubSettings) validate() error {
	if self == nil {
		return fmt.Errorf("%w: no scrub settings", errInvalidSettings)
	}
	if self.DecodeDepth < 0 || 16 < self.DecodeDepth {
		return fmt.Errorf("%w: DecodeDepth %d is outside 0 to 16", errInvalidSettings, self.DecodeDepth)
	}
	if self.DecodePrintableFraction < 0 || 1 < self.DecodePrintableFraction {
		return fmt.Errorf("%w: DecodePrintableFraction %v is outside 0 to 1", errInvalidSettings, self.DecodePrintableFraction)
	}
	if self.HistoryPageCount <= 0 {
		return fmt.Errorf("%w: a redaction history page needs room for an entry", errInvalidSettings)
	}
	if self.HistorySyncTimeout <= 0 {
		return fmt.Errorf("%w: a redaction history preview needs time to read the vault", errInvalidSettings)
	}
	if self.ShareVersionCount <= 0 || self.ShareInterval <= 0 || self.ShareRetryTimeout <= 0 {
		return fmt.Errorf("%w: sharing the list needs a version a pass and times to wait", errInvalidSettings)
	}
	if self.RewriteBatchCount <= 0 || self.RewriteBodyCount <= 0 || self.RewriteTakeoverTimeout <= 0 || self.RewriteScanOverlapTimeout < 0 {
		return fmt.Errorf("%w: a history rewrite needs an entry a batch and a time to wait", errInvalidSettings)
	}
	if self.TeamFlagEntryCount <= 0 || self.TeamFlagByteCount <= 0 || self.TeamFlagRenewTimeout <= 0 || self.TeamFlagLifeTimeout <= self.TeamFlagRenewTimeout {
		return fmt.Errorf("%w: a Team notice needs an entry, and to be sent again before it ends", errInvalidSettings)
	}
	if self.ListEntryCount <= 0 || self.ListByteCount <= 0 {
		return fmt.Errorf("%w: the list needs room for an entry", errInvalidSettings)
	}
	if self.Stores != nil {
		return self.Stores.validate()
	}
	return nil
}
