//go:build !ios_extension

// The owner's device chooses each card from its local mailbox. No sender,
// subject, preference or count is sent to a scoring service (§15.9.2).
package sidecar

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// A sender summary as the person saw it, without a request target.
type MailBlockCard struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Verified    bool     `json:"verified"`
	Messages    int32    `json:"messages"`
	Opened      int32    `json:"opened"`
	Subjects    []string `json:"subjects"`
	Reasons     []string `json:"reasons"`
	Unsubscribe string   `json:"unsubscribe"`
	Why         string   `json:"why"`
	Decision    string   `json:"decision"`
}

// Up to twelve cards in display order and the number still outside this batch.
type MailBlockBatch struct {
	// Identifies the exact ordered draft revisions shown at confirmation.
	Review  string           `json:"review,omitempty"`
	Cards   []*MailBlockCard `json:"cards"`
	Left    int32            `json:"left"`
	Resumed bool             `json:"resumed"`
	Done    bool             `json:"done"`
}

// A completed choice and the state of its optional background request.
type MailBlockEntry struct {
	Card  *MailBlockCard `json:"card"`
	State string         `json:"state"`
	Time  int64          `json:"time"`
	// The local reason for an unsuccessful request. No URL or response body.
	Failure string `json:"failure,omitempty"`
	// Set only for the website alternative that the person must open themselves.
	UnsubscribeUrl string `json:"unsubscribe_url,omitempty"`
	SubscribeUrl   string `json:"subscribe_url"`
	// The person's rule that decided, empty where they did, and whether they keep the list from the rule.
	RuleId string `json:"rule_id,omitempty"`
	Kept   bool   `json:"kept,omitempty"`
}

// Completed choices, newest first, and the current number of active blocks.
type MailBlockHistory struct {
	Entries []*MailBlockEntry `json:"entries"`
	Count   int32             `json:"count"`
}

// A local observation from one message, retained only while building the cards.
type mailBlockMessage struct {
	ref         string
	received    time.Time
	address     string
	name        string
	list        string
	subject     string
	unsubscribe string
	subscribe   string
	why         string
	target      string
	inbox       string
	read        bool
	spam        bool
	bulk        bool
	dmarc       bool
	verified    bool
	protected   bool
	needed      bool // its sender checks passed, and its words or its code say that the person needs it
	excluded    bool
	direct      bool // B26 only, outside the batch folders or time window
}

// Messages grouped by a single normalized sender identity.
type mailBlockCandidate struct {
	fromMessage bool
	card        MailBlockCard
	sender      mailBlockSender
	messages    []*mailBlockMessage
}

// The stable handle the SDK returns with a person's decision.
func (self mailBlockSender) key() string { return self.Kind + ":" + self.Value }

// Gmail addresses identify individual senders, never one organization.
const mailBlockGmailDomain = "gmail.com"

// Whether unrelated people share this well-known mailbox domain.
func mailBlockPublicInbox(domain string) bool {
	switch domain {
	case mailBlockGmailDomain, "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
		"icloud.com", "me.com", "mac.com", "yahoo.com", "yahoo.co.uk", "aol.com", "proton.me",
		"protonmail.com", "pm.me", "fastmail.com", "mail.com", "gmx.com", "gmx.de", "yandex.com", "hey.com":
		return true
	}
	return false
}

// The hard exclusions precede the list/spam filter. A receipt, even one
// without a list header, protects every message from its address and keeps
// the organization from becoming the target of a domain block. Each phrase tells of something that happened to the person:
// one that asks for money, "payment due", is as much a swindler's, whose card must show. Anybody can write the words, so
// they count only in mail whose sender checks passed (mailBlockRead).
func mailBlockSensitive(subject, snippet string) bool {
	text := strings.ToLower(subject + " " + snippet)
	for _, word := range []string{
		"receipt", "order confirmation", "order confirmed", "your order", "order #", "order no.",
		"invoice", "billing", "your bill", "bill is ready", "payment confirmation", "statement",
		"delivery", "shipped", "your parcel", "your package", "tracking number",
		"security alert", "sign-in", "new sign in", "new login", "verification code", "password reset", "password was changed",
	} {
		if strings.Contains(text, word) {
			return true
		}
	}
	return false
}

// The eligible senders in decreasing order of unread volume, newest first on ties.
func mailBlockCandidates(settings *MailBlockSettings, now time.Time, messages []*mailBlockMessage, covered map[string]bool, own map[string]bool, only string) []*mailBlockCandidate {
	cutoff := now.AddDate(0, 0, -settings.ScanDays)
	protected := map[string]bool{}
	needed := map[string]bool{}
	protectedLists := map[string]bool{}
	restricted := map[string]bool{}
	spammers := map[string]map[string]bool{}
	var eligible []*mailBlockMessage
	for _, message := range messages {
		if message.excluded || message.received.After(now) {
			continue
		}
		if message.direct {
			if only == "" || only != message.ref {
				continue
			}
		} else if message.received.Before(cutoff) {
			continue
		}
		address, domain := mailBlockAddress(message.address)
		if address == "" {
			continue
		}
		organization, ok := mailRegistrableDomain(domain)
		if own[domain] || own[organization] {
			continue
		}
		if message.protected || message.needed {
			if message.protected {
				protected[address] = true
			} else {
				needed[address] = true
			}
			if message.list != "" {
				protectedLists[message.list] = true
			}
			restricted[organization] = true
		}
		eligible = append(eligible, message)
		if ok && message.dmarc && message.spam && message.list == "" && !mailBlockPublicInbox(organization) {
			if spammers[organization] == nil {
				spammers[organization] = map[string]bool{}
			}
			spammers[organization][address] = true
		}
	}
	byKey := map[string]*mailBlockCandidate{}
	var selected string
	for _, message := range eligible {
		address, domain := mailBlockAddress(message.address)
		organization, _ := mailRegistrableDomain(domain)
		sender := mailBlockSender{Kind: "address", Value: address}
		switch {
		case message.list != "":
			sender = mailBlockSender{Kind: "list", Value: message.list}
		case message.spam && message.dmarc && len(spammers[organization]) >= settings.DomainSenderMinCount && !restricted[organization]:
			sender = mailBlockSender{Kind: "domain", Value: organization}
		}
		key := sender.key()
		// A block refuses its key whoever writes under it, so a needed sender's own address and list make no card, a
		// forger's mail under them included. Under a list of its own the forger is offered.
		spared := protected[address] || protectedLists[message.list] || needed[address] && (message.list == "" || message.dmarc)
		if only == "" && (covered[key] || spared) {
			continue
		}
		if message.ref == only && only != "" {
			selected = key
		}
		candidate := byKey[key]
		if candidate == nil {
			candidate = &mailBlockCandidate{sender: sender}
			byKey[key] = candidate
		}
		candidate.messages = append(candidate.messages, message)
	}
	var results []*mailBlockCandidate
	for key, candidate := range byKey {
		if only != "" && key != selected {
			continue
		}
		candidate.render(settings)
		if only == "" && (len(candidate.messages) < settings.MessageMinCount || candidate.card.Kind == "person" || candidate.card.Kind == "other") {
			continue
		}
		results = append(results, candidate)
	}
	slices.SortFunc(results, func(a, b *mailBlockCandidate) int {
		// Messages times the unread share is the unread count.
		if score := cmp.Compare(b.card.Messages-b.card.Opened, a.card.Messages-a.card.Opened); score != 0 {
			return score
		}
		if recent := b.messages[0].received.Compare(a.messages[0].received); recent != 0 {
			return recent
		}
		return cmp.Compare(a.card.Key, b.card.Key)
	})
	return results
}

// Fills the visible card from its newest delivery and the group's history.
func (self *mailBlockCandidate) render(settings *MailBlockSettings) {
	slices.SortFunc(self.messages, func(a, b *mailBlockMessage) int {
		if order := b.received.Compare(a.received); order != 0 {
			return order
		}
		return cmp.Compare(a.ref, b.ref)
	})
	latest := self.messages[0]
	card := MailBlockCard{Key: self.sender.key(), Name: latest.name, Kind: "person", Messages: int32(len(self.messages)), Verified: latest.verified, Unsubscribe: "none", Why: "not_a_list"}
	if card.Name == "" || self.sender.Kind == "domain" {
		card.Name = self.sender.Value
	}
	list, spam := false, false
	for index, message := range self.messages {
		if index < settings.SubjectMaxCount {
			card.Subjects = append(card.Subjects, message.subject)
		}
		if message.read {
			card.Opened++
		}
		list = list || message.list != "" || message.unsubscribe != ""
		spam = spam || message.spam
	}
	switch {
	case spam:
		card.Kind = "spam"
		card.Why = "spam"
		card.Reasons = []string{"in_spam"}
	case list:
		card.Kind = "list"
		card.Reasons = []string{"mailing_list"}
		switch {
		case int(card.Messages) < settings.MessageMinCount:
			card.Why = "too_few_messages"
		case !latest.verified || !latest.dmarc:
			card.Why = "sender_authentication"
		case latest.unsubscribe != "post" && latest.unsubscribe != "mailto":
			card.Why = latest.why
			if card.Why == "" {
				card.Why = "no_unsubscribe"
			}
		default:
			card.Unsubscribe = latest.unsubscribe
			card.Why = ""
		}
	case latest.bulk:
		card.Kind = "other"
		card.Reasons = []string{"bulk_mail"}
	default:
		card.Reasons = []string{"personal_address"}
	}
	switch {
	case !latest.dmarc:
		card.Reasons = append(card.Reasons, "sender_checks")
	case card.Opened == 0:
		card.Reasons = append(card.Reasons, "never_opened")
	default:
		card.Reasons = append(card.Reasons, "opened_count")
	}
	self.card = card
}
