// FakeSlack: a workspace's incoming webhook, which the operator's monitor posts its alerts to (server/monitor's
// SlackAlertNotifier; INTEGRATION.md 10.8 item 15). It listens on loopback over plain HTTP, the one place the notifier
// takes a URL that is not https, and answers as Slack documents its webhooks: "ok" for a message, and for anything
// else a status and one word, invalid_payload, no_text, no_service, channel_is_archived, or 429 with Retry-After.
//
// Messages holds what the channel would show, once per post it took. A refusal, an outage or a lost answer is the
// party's fault (Party), which counts where it acted, so a test tells an alert that was posted twice from one that was
// retried. CheckNone answers which message holds a string none may, such as a network's id.
//
// Safe for concurrent use.

package sidecartest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// A message holds what no message may.
var ErrFakeSlackLeak = errors.New("fake slack: a message holds a value it must not")

type FakeSlackSettings struct {
	// The webhook's path, whose last part is the secret Slack mints: synthetic.
	Path string
	// The longest text a message may have before Slack truncates it: 40,000 characters.
	TextMaxLength int
	Party         *OutsidePartySettings
}

func DefaultFakeSlackSettings() *FakeSlackSettings {
	return &FakeSlackSettings{
		Path:          "/services/T00FIXTURE/B00FIXTURE/fixture-webhook-secret",
		TextMaxLength: 40000,
		Party:         DefaultOutsidePartySettings(),
	}
}

// One message in the channel.
type FakeSlackMessage struct {
	Text string
	Time time.Time
	// The post's call at the party.
	CallIndex int
}

type FakeSlack struct {
	settings *FakeSlackSettings
	clock    Clock
	party    *OutsideParty

	stateLock  sync.Mutex
	messages   []*FakeSlackMessage
	isRevoked  bool
	isArchived bool
}

// The workspace, taking posts at once and until Close. A nil clock is real time and a nil settings the default.
func NewFakeSlack(clock Clock, settings *FakeSlackSettings) (*FakeSlack, error) {
	if settings == nil {
		settings = DefaultFakeSlackSettings()
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	self := &FakeSlack{settings: settings, clock: clock}
	party, err := NewOutsideParty("fake slack", clock, http.HandlerFunc(self.serveHttp), settings.Party)
	if err != nil {
		return nil, err
	}
	self.party = party
	return self, nil
}

func (self *FakeSlack) Party() *OutsideParty {
	return self.party
}

// What the operator configures the monitor with: a loopback address, which the notifier allows over plain HTTP.
func (self *FakeSlack) WebhookUrl() string {
	return "http://" + self.party.PlainAddress() + self.settings.Path
}

func (self *FakeSlack) Close() {
	self.party.Close()
}

// The webhook as its admin revoked it, answering no_service, or in place again.
func (self *FakeSlack) SetRevoked(isRevoked bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isRevoked = isRevoked
}

// The channel archived, answering channel_is_archived, or back.
func (self *FakeSlack) SetArchived(isArchived bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isArchived = isArchived
}

// Answers the next count posts 429, asking to wait retryAfter.
func (self *FakeSlack) RateLimit(count int, retryAfter time.Duration) *OutsidePartyFault {
	return self.party.AddFault(OutsidePartyFaultArgs{
		Kind:       OutsidePartyFaultRefuse,
		Count:      count,
		Status:     http.StatusTooManyRequests,
		RetryAfter: retryAfter,
		Body:       "rate_limited",
	})
}

// The channel's messages, in order.
func (self *FakeSlack) Messages() []*FakeSlackMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.messages)
}

// The messages whose text holds every one of parts.
func (self *FakeSlack) Matching(parts ...string) []*FakeSlackMessage {
	return slices.DeleteFunc(self.Messages(), func(message *FakeSlackMessage) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return !strings.Contains(message.Text, part) })
	})
}

// Waits until a message holds every one of parts, and answers the first.
func (self *FakeSlack) AwaitMessage(ctx context.Context, parts ...string) (*FakeSlackMessage, error) {
	if err := self.party.Await(ctx, func() bool { return 0 < len(self.Matching(parts...)) }); err != nil {
		texts := []string{}
		for _, message := range self.Messages() {
			texts = append(texts, message.Text)
		}
		return nil, fmt.Errorf("no message holds %q among %q: %w", parts, texts, err)
	}
	return self.Matching(parts...)[0], nil
}

// nil when no message holds any of values, "" aside: ids, addresses, amounts of one account.
func (self *FakeSlack) CheckNone(values ...string) error {
	for i, message := range self.Messages() {
		for j, value := range values {
			// which value, never the value: an error is printed where a message is not
			if value != "" && strings.Contains(message.Text, value) {
				return fmt.Errorf("%w: message %d, value %d", ErrFakeSlackLeak, i+1, j+1)
			}
		}
	}
	return nil
}

func (self *FakeSlack) serveHttp(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, word string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		io.WriteString(w, word)
	}
	if r.Method != http.MethodPost {
		outsidePartyUnscripted(w, "an incoming webhook takes POST alone")
		return
	}
	isRevoked, isArchived := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.isRevoked, self.isArchived
	}()
	if r.URL.Path != self.settings.Path || isRevoked {
		refuse(http.StatusNotFound, "no_service")
		return
	}
	if isArchived {
		refuse(http.StatusGone, "channel_is_archived")
		return
	}
	payload := struct {
		Text   string            `json:"text"`
		Blocks []json.RawMessage `json:"blocks"`
	}{}
	body, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(body, &payload) != nil {
		refuse(http.StatusBadRequest, "invalid_payload")
		return
	}
	if payload.Text == "" && len(payload.Blocks) == 0 {
		refuse(http.StatusBadRequest, "no_text")
		return
	}
	text := []rune(payload.Text)
	if self.settings.TextMaxLength < len(text) {
		text = text[:self.settings.TextMaxLength]
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.messages = append(self.messages, &FakeSlackMessage{Text: string(text), Time: self.clock.Now(), CallIndex: outsidePartyCallIndex(r.Context())})
	}()
	refuse(http.StatusOK, "ok")
}
