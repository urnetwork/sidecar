// AuditWebhookSink: a company's receiver of URnetwork's audit webhooks (DESIGN §7.11, §7.6; INTEGRATION.md 10.8 item
// 5), on an OutsideParty at a .example host. It checks a delivery as the published format says a receiver must, with
// its own code and none of the server's: the webhook it names, HMAC-SHA256 of "t.body" under that webhook's key, and
// t within the freshness window of the receiver's clock. What verifies is answered 204 and goes to the sink's SiemSink,
// which checks the events themselves; anything else is answered 401 and kept with the reason, so a test counts the
// forgeries a sink refused beside the deliveries it took.
//
// A day's outage, a 500, a lost answer or a hold are the party's faults (Party). A webhook at a lookalike host is an
// AuditWebhookSink nobody registered: Party().CheckUntouched says nothing ever reached it.
//
// Safe for concurrent use.

package sidecartest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var (
	// A delivery names a webhook the sink was not given a key for.
	ErrAuditWebhookUnknown = errors.New("audit webhook sink: no such webhook")
	// A delivery's signature is missing, malformed, or not this body's under the webhook's key.
	ErrAuditWebhookSignature = errors.New("audit webhook sink: the signature does not verify")
	// A signature made too long ago, or in the receiver's future: a replay of an old delivery.
	ErrAuditWebhookStale = errors.New("audit webhook sink: the signature is outside the freshness window")
	// A signed body that is not a delivery, or one that names another webhook than its header.
	ErrAuditWebhookBody = errors.New("audit webhook sink: the body is not this webhook's delivery")
)

// The headers of a delivery, and the type of its body.
const (
	auditWebhookSignatureHeader = "Urnetwork-Signature"
	auditWebhookIdHeader        = "Urnetwork-Webhook-Id"
	auditWebhookContentType     = "application/json"
)

type AuditWebhookSinkSettings struct {
	// Where it receives. Its host joins the party's TLS hosts.
	Host string
	Path string
	// The front it is served on.
	Party *OutsidePartySettings
	// How far a signature's time may sit from the receiver's clock, either way.
	FreshnessWindow time.Duration
}

func DefaultAuditWebhookSinkSettings() *AuditWebhookSinkSettings {
	return &AuditWebhookSinkSettings{
		Host:            "siem.company.example",
		Path:            "/urnetwork/audit",
		Party:           DefaultOutsidePartySettings(),
		FreshnessWindow: 5 * time.Minute,
	}
}

// One delivery the sink was sent.
type AuditWebhookDelivery struct {
	// The party's call.
	CallIndex int
	Time      time.Time
	WebhookId string
	NetworkId string
	Events    []*SiemAuditEvent
	// The body as signed, which a retry must repeat byte for byte.
	Body []byte
	// nil for a delivery taken; why it was refused otherwise.
	Err error
}

type AuditWebhookSink struct {
	settings *AuditWebhookSinkSettings
	clock    Clock
	siem     *SiemSink
	party    *OutsideParty

	stateLock   sync.Mutex
	webhookKeys map[string][]byte
	deliveries  []*AuditWebhookDelivery
}

// The sink, receiving at once and until Close. siem takes what verifies, nil for a sink of its own; a nil clock is
// real time and a nil settings the default.
func NewAuditWebhookSink(clock Clock, siem *SiemSink, settings *AuditWebhookSinkSettings) (*AuditWebhookSink, error) {
	if settings == nil {
		settings = DefaultAuditWebhookSinkSettings()
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	if siem == nil {
		siem = NewSiemSink()
	}
	self := &AuditWebhookSink{settings: settings, clock: clock, siem: siem, webhookKeys: map[string][]byte{}}
	partySettings := *settings.Party
	partySettings.Hosts = append(slices.Clone(settings.Party.Hosts), settings.Host)
	party, err := NewOutsideParty("audit webhook sink", clock, http.HandlerFunc(self.serveHttp), &partySettings)
	if err != nil {
		return nil, err
	}
	self.party = party
	return self, nil
}

func (self *AuditWebhookSink) Party() *OutsideParty {
	return self.party
}

// Where the verified events go.
func (self *AuditWebhookSink) Siem() *SiemSink {
	return self.siem
}

// The URL a team's admin gives URnetwork.
func (self *AuditWebhookSink) Url() string {
	return "https://" + self.settings.Host + self.settings.Path
}

func (self *AuditWebhookSink) Close() {
	self.party.Close()
}

// Takes deliveries of webhookId signed under key, as the admin copies them from the console. A second call for an id
// replaces its key.
func (self *AuditWebhookSink) AddWebhook(webhookId string, key []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.webhookKeys[webhookId] = slices.Clone(key)
}

// Every delivery the sink judged, taken and refused, in order. One a fault turned away is in the party's calls alone.
func (self *AuditWebhookSink) Deliveries() []*AuditWebhookDelivery {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.deliveries)
}

// nil when every delivery the sink judged was taken; otherwise why each other one was not.
func (self *AuditWebhookSink) Check() error {
	errs := []error{self.party.Check()}
	for _, delivery := range self.Deliveries() {
		if delivery.Err != nil {
			errs = append(errs, fmt.Errorf("delivery at call %d: %w", delivery.CallIndex, delivery.Err))
		}
	}
	return errors.Join(errs...)
}

// Waits until the sink has taken count deliveries.
func (self *AuditWebhookSink) AwaitDeliveries(ctx context.Context, count int) error {
	return self.party.Await(ctx, func() bool {
		takenCount := 0
		for _, delivery := range self.Deliveries() {
			if delivery.Err == nil {
				takenCount += 1
			}
		}
		return count <= takenCount
	})
}

func (self *AuditWebhookSink) serveHttp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != self.settings.Path {
		outsidePartyUnscripted(w, "the log collector takes POST "+self.settings.Path+" alone")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	delivery := &AuditWebhookDelivery{
		CallIndex: outsidePartyCallIndex(r.Context()),
		Time:      self.clock.Now(),
		WebhookId: r.Header.Get(auditWebhookIdHeader),
		Body:      body,
	}
	delivery.Err = self.judge(delivery, r.Header)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.deliveries = append(self.deliveries, delivery)
	}()
	if delivery.Err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	self.siem.TakeAudit(delivery.NetworkId, delivery.Events)
	w.WriteHeader(http.StatusNoContent)
}

// Why the sink does not take delivery, nil when it does. Fills in what the body says.
func (self *AuditWebhookSink) judge(delivery *AuditWebhookDelivery, header http.Header) error {
	key := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.webhookKeys[delivery.WebhookId]
	}()
	if key == nil {
		return fmt.Errorf("%w: %q", ErrAuditWebhookUnknown, delivery.WebhookId)
	}
	signTime, err := auditWebhookVerify(key, header.Get(auditWebhookSignatureHeader), delivery.Body)
	if err != nil {
		return err
	}
	if skew := delivery.Time.Sub(signTime).Abs(); self.settings.FreshnessWindow < skew {
		return fmt.Errorf("%w: signed %v away", ErrAuditWebhookStale, skew)
	}
	body := struct {
		WebhookId string            `json:"webhook_id"`
		NetworkId string            `json:"network_id"`
		Events    []*SiemAuditEvent `json:"events"`
	}{}
	if header.Get("Content-Type") != auditWebhookContentType || json.Unmarshal(delivery.Body, &body) != nil || slices.Contains(body.Events, nil) {
		return ErrAuditWebhookBody
	}
	if body.WebhookId != delivery.WebhookId || body.NetworkId == "" || len(body.Events) == 0 {
		return ErrAuditWebhookBody
	}
	delivery.NetworkId, delivery.Events = body.NetworkId, body.Events
	return nil
}

// The time a signature "t=<unix seconds>,v1=<hex>" was made, when v1 is HMAC-SHA256 of "<t>.<body>" under key.
func auditWebhookVerify(key []byte, signature string, body []byte) (time.Time, error) {
	parts := map[string]string{}
	for _, part := range strings.Split(signature, ",") {
		name, value, ok := strings.Cut(part, "=")
		if _, isRepeat := parts[name]; !ok || isRepeat {
			return time.Time{}, ErrAuditWebhookSignature
		}
		parts[name] = value
	}
	seconds, err := strconv.ParseInt(parts["t"], 10, 64)
	if err != nil {
		return time.Time{}, ErrAuditWebhookSignature
	}
	sent, err := hex.DecodeString(parts["v1"])
	if err != nil {
		return time.Time{}, ErrAuditWebhookSignature
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts["t"] + "."))
	mac.Write(body)
	if !hmac.Equal(sent, mac.Sum(nil)) {
		return time.Time{}, ErrAuditWebhookSignature
	}
	return time.Unix(seconds, 0), nil
}
