// FakeSupport: URnetwork's support workspace, a party outside the sidecar (FEEDBACK-SYSTEM.md (FB) as DESIGN-COMPUTE
// Appendix J amends it; INTEGRATION.md 10.8 item 5). It answers what a device's support client calls and what the
// people at the workspace call, on an OutsideParty at a .example host, as server/feedback answers them: the same
// routes, checks, codes and transitions. server/feedback's TestFakeSupportAnswersAsTheService holds the two to one
// script, so a case that passes here does not pass for want of a check the service makes.
//
// Who a caller is comes from its token alone. Admit takes a token a test made up, and Args.Authenticator takes a
// world's, so real service tokens work. What arrived is read back exactly: Messages holds each accepted message once,
// AttemptCount how often one was sent, and Attachment the bytes kept. A device is woken by Args.Hint, which gets each
// committed event's place and never its content.
//
// The people work through SupportDesk (support_desk.go), which speaks the workspace's routes to this fake and to the
// real service alike. No model reads a message here unless a test authorizes one: AuthorizeTriage names an exact
// provider, account, endpoint, retention term and disclosure version, Triage refuses any other with
// ErrFakeSupportTriageUnauthorized, and TriageReads lists each read, so "answered without a model" is an empty list.
//
// The service's sending limits are not counted here: a test plans a 429 as a fault, or runs the real service. Text is
// data, and nothing in it does anything. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
)

// The workspace's model was asked to read a message under terms no test authorized, or under a disclosure the
// message's sender had not accepted.
var ErrFakeSupportTriageUnauthorized = errors.New("fake support: no authorization for this model triage")

// The audience a support token names (§28.10).
const FakeSupportAudience = "feedback"

type FakeSupportSettings struct {
	// The host the signed policy's support line names.
	Host string
	// The front it is served on. Its Hosts gain Host.
	Party *OutsidePartySettings
	// FB section 3's ids start here.
	FirstEntryId int64
	// The bounds the service checks, at its defaults.
	TextMaxByteCount      int
	BodyMaxByteCount      int
	ReportMaxByteCount    int
	BundleMaxByteCount    int64
	FileMaxByteCount      int64
	FileMaxCount          int
	NameMaxByteCount      int
	EventsPageMaxCount    int
	LookupMaxCount        int
	TriagePageMaxCount    int
	TriageAuthorMaxLength int
	FixedInMaxLength      int
}

func DefaultFakeSupportSettings() *FakeSupportSettings {
	return &FakeSupportSettings{
		Host:                  "support.example",
		Party:                 DefaultOutsidePartySettings(),
		FirstEntryId:          100001,
		TextMaxByteCount:      16 * 1024,
		BodyMaxByteCount:      64 * 1024,
		ReportMaxByteCount:    4 * 1024,
		BundleMaxByteCount:    4 * 1024 * 1024,
		FileMaxByteCount:      10 * 1024 * 1024,
		FileMaxCount:          3,
		NameMaxByteCount:      128,
		EventsPageMaxCount:    500,
		LookupMaxCount:        50,
		TriagePageMaxCount:    50,
		TriageAuthorMaxLength: 128,
		FixedInMaxLength:      64,
	}
}

type FakeSupportArgs struct {
	// nil: real time.
	Clock Clock
	// Verifies the tokens Admit was not given. nil: every other token is refused.
	Authenticator sidecar.Authenticator
	// Told of each committed event's place, off the caller's answer's way: what a world hands its push service. nil:
	// nobody is.
	Hint func(hint *FakeSupportHint)
	// nil: DefaultFakeSupportSettings.
	Settings *FakeSupportSettings
}

// Where an event landed, for whoever wakes the devices: never what it says.
type FakeSupportHint struct {
	NetworkId sidecar.Id
	// The thread's member, nil for the indexer's reports.
	MemberId *sidecar.Id
	// The item's sender, woken itself when it is a tagged sidecar.
	SenderSidecarId sidecar.Id
	IsSenderTagged  bool
	Entry           string
	Seq             uint32
}

// One message the workspace accepted, once however often it was sent.
type FakeSupportMessage struct {
	Entry     string
	Seq       int
	NetworkId sidecar.Id
	MemberId  *sidecar.Id
	SidecarId sidecar.Id
	Tier      sidecar.SupportTier
	Approved  string
	ClientRef string
	// What it said: Body for a person's or an agent's message, Report for an automatic one.
	Body   *sidecar.SupportBody
	Report *sidecar.SupportReportBody
	// The body as sent.
	Raw  []byte
	Time time.Time
}

// One attachment the workspace keeps.
type FakeSupportAttachment struct {
	Entry       string
	Key         string
	Kind        string
	ContentType string
	Data        []byte
}

// The exact terms a model may read messages under (HELP-1's optional triage).
type FakeSupportTriageTerms struct {
	Provider          string
	Account           string
	Endpoint          string
	Retention         string
	DisclosureVersion int
}

// One read by the workspace's model.
type FakeSupportTriageRead struct {
	Terms FakeSupportTriageTerms
	Entry string
	Time  time.Time
}

// FB section 6's statuses and section 4's event types.
const (
	fakeSupportReceived   = "received"
	fakeSupportInProgress = "in_progress"
	fakeSupportFixed      = "fixed"
	fakeSupportWontFix    = "wont_fix"
	fakeSupportClosed     = "closed"

	fakeSupportSubmitted  = "submitted"
	fakeSupportStatus     = "status"
	fakeSupportFixedIn    = "fixed_in"
	fakeSupportNote       = "note"
	fakeSupportFollowup   = "followup"
	fakeSupportAttachment = "attachment"
	fakeSupportDeleted    = "deleted"
)

var (
	fakeSupportStatuses      = []string{fakeSupportReceived, fakeSupportInProgress, fakeSupportFixed, fakeSupportWontFix, fakeSupportClosed}
	fakeSupportKinds         = []string{"bug", "feature", "question", "praise", "security", "other", sidecar.SupportKindReview, sidecar.SupportKindFixCheck}
	fakeSupportSeverities    = []string{"info", "degraded", "failed"}
	fakeSupportOccurrences   = []string{"1", "2-9", "10-99", "100+"}
	fakeSupportFileTypes     = []string{"text/plain; charset=utf-8", "image/png", "image/jpeg"}
	fakeSupportScopes        = []string{sidecar.AclFeedbackScopeSend, sidecar.AclFeedbackScopeAuto, sidecar.AclFeedbackScopeReadOwn, sidecar.AclFeedbackScopeReadMember}
	fakeSupportEntryId       = regexp.MustCompile(`^[1-9][0-9]{5,11}$`)
	fakeSupportClientRef     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	fakeSupportAttachmentKey = regexp.MustCompile(`^([0-9a-f]{32})-([0-9]{1,2})$`)
	fakeSupportSha256        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fakeSupportAgentRef      = regexp.MustCompile(`^a_[0-9a-f]{32}$`)
	fakeSupportVersion       = regexp.MustCompile(`^v?[0-9]{1,6}(\.[0-9]{1,6}){0,3}([+-][0-9a-f]{1,16})?$`)
	fakeSupportPlatform      = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)
	fakeSupportHarness       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	fakeSupportUnknownField  = regexp.MustCompile(`unknown field "([^"]+)"`)
)

// Who a request is, from its token.
type fakeSupportCaller struct {
	networkId sidecar.Id
	sidecarId sidecar.Id
	memberId  *sidecar.Id
	isTagged  bool
	scopes    []string
}

func (self *fakeSupportCaller) has(scope string) bool {
	return slices.Contains(self.scopes, scope)
}

type fakeSupportEvent struct {
	entry           *fakeSupportEntry
	threadSeq       int64
	seq             int
	kind            string
	status          string
	fixedIn         string
	isFinal         bool
	reason          string
	by              string
	agent           string
	tier            string
	clientRef       string
	body            []byte
	note            string
	author          string
	writeId         string
	attachment      *FakeSupportAttachment
	senderSidecarId *sidecar.Id
	at              time.Time
}

type fakeSupportEntry struct {
	id          int64
	caller      *fakeSupportCaller
	tier        string
	status      string
	fixedIn     string
	isFinal     bool
	reason      string
	disclosure  int
	body        []byte
	report      []byte
	fingerprint string
	// the latest release that reported it, "" for none
	version   string
	isRemoved bool
	updated   time.Time
	events    []*fakeSupportEvent
}

func (self *fakeSupportEntry) text() string {
	return strconv.FormatInt(self.id, 10)
}

// Whether a report came again from a release at or past its fix, as the service reads it.
func (self *fakeSupportEntry) isRegressed() bool {
	reported, fixed := fakeSupportRelease(self.version), fakeSupportRelease(self.fixedIn)
	return self.status == fakeSupportFixed && !self.isRemoved && reported != nil && fixed != nil && 0 <= slices.Compare(reported, fixed)
}

// A release's numbers, four of them, nil for what names none. A build's suffix orders nothing.
func fakeSupportRelease(version string) []int {
	if !fakeSupportVersion.MatchString(version) {
		return nil
	}
	numbers, _, _ := strings.Cut(strings.TrimPrefix(version, "v"), "+")
	numbers, _, _ = strings.Cut(numbers, "-")
	release := make([]int, 4)
	for i, number := range strings.Split(numbers, ".") {
		release[i], _ = strconv.Atoi(number)
	}
	return release
}

// The message a sender's client_ref made: a new item, a follow-up, or a report that joined an earlier one.
type fakeSupportReplay struct {
	entry *fakeSupportEntry
	seq   int
}

type FakeSupport struct {
	args     *FakeSupportArgs
	settings *FakeSupportSettings
	clock    Clock
	party    *OutsideParty
	// The workspace's own credential, 32 random bytes a fake.
	deskKey []byte

	stateLock       sync.Mutex
	tokenPrincipals map[string]*sidecar.Principal
	nextEntryId     int64
	entries         []*fakeSupportEntry
	// By the member's id, each thread's last place.
	memberThreadSeqs map[sidecar.Id]int64
	memberEvents     map[sidecar.Id][]*fakeSupportEvent
	refReplays       map[string]*fakeSupportReplay
	messages         []*FakeSupportMessage
	attachments      []*FakeSupportAttachment
	// Every network a token named, the ones a pause may name.
	networkIds map[sidecar.Id]bool
	// A network's id and an agent's name, "" for the whole network.
	pausedSenders map[string]bool
	triageTerms   map[FakeSupportTriageTerms]bool
	triageReads   []*FakeSupportTriageRead
}

// The workspace, answering at once and until Close. A nil args takes every default.
func NewFakeSupport(args *FakeSupportArgs) (*FakeSupport, error) {
	if args == nil {
		args = &FakeSupportArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeSupportSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	deskKey := make([]byte, sha256.Size)
	if _, err := rand.Read(deskKey); err != nil {
		return nil, err
	}
	self := &FakeSupport{
		args:             args,
		settings:         settings,
		clock:            clock,
		deskKey:          deskKey,
		tokenPrincipals:  map[string]*sidecar.Principal{},
		nextEntryId:      settings.FirstEntryId,
		memberThreadSeqs: map[sidecar.Id]int64{},
		memberEvents:     map[sidecar.Id][]*fakeSupportEvent{},
		refReplays:       map[string]*fakeSupportReplay{},
		networkIds:       map[sidecar.Id]bool{},
		pausedSenders:    map[string]bool{},
		triageTerms:      map[FakeSupportTriageTerms]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/entries", self.customer(self.servePost))
	mux.HandleFunc("GET /v1/entries", self.customer(self.serveLookup))
	mux.HandleFunc("POST /v1/entries/{id}/followups", self.customer(self.servePost))
	mux.HandleFunc("POST /v1/entries/{id}/attachments", self.customer(self.serveAttachment))
	mux.HandleFunc("GET /v1/entries/{id}/status", self.customer(self.serveStatus))
	mux.HandleFunc("DELETE /v1/entries/{id}", self.customer(self.serveDelete))
	mux.HandleFunc("GET /v1/events", self.customer(self.serveEvents))
	mux.HandleFunc("GET /v1/triage/entries", self.desk(self.serveDeskList))
	mux.HandleFunc("GET /v1/triage/entries/{id}", self.desk(self.serveDeskShow))
	mux.HandleFunc("POST /v1/triage/entries/{id}/status", self.desk(self.serveDeskWrite))
	mux.HandleFunc("POST /v1/triage/entries/{id}/notes", self.desk(self.serveDeskWrite))
	mux.HandleFunc("POST /v1/triage/pause", self.desk(self.serveDeskPause))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		outsidePartyUnscripted(w, "the support service has no "+r.Method+" "+r.URL.Path)
	})
	partySettings := *settings.Party
	partySettings.Hosts = append(slices.Clone(settings.Party.Hosts), settings.Host)
	party, err := NewOutsideParty("fake support", clock, mux, &partySettings)
	if err != nil {
		return nil, err
	}
	self.party = party
	return self, nil
}

// The front it is served on: its faults, its log, its clients and its Await.
func (self *FakeSupport) Party() *OutsideParty {
	return self.party
}

// The host its devices call, the policy's support line's.
func (self *FakeSupport) Host() string {
	return self.settings.Host
}

// A client for SupportClientArgs.HttpClient, which reaches this workspace alone.
func (self *FakeSupport) HttpClient() *http.Client {
	return self.party.HttpClient()
}

func (self *FakeSupport) Close() {
	self.party.Close()
}

// Takes token as principal's from now on, for a test with no exchange. Revoke ends it.
func (self *FakeSupport) Admit(token string, principal *sidecar.Principal) {
	principalCopy := *principal
	principalCopy.Scopes = slices.Clone(principal.Scopes)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tokenPrincipals[token] = &principalCopy
	self.networkIds[sidecar.Id(principal.NetworkId)] = true
}

func (self *FakeSupport) Revoke(token string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.tokenPrincipals, token)
}

// A principal of the support audience for a member's device: the scopes the exchange gives an untagged sidecar.
func FakeSupportDevice(networkId sidecar.Id, memberId sidecar.Id, sidecarId sidecar.Id, expiresAt time.Time) *sidecar.Principal {
	clientId, tokenMemberId := connect.Id(sidecarId), connect.Id(memberId)
	return &sidecar.Principal{
		NetworkId: connect.Id(networkId),
		ClientId:  clientId,
		SidecarId: &clientId,
		MemberId:  &tokenMemberId,
		Audience:  FakeSupportAudience,
		Scopes:    slices.Clone(fakeSupportScopes),
		ExpiresAt: expiresAt,
	}
}

// A person at the workspace called author, over HTTP as a rota's tool works.
func (self *FakeSupport) Desk(author string) *SupportDesk {
	return NewSupportDesk(&SupportDeskArgs{
		HttpClient: self.party.HttpClient(),
		Origin:     "https://" + self.settings.Host,
		Credential: base64.RawURLEncoding.EncodeToString(self.deskKey),
		Author:     author,
	})
}

// Every message accepted, in order.
func (self *FakeSupport) Messages() []*FakeSupportMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.messages)
}

// The message a client_ref made, nil for none.
func (self *FakeSupport) Message(clientRef string) *FakeSupportMessage {
	for _, message := range self.Messages() {
		if message.ClientRef == clientRef {
			return message
		}
	}
	return nil
}

// How often a message was sent under clientRef, whatever came of it: a refusal, a lost answer, a replay.
func (self *FakeSupport) AttemptCount(clientRef string) int {
	return self.party.CallCount(func(call *OutsidePartyCall) bool {
		return call.Method == http.MethodPost && call.Header.Get("Idempotency-Key") == clientRef
	})
}

// The attachments kept, in order, and the bytes of one by its key, <client_ref>-<place>, nil for none.
func (self *FakeSupport) Attachments() []*FakeSupportAttachment {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.attachments)
}

func (self *FakeSupport) Attachment(key string) []byte {
	for _, attachment := range self.Attachments() {
		if attachment.Key == key {
			return attachment.Data
		}
	}
	return nil
}

// Lets the workspace's model read messages under exactly these terms.
func (self *FakeSupport) AuthorizeTriage(terms FakeSupportTriageTerms) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.triageTerms[terms] = true
}

func (self *FakeSupport) WithdrawTriage(terms FakeSupportTriageTerms) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.triageTerms, terms)
}

// The model reads entry under terms: what it was given, or ErrFakeSupportTriageUnauthorized with nothing read, when
// any part of the terms differs from what was authorized, or the message went under another disclosure version.
func (self *FakeSupport) Triage(entry string, terms FakeSupportTriageTerms) (*sidecar.SupportBody, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	item := self.entryWithLock(entry)
	if item == nil || item.isRemoved || len(item.body) == 0 {
		return nil, fmt.Errorf("fake support: no message to read at %q", entry)
	}
	if !self.triageTerms[terms] || item.disclosure != terms.DisclosureVersion {
		return nil, ErrFakeSupportTriageUnauthorized
	}
	body := &sidecar.SupportBody{}
	if err := json.Unmarshal(item.body, body); err != nil {
		return nil, err
	}
	self.triageReads = append(self.triageReads, &FakeSupportTriageRead{Terms: terms, Entry: entry, Time: self.clock.Now()})
	return body, nil
}

// Every read a model made: empty when people alone answered.
func (self *FakeSupport) TriageReads() []*FakeSupportTriageRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.triageReads)
}

// What the service answers for a refusal.
type fakeSupportRefusal struct {
	status int
	code   string
	field  string
}

func (self *fakeSupportRefusal) write(w http.ResponseWriter) {
	answer := map[string]any{"error": self.code}
	if self.field != "" {
		answer["field"] = self.field
	}
	fakeSupportWrite(w, self.status, answer)
}

var (
	fakeSupportUnauthorized   = &fakeSupportRefusal{status: http.StatusUnauthorized, code: "unauthorized"}
	fakeSupportNotFound       = &fakeSupportRefusal{status: http.StatusNotFound, code: "not_found"}
	fakeSupportScopeRequired  = &fakeSupportRefusal{status: http.StatusForbidden, code: "scope_required"}
	fakeSupportPaused         = &fakeSupportRefusal{status: http.StatusForbidden, code: "support_paused"}
	fakeSupportTooLarge       = &fakeSupportRefusal{status: http.StatusRequestEntityTooLarge, code: "too_large"}
	fakeSupportInvalidKey     = &fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_idempotency_key"}
	fakeSupportInvalidWrite   = &fakeSupportRefusal{status: http.StatusUnprocessableEntity, code: "invalid_write"}
	fakeSupportConflict       = &fakeSupportRefusal{status: http.StatusConflict, code: "stale_or_conflicting_write"}
	fakeSupportBadTransition  = &fakeSupportRefusal{status: http.StatusUnprocessableEntity, code: "invalid_transition"}
	fakeSupportUnavailable    = &fakeSupportRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	fakeSupportNotDeclared    = &fakeSupportRefusal{status: http.StatusUnprocessableEntity, code: "attachment_not_declared"}
	fakeSupportMismatch       = &fakeSupportRefusal{status: http.StatusUnprocessableEntity, code: "attachment_mismatch"}
	fakeSupportBadContentType = &fakeSupportRefusal{status: http.StatusUnsupportedMediaType, code: "unsupported_type"}
)

func fakeSupportInvalid(code string, field string) *fakeSupportRefusal {
	return &fakeSupportRefusal{status: http.StatusUnprocessableEntity, code: code, field: field}
}

func fakeSupportWrite(w http.ResponseWriter, status int, answer any) {
	data, err := json.Marshal(answer)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	w.Write(data)
}

// What a post, a lookup or a status read answers.
type fakeSupportAnswer struct {
	Id          string  `json:"id"`
	Status      string  `json:"status"`
	Seq         int     `json:"seq"`
	IsReplayed  bool    `json:"replayed"`
	IsCoalesced bool    `json:"coalesced"`
	FixedIn     *string `json:"fixed_in"`
	IsFinal     bool    `json:"final"`
	Board       *string `json:"board"`
}

func fakeSupportAnswerOf(entry *fakeSupportEntry, seq int) *fakeSupportAnswer {
	return &fakeSupportAnswer{Id: entry.text(), Status: entry.status, Seq: seq, FixedIn: fakeSupportOptional(entry.fixedIn), IsFinal: entry.isFinal}
}

func fakeSupportOptional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// 201 for what a post made, 200 for a replay or a report that joined an earlier one.
func (self *fakeSupportAnswer) write(w http.ResponseWriter) {
	status := http.StatusCreated
	if self.IsReplayed || self.IsCoalesced {
		status = http.StatusOK
	}
	fakeSupportWrite(w, status, self)
}

// The caller of a customer's route, or 401 alike for every token the service does not honor.
func (self *FakeSupport) customer(serve func(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, refusal := self.callerOf(r)
		if refusal != nil {
			refusal.write(w)
			return
		}
		serve(w, r, caller)
	}
}

func (self *FakeSupport) callerOf(r *http.Request) (*fakeSupportCaller, *fakeSupportRefusal) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	token = strings.TrimSpace(token)
	if !ok || token == "" {
		return nil, fakeSupportUnauthorized
	}
	principal := func() *sidecar.Principal {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tokenPrincipals[token]
	}()
	if principal != nil && (principal.Validate() != nil || !self.clock.Now().Before(principal.ExpiresAt)) {
		return nil, fakeSupportUnauthorized
	}
	if principal == nil && self.args.Authenticator != nil {
		// an Authenticator answers only what it has judged, expiry included
		verified, err := self.args.Authenticator.Authenticate(r.Context(), FakeSupportAudience, token)
		if err != nil && !errors.Is(err, sidecar.ErrAuthenticationRefused) {
			return nil, fakeSupportUnavailable
		}
		principal = verified
	}
	if principal == nil || principal.Audience != FakeSupportAudience || principal.SidecarId == nil {
		return nil, fakeSupportUnauthorized
	}
	caller := &fakeSupportCaller{networkId: sidecar.Id(principal.NetworkId), sidecarId: sidecar.Id(*principal.SidecarId)}
	if principal.MemberId != nil {
		memberId := sidecar.Id(*principal.MemberId)
		caller.memberId = &memberId
	}
	for _, scope := range fakeSupportScopes {
		if slices.Contains(principal.Scopes, scope) {
			caller.scopes = append(caller.scopes, scope)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.networkIds[caller.networkId] = true
	}()
	isAutoAlone := len(caller.scopes) == 1 && caller.has(sidecar.AclFeedbackScopeAuto)
	if len(caller.scopes) == 0 || caller.memberId == nil && !isAutoAlone ||
		caller.has(sidecar.AclFeedbackScopeReadMember) && !caller.has(sidecar.AclFeedbackScopeReadOwn) {
		return nil, fakeSupportUnauthorized
	}
	caller.isTagged = !caller.has(sidecar.AclFeedbackScopeReadMember) &&
		(caller.has(sidecar.AclFeedbackScopeSend) || caller.has(sidecar.AclFeedbackScopeReadOwn))
	return caller, nil
}

// Whether caller may act on entry: its sender, or a device of its member's.
func (self *fakeSupportCaller) owns(entry *fakeSupportEntry) bool {
	if entry.caller.sidecarId == self.sidecarId {
		return true
	}
	return self.memberId != nil && entry.caller.memberId != nil && *self.memberId == *entry.caller.memberId &&
		self.has(sidecar.AclFeedbackScopeReadMember)
}

// The entry an id names, nil for none or for text that is no id.
func (self *FakeSupport) entryWithLock(text string) *fakeSupportEntry {
	if !fakeSupportEntryId.MatchString(text) {
		return nil
	}
	for _, entry := range self.entries {
		if entry.text() == text {
			return entry
		}
	}
	return nil
}

func fakeSupportReplayKey(sidecarId sidecar.Id, clientRef string) string {
	return sidecarId.String() + "/" + clientRef
}

// Whether a pause covers the network, or the agent in it.
func (self *FakeSupport) isPausedWithLock(networkId sidecar.Id, agent string) bool {
	return self.pausedSenders[networkId.String()+"/"] || self.pausedSenders[networkId.String()+"/"+agent]
}

// Appends an event to entry, moving its status as the event says, and answers the event's seq with its hint.
func (self *FakeSupport) appendWithLock(entry *fakeSupportEntry, event *fakeSupportEvent) *FakeSupportHint {
	event.entry = entry
	event.seq = len(entry.events) + 1
	event.at = self.clock.Now().UTC()
	entry.status, entry.fixedIn, entry.isFinal, entry.updated = event.status, event.fixedIn, event.isFinal, event.at
	if event.kind == fakeSupportStatus || event.kind == fakeSupportFixedIn {
		entry.reason = event.reason
	} else {
		event.reason = entry.reason
	}
	entry.events = append(entry.events, event)
	if memberId := entry.caller.memberId; memberId != nil {
		self.memberThreadSeqs[*memberId] += 1
		event.threadSeq = self.memberThreadSeqs[*memberId]
		self.memberEvents[*memberId] = append(self.memberEvents[*memberId], event)
	}
	return &FakeSupportHint{
		NetworkId:       entry.caller.networkId,
		MemberId:        entry.caller.memberId,
		SenderSidecarId: entry.caller.sidecarId,
		IsSenderTagged:  entry.caller.isTagged,
		Entry:           entry.text(),
		Seq:             uint32(event.seq),
	}
}

// Wakes the party's waiters and hands hint on, nil for an event nobody is woken for.
func (self *FakeSupport) committed(hint *FakeSupportHint) {
	self.party.notify()
	if hint != nil && self.args.Hint != nil {
		self.args.Hint(hint)
	}
}

// Decodes data strictly into body: 422 for a field the schema does not have, naming it, or for a body that is not one
// JSON value.
func fakeSupportDecode(data []byte, body any) *fakeSupportRefusal {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(body); err != nil {
		if match := fakeSupportUnknownField.FindStringSubmatch(err.Error()); match != nil {
			return fakeSupportInvalid("field_not_allowed", match[1])
		}
		return fakeSupportInvalid("invalid_body", "")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fakeSupportInvalid("invalid_body", "")
	}
	return nil
}

// Printable text of one line, within maxByteCount.
func fakeSupportIsPlain(value string, maxByteCount int) bool {
	return len(value) <= maxByteCount && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) })
}

// A new item, or with a path's id a message continuing one.
func (self *FakeSupport) servePost(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	entryText := r.PathValue("id")
	isFollowup := entryText != ""
	if isFollowup && !fakeSupportEntryId.MatchString(entryText) {
		fakeSupportNotFound.write(w)
		return
	}
	clientRef := r.Header.Get("Idempotency-Key")
	if !fakeSupportClientRef.MatchString(clientRef) {
		fakeSupportInvalidKey.write(w)
		return
	}
	tier := r.Header.Get("Support-Tier")
	approved := r.Header.Get("Support-Approved")
	isReport := !isFollowup && tier == string(sidecar.SupportTierAuto)
	scope, maxByteCount := sidecar.AclFeedbackScopeSend, self.settings.BodyMaxByteCount
	if isReport {
		scope, maxByteCount = sidecar.AclFeedbackScopeAuto, self.settings.ReportMaxByteCount
	}
	if !caller.has(scope) {
		fakeSupportScopeRequired.write(w)
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil || maxByteCount < len(data) {
		fakeSupportTooLarge.write(w)
		return
	}
	message := &FakeSupportMessage{
		NetworkId: caller.networkId,
		MemberId:  caller.memberId,
		SidecarId: caller.sidecarId,
		Tier:      sidecar.SupportTier(tier),
		Approved:  approved,
		ClientRef: clientRef,
		Raw:       data,
	}
	var refusal *fakeSupportRefusal
	if isReport {
		message.Report, refusal = self.parseReport(caller, clientRef, data)
	} else {
		message.Body, refusal = self.parseMessage(caller, entryText, message)
	}
	if refusal != nil {
		refusal.write(w)
		return
	}
	answer, hint, refusal := self.file(caller, entryText, message)
	if refusal != nil {
		refusal.write(w)
		return
	}
	if hint != nil {
		self.committed(hint)
	}
	answer.write(w)
}

// The service's checks of a person's or an agent's message, in its order.
func (self *FakeSupport) parseMessage(caller *fakeSupportCaller, entry string, message *FakeSupportMessage) (*sidecar.SupportBody, *fakeSupportRefusal) {
	body := &sidecar.SupportBody{}
	if refusal := fakeSupportDecode(message.Raw, body); refusal != nil {
		return nil, refusal
	}
	switch {
	case body.V != 1:
		return nil, fakeSupportInvalid("unsupported_version", "v")
	case body.Product != sidecar.SupportProductUrnetwork:
		return nil, fakeSupportInvalid("product_not_served", "product")
	case body.ClientRef != message.ClientRef:
		return nil, fakeSupportInvalid("client_ref_mismatch", "client_ref")
	case body.Entry != "" && body.Entry != entry:
		return nil, fakeSupportInvalid("entry_mismatch", "entry")
	case body.Tier != "" && body.Tier != message.Tier:
		return nil, fakeSupportInvalid("tier_mismatch", "tier")
	case body.Kind != "" && !slices.Contains(fakeSupportKinds, body.Kind):
		return nil, fakeSupportInvalid("invalid_kind", "kind")
	case body.Kind == sidecar.SupportKindFixCheck && entry == "":
		return nil, fakeSupportInvalid("entry_required", "entry")
	case body.Kind == sidecar.SupportKindReview && (body.Rating < sidecar.SupportRatingMin || sidecar.SupportRatingMax < body.Rating),
		body.Kind != sidecar.SupportKindReview && body.Rating != 0:
		return nil, fakeSupportInvalid("invalid_rating", "rating")
	case body.Kind == sidecar.SupportKindFixCheck && body.Worked != sidecar.SupportWorkedYes && body.Worked != sidecar.SupportWorkedNo,
		body.Kind != sidecar.SupportKindFixCheck && body.Worked != "":
		return nil, fakeSupportInvalid("invalid_worked", "worked")
	case body.Text == "" || self.settings.TextMaxByteCount < len(body.Text) || !utf8.ValidString(body.Text):
		return nil, fakeSupportInvalid("invalid_text", "text")
	case body.Sender == nil:
		return nil, fakeSupportInvalid("invalid_sender", "sender")
	case body.Disclosure < 1:
		return nil, fakeSupportInvalid("disclosure_required", "disclosure")
	}
	sender, approved := body.Sender, message.Approved
	if sender.Approved != "" && sender.Approved != approved {
		return nil, fakeSupportInvalid("approver_mismatch", "sender.approved")
	}
	isAllowed := false
	switch message.Tier {
	case sidecar.SupportTierHuman:
		// the person typed it, and a tagged sidecar has no person
		isAllowed = sender.Person && sender.Agent == "" && !caller.isTagged && (approved == "" || approved == sidecar.SupportApprovedNone)
	case sidecar.SupportTierReleased:
		// an agent's message a person approved
		isAllowed = !sender.Person && sender.Agent != "" && approved == sidecar.SupportApprovedPerson
	case sidecar.SupportTierAgent:
		// an agent's message no person saw
		isAllowed = !sender.Person && sender.Agent != "" && (approved == sidecar.SupportApprovedNone || approved == sidecar.SupportApprovedClassifier)
	default:
		return nil, fakeSupportInvalid("invalid_tier", "tier")
	}
	isAttachment := func(attachment *sidecar.SupportBodyAttachment, maxByteCount int64) bool {
		return attachment != nil && fakeSupportSha256.MatchString(attachment.Sha256) && 0 < attachment.Bytes && attachment.Bytes <= maxByteCount
	}
	switch {
	case !isAllowed:
		return nil, fakeSupportInvalid("tier_not_allowed", "tier")
	case !fakeSupportIsPlain(sender.Agent, self.settings.NameMaxByteCount):
		return nil, fakeSupportInvalid("invalid_sender", "sender.agent")
	case !fakeSupportIsPlain(sender.Where, self.settings.NameMaxByteCount):
		return nil, fakeSupportInvalid("invalid_sender", "sender.where")
	case body.Bundle != nil && !isAttachment(body.Bundle, self.settings.BundleMaxByteCount):
		return nil, fakeSupportInvalid("invalid_attachment", "bundle")
	case 0 < len(body.Files) && message.Tier == sidecar.SupportTierAgent:
		return nil, fakeSupportInvalid("approval_required", "files")
	case self.settings.FileMaxCount < len(body.Files):
		return nil, fakeSupportInvalid("invalid_attachment", "files")
	}
	for _, file := range body.Files {
		if !isAttachment(file, self.settings.FileMaxByteCount) {
			return nil, fakeSupportInvalid("invalid_attachment", "files")
		}
	}
	return body, nil
}

// The service's checks of an automatic report's closed fields, in its order. No field can hold a sentence.
func (self *FakeSupport) parseReport(caller *fakeSupportCaller, clientRef string, data []byte) (*sidecar.SupportReportBody, *fakeSupportRefusal) {
	body := &sidecar.SupportReportBody{}
	if refusal := fakeSupportDecode(data, body); refusal != nil {
		return nil, refusal
	}
	switch {
	case body.V != 1:
		return nil, fakeSupportInvalid("unsupported_version", "v")
	case body.Product != sidecar.SupportProductUrnetwork:
		return nil, fakeSupportInvalid("product_not_served", "product")
	case body.ClientRef != clientRef:
		return nil, fakeSupportInvalid("client_ref_mismatch", "client_ref")
	case body.Tier != sidecar.SupportTierAuto:
		return nil, fakeSupportInvalid("tier_mismatch", "tier")
	case body.Report == nil:
		return nil, fakeSupportInvalid("invalid_report", "report")
	case body.Client == nil:
		return nil, fakeSupportInvalid("invalid_report", "client")
	case body.Disclosure < 1:
		return nil, fakeSupportInvalid("disclosure_required", "disclosure")
	}
	report, client, sender := body.Report, body.Client, body.Sender
	isDeclared := slices.ContainsFunc(sidecar.SupportLogCodes(), func(code sidecar.SupportLogCode) bool {
		return code.String() == report.Component+"."+report.Code
	})
	_, dayErr := time.Parse(time.DateOnly, report.FirstSeenDay)
	switch {
	case report.Registry < 1:
		return nil, fakeSupportInvalid("invalid_report", "report.registry")
	case !isDeclared:
		return nil, fakeSupportInvalid("invalid_report", "report.code")
	case !slices.Contains(fakeSupportSeverities, report.Severity):
		return nil, fakeSupportInvalid("invalid_report", "report.severity")
	case !slices.Contains(fakeSupportOccurrences, report.Occurrences):
		return nil, fakeSupportInvalid("invalid_report", "report.occurrences")
	case dayErr != nil:
		return nil, fakeSupportInvalid("invalid_report", "report.first_seen_day")
	case client.Version != "" && client.Version != "invalid" && !fakeSupportVersion.MatchString(client.Version):
		return nil, fakeSupportInvalid("invalid_report", "client.version")
	case !fakeSupportPlatform.MatchString(client.Os):
		return nil, fakeSupportInvalid("invalid_report", "client.os")
	case !fakeSupportPlatform.MatchString(client.Arch):
		return nil, fakeSupportInvalid("invalid_report", "client.arch")
	case client.Harness != "" && !fakeSupportHarness.MatchString(client.Harness):
		return nil, fakeSupportInvalid("invalid_report", "client.harness")
	case client.HarnessVersion != "" && !fakeSupportVersion.MatchString(client.HarnessVersion):
		return nil, fakeSupportInvalid("invalid_report", "client.harness_version")
	}
	if sender == nil {
		sender = &sidecar.SupportBodySender{}
	}
	isSender := false
	switch {
	case caller.memberId == nil:
		isSender = !sender.Person && sender.Agent == "indexer" && sender.Where == "enclave"
	case sender.Where != "":
	case sender.Person:
		isSender = !caller.isTagged && sender.Agent == ""
	default:
		isSender = fakeSupportAgentRef.MatchString(sender.Agent)
	}
	if !isSender {
		return nil, fakeSupportInvalid("invalid_sender", "sender")
	}
	if !slices.Contains([]string{"", sidecar.SupportApprovedNone, sidecar.SupportApprovedClassifier, sidecar.SupportApprovedPerson}, sender.Approved) {
		return nil, fakeSupportInvalid("invalid_sender", "sender.approved")
	}
	return body, nil
}

// Files a checked message: a client_ref sent before answers that message, replayed; a report of a code the network
// reported before joins it; a follow-up continues its item; anything else is a new item. The hint is nil for what
// made no event.
func (self *FakeSupport) file(caller *fakeSupportCaller, entryText string, message *FakeSupportMessage) (*fakeSupportAnswer, *FakeSupportHint, *fakeSupportRefusal) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	replayKey := fakeSupportReplayKey(caller.sidecarId, message.ClientRef)
	if replay := self.refReplays[replayKey]; replay != nil {
		if entryText != "" && replay.entry.text() != entryText {
			return nil, nil, fakeSupportNotFound
		}
		answer := fakeSupportAnswerOf(replay.entry, replay.seq)
		answer.IsReplayed = true
		return answer, nil, nil
	}
	event := &fakeSupportEvent{
		kind:            fakeSupportSubmitted,
		status:          fakeSupportReceived,
		by:              "agent",
		tier:            string(message.Tier),
		clientRef:       message.ClientRef,
		senderSidecarId: &caller.sidecarId,
	}
	fingerprint, version := "", ""
	disclosure := 0
	if message.Report != nil {
		fingerprint = message.Report.Report.Component + "." + message.Report.Report.Code
		disclosure = int(message.Report.Disclosure)
		if message.Report.Client != nil {
			version = message.Report.Client.Version
		}
		if sender := message.Report.Sender; sender != nil {
			event.agent = sender.Agent
			if sender.Person {
				event.by = "person"
			}
		}
	} else {
		disclosure = int(message.Body.Disclosure)
		event.agent = message.Body.Sender.Agent
		if message.Body.Sender.Person {
			event.by = "person"
		}
	}

	var entry *fakeSupportEntry
	if entryText != "" {
		entry = self.entryWithLock(entryText)
		if entry == nil || entry.isRemoved || !caller.owns(entry) || entry.tier == string(sidecar.SupportTierAuto) {
			return nil, nil, fakeSupportNotFound
		}
	}
	if self.isPausedWithLock(caller.networkId, event.agent) {
		return nil, nil, fakeSupportPaused
	}
	if fingerprint != "" {
		for _, earlier := range slices.Backward(self.entries) {
			if earlier.fingerprint == fingerprint && earlier.caller.networkId == caller.networkId && !earlier.isRemoved {
				earlier.updated = self.clock.Now().UTC()
				if slices.Compare(fakeSupportRelease(earlier.version), fakeSupportRelease(version)) < 0 {
					earlier.version = version
				}
				seq := len(earlier.events)
				self.refReplays[replayKey] = &fakeSupportReplay{entry: earlier, seq: seq}
				self.keepWithLock(message, earlier, seq)
				answer := fakeSupportAnswerOf(earlier, seq)
				answer.IsCoalesced = true
				return answer, nil, nil
			}
		}
	}
	if entry != nil {
		event.kind = fakeSupportFollowup
		event.status, event.fixedIn, event.isFinal = entry.status, entry.fixedIn, entry.isFinal
		event.body = message.Raw
	} else {
		entry = &fakeSupportEntry{id: self.nextEntryId, caller: caller, tier: string(message.Tier), disclosure: disclosure, fingerprint: fingerprint, version: version}
		if message.Report != nil {
			entry.report = message.Raw
		} else {
			entry.body = message.Raw
		}
		self.nextEntryId += 1
		self.entries = append(self.entries, entry)
	}
	hint := self.appendWithLock(entry, event)
	self.refReplays[replayKey] = &fakeSupportReplay{entry: entry, seq: event.seq}
	self.keepWithLock(message, entry, event.seq)
	return fakeSupportAnswerOf(entry, event.seq), hint, nil
}

func (self *FakeSupport) keepWithLock(message *FakeSupportMessage, entry *fakeSupportEntry, seq int) {
	message.Entry, message.Seq, message.Time = entry.text(), seq, self.clock.Now()
	self.messages = append(self.messages, message)
}

// One of a message's attachments, exactly as its body declared it.
func (self *FakeSupport) serveAttachment(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	entryText, key, contentType := r.PathValue("id"), r.Header.Get("Idempotency-Key"), r.Header.Get("Content-Type")
	if !fakeSupportEntryId.MatchString(entryText) {
		fakeSupportNotFound.write(w)
		return
	}
	if !caller.has(sidecar.AclFeedbackScopeSend) {
		fakeSupportScopeRequired.write(w)
		return
	}
	match := fakeSupportAttachmentKey.FindStringSubmatch(key)
	if match == nil {
		fakeSupportInvalidKey.write(w)
		return
	}
	place, err := strconv.Atoi(match[2])
	if err != nil || self.settings.FileMaxCount < place {
		fakeSupportInvalidKey.write(w)
		return
	}
	kind, maxByteCount, isType := "bundle", self.settings.BundleMaxByteCount, contentType == "application/gzip"
	if place != 0 {
		kind, maxByteCount, isType = "file", self.settings.FileMaxByteCount, slices.Contains(fakeSupportFileTypes, contentType)
	}
	if !isType {
		fakeSupportBadContentType.write(w)
		return
	}
	data, err := io.ReadAll(r.Body)
	if err != nil || maxByteCount < int64(len(data)) {
		fakeSupportTooLarge.write(w)
		return
	}
	answer, hint, refusal := func() (*fakeSupportAnswer, *FakeSupportHint, *fakeSupportRefusal) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.entryWithLock(entryText)
		if entry == nil || !caller.owns(entry) {
			return nil, nil, fakeSupportNotFound
		}
		for _, event := range entry.events {
			if event.attachment != nil && event.attachment.Key == key {
				answer := fakeSupportAnswerOf(entry, event.seq)
				answer.IsReplayed = true
				return answer, nil, nil
			}
		}
		message := self.messageWithLock(caller.sidecarId, entry, match[1])
		if message == nil {
			return nil, nil, fakeSupportNotFound
		}
		if self.isPausedWithLock(caller.networkId, message.Body.Sender.Agent) {
			return nil, nil, fakeSupportPaused
		}
		declared := message.Body.Bundle
		if place != 0 {
			declared = nil
			if place <= len(message.Body.Files) {
				declared = message.Body.Files[place-1]
			}
		}
		if declared == nil {
			return nil, nil, fakeSupportNotDeclared
		}
		sum := sha256.Sum256(data)
		if declared.Bytes != int64(len(data)) || declared.Sha256 != hex.EncodeToString(sum[:]) {
			return nil, nil, fakeSupportMismatch
		}
		attachment := &FakeSupportAttachment{Entry: entryText, Key: key, Kind: kind, ContentType: contentType, Data: data}
		event := &fakeSupportEvent{
			kind:            fakeSupportAttachment,
			status:          entry.status,
			fixedIn:         entry.fixedIn,
			isFinal:         entry.isFinal,
			by:              "service",
			clientRef:       match[1],
			attachment:      attachment,
			senderSidecarId: &caller.sidecarId,
		}
		hint := self.appendWithLock(entry, event)
		self.attachments = append(self.attachments, attachment)
		return fakeSupportAnswerOf(entry, event.seq), hint, nil
	}()
	if refusal != nil {
		refusal.write(w)
		return
	}
	if hint != nil {
		self.committed(hint)
	}
	answer.write(w)
}

// The message sidecarId sent on entry under clientRef, nil for none or one removed.
func (self *FakeSupport) messageWithLock(sidecarId sidecar.Id, entry *fakeSupportEntry, clientRef string) *FakeSupportMessage {
	if entry.isRemoved {
		return nil
	}
	for _, message := range self.messages {
		if message.SidecarId == sidecarId && message.ClientRef == clientRef && message.Entry == entry.text() && message.Body != nil {
			return message
		}
	}
	return nil
}

func (self *FakeSupport) serveLookup(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	clientRef := r.URL.Query().Get("client_ref")
	if !fakeSupportClientRef.MatchString(clientRef) {
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_client_ref"}).write(w)
		return
	}
	if !caller.has(sidecar.AclFeedbackScopeSend) && !caller.has(sidecar.AclFeedbackScopeAuto) {
		fakeSupportScopeRequired.write(w)
		return
	}
	answer := func() *fakeSupportAnswer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		replay := self.refReplays[fakeSupportReplayKey(caller.sidecarId, clientRef)]
		if replay == nil {
			return nil
		}
		return fakeSupportAnswerOf(replay.entry, replay.seq)
	}()
	if answer == nil {
		fakeSupportNotFound.write(w)
		return
	}
	fakeSupportWrite(w, http.StatusOK, map[string]any{"entries": []*fakeSupportAnswer{answer}})
}

func (self *FakeSupport) serveStatus(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	if !caller.has(sidecar.AclFeedbackScopeReadOwn) && !caller.has(sidecar.AclFeedbackScopeReadMember) {
		fakeSupportScopeRequired.write(w)
		return
	}
	answer := func() *fakeSupportAnswer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.entryWithLock(r.PathValue("id"))
		if entry == nil || !caller.owns(entry) {
			return nil
		}
		return fakeSupportAnswerOf(entry, len(entry.events))
	}()
	if answer == nil {
		fakeSupportNotFound.write(w)
		return
	}
	etag := fmt.Sprintf(`"%d"`, answer.Seq)
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	fakeSupportWrite(w, http.StatusOK, answer)
}

// Removes an item's text, replies and attachments, keeping its id and status.
func (self *FakeSupport) serveDelete(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	if !caller.has(sidecar.AclFeedbackScopeSend) {
		fakeSupportScopeRequired.write(w)
		return
	}
	entryText := r.PathValue("id")
	answer, hint := func() (*fakeSupportAnswer, *FakeSupportHint) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.entryWithLock(entryText)
		if entry == nil || !caller.owns(entry) {
			return nil, nil
		}
		if entry.isRemoved {
			answer := fakeSupportAnswerOf(entry, len(entry.events))
			answer.IsReplayed = true
			return answer, nil
		}
		entry.isRemoved, entry.body, entry.report = true, nil, nil
		for _, event := range entry.events {
			event.body, event.note, event.author, event.writeId, event.attachment = nil, "", "", "", nil
		}
		self.attachments = slices.DeleteFunc(self.attachments, func(attachment *FakeSupportAttachment) bool { return attachment.Entry == entryText })
		self.messages = slices.DeleteFunc(self.messages, func(message *FakeSupportMessage) bool { return message.Entry == entryText })
		event := &fakeSupportEvent{
			kind:            fakeSupportDeleted,
			status:          entry.status,
			fixedIn:         entry.fixedIn,
			isFinal:         entry.isFinal,
			by:              "service",
			senderSidecarId: &caller.sidecarId,
		}
		hint := self.appendWithLock(entry, event)
		return fakeSupportAnswerOf(entry, event.seq), hint
	}()
	if answer == nil {
		fakeSupportNotFound.write(w)
		return
	}
	if hint != nil {
		self.committed(hint)
	}
	fakeSupportWrite(w, http.StatusOK, answer)
}

// An event as the service sends it.
type fakeSupportEventOut struct {
	Entry     string    `json:"entry"`
	Seq       int       `json:"seq"`
	Type      string    `json:"type"`
	Status    string    `json:"status"`
	FixedIn   string    `json:"fixed_in,omitempty"`
	IsFinal   bool      `json:"final"`
	Note      string    `json:"note,omitempty"`
	Body      string    `json:"body,omitempty"`
	By        string    `json:"by"`
	Agent     string    `json:"agent,omitempty"`
	Tier      string    `json:"tier,omitempty"`
	ClientRef string    `json:"client_ref,omitempty"`
	At        time.Time `json:"at"`
	// an enumerated report's own fields, sent as a message's body is
	Report *sidecar.SupportReportFields `json:"report,omitempty"`
}

// The caller's conversation past a cursor, server-sent, ending at what is held now.
func (self *FakeSupport) serveEvents(w http.ResponseWriter, r *http.Request, caller *fakeSupportCaller) {
	query := r.URL.Query()
	isMember := query.Get("scope") == "member"
	switch query.Get("scope") {
	case "member":
		if !caller.has(sidecar.AclFeedbackScopeReadMember) {
			fakeSupportScopeRequired.write(w)
			return
		}
	case "mine":
		if !caller.has(sidecar.AclFeedbackScopeReadOwn) {
			fakeSupportScopeRequired.write(w)
			return
		}
	default:
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_scope"}).write(w)
		return
	}
	cursor := int64(0)
	if text := query.Get("cursor"); text != "" {
		parsed, err := strconv.ParseInt(text, 10, 64)
		if err != nil || parsed < 0 {
			(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_cursor"}).write(w)
			return
		}
		cursor = parsed
	}
	includes := map[string]bool{}
	if text := query.Get("include"); text != "" {
		for _, part := range strings.Split(text, ",") {
			if part != "note" && part != "body" {
				(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_include"}).write(w)
				return
			}
			includes[part] = true
		}
	}
	stream := &bytes.Buffer{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if caller.memberId == nil {
			return
		}
		sentCount := 0
		for _, event := range self.memberEvents[*caller.memberId] {
			if event.threadSeq <= cursor || !isMember && event.entry.caller.sidecarId != caller.sidecarId {
				continue
			}
			if self.settings.EventsPageMaxCount <= sentCount {
				break
			}
			sentCount += 1
			out := &fakeSupportEventOut{
				Entry: event.entry.text(), Seq: event.seq, Type: event.kind, Status: event.status, FixedIn: event.fixedIn, IsFinal: event.isFinal,
				By: event.by, Agent: event.agent, Tier: event.tier, ClientRef: event.clientRef, At: event.at,
			}
			if includes["note"] {
				out.Note = event.note
			}
			isOwn := event.senderSidecarId != nil && *event.senderSidecarId == caller.sidecarId
			if includes["body"] && (isMember || isOwn) {
				body := event.body
				if event.kind == fakeSupportSubmitted {
					body = event.entry.body
				}
				text := struct {
					Text string `json:"text"`
				}{}
				if json.Unmarshal(body, &text) == nil {
					out.Body = text.Text
				}
				report := struct {
					Report *sidecar.SupportReportFields `json:"report"`
				}{}
				if event.kind == fakeSupportSubmitted && json.Unmarshal(event.entry.report, &report) == nil {
					out.Report = report.Report
				}
			}
			data, err := json.Marshal(out)
			if err != nil {
				continue
			}
			fmt.Fprintf(stream, "id: %d\nevent: %s\ndata: %s\n\n", event.threadSeq, event.kind, data)
		}
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	w.Write(stream.Bytes())
}

// A route of the workspace's own people: their credential under its own scheme, so a device's bearer never crosses.
func (self *FakeSupport) desk(serve http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		credential, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Triage ")
		key, err := base64.RawURLEncoding.Strict().DecodeString(credential)
		if !ok || err != nil || subtle.ConstantTimeCompare(key, self.deskKey) != 1 {
			fakeSupportUnauthorized.write(w)
			return
		}
		serve(w, r)
	}
}

// The page after a list's last id or a show's last seq.
func fakeSupportAfter(w http.ResponseWriter, r *http.Request) (int64, bool) {
	text := r.URL.Query().Get("after")
	if text == "" {
		return 0, true
	}
	after, err := strconv.ParseInt(text, 10, 64)
	if err != nil || after < 0 {
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_cursor"}).write(w)
		return 0, false
	}
	return after, true
}

func (self *FakeSupport) serveDeskList(w http.ResponseWriter, r *http.Request) {
	after, ok := fakeSupportAfter(w, r)
	if !ok {
		return
	}
	status, product := r.URL.Query().Get("status"), r.URL.Query().Get("product")
	if product != "" && product != sidecar.SupportProductUrnetwork {
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_product"}).write(w)
		return
	}
	if status != "" && !slices.Contains(fakeSupportStatuses, status) {
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_status"}).write(w)
		return
	}
	regressed := r.URL.Query().Get("regressed")
	if regressed != "" && regressed != "true" {
		(&fakeSupportRefusal{status: http.StatusBadRequest, code: "invalid_regressed"}).write(w)
		return
	}
	summaries := []*SupportDeskSummary{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, entry := range self.entries {
			if after < entry.id && (status == "" || entry.status == status) && (regressed == "" || entry.isRegressed()) && len(summaries) < self.settings.LookupMaxCount {
				summaries = append(summaries, &SupportDeskSummary{Id: entry.text(), Status: entry.status, Seq: len(entry.events), Tier: entry.tier, Updated: entry.updated, Regressed: entry.isRegressed()})
			}
		}
	}()
	fakeSupportWrite(w, http.StatusOK, map[string]any{"product": sidecar.SupportProductUrnetwork, "entries": summaries})
}

func (self *FakeSupport) serveDeskShow(w http.ResponseWriter, r *http.Request) {
	after, ok := fakeSupportAfter(w, r)
	if !ok {
		return
	}
	shown := func() *SupportDeskEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.entryWithLock(r.PathValue("id"))
		if entry == nil {
			return nil
		}
		shown := &SupportDeskEntry{
			Id: entry.text(), Network: entry.caller.networkId.String(), Product: sidecar.SupportProductUrnetwork, Tier: entry.tier,
			Status: entry.status, Seq: len(entry.events), Disclosure: entry.disclosure, Body: entry.body, Regressed: entry.isRegressed(), Events: []*SupportDeskEvent{},
		}
		if len(entry.report) != 0 {
			// the service keeps a report's own two parts, never its sender or key
			parts := struct {
				Report json.RawMessage `json:"report"`
				Client json.RawMessage `json:"client"`
			}{}
			if json.Unmarshal(entry.report, &parts) == nil {
				shown.Report, _ = json.Marshal(parts)
			}
		}
		for _, event := range entry.events {
			if int64(event.seq) <= after || self.settings.TriagePageMaxCount <= len(shown.Events) {
				continue
			}
			out := &SupportDeskEvent{
				Seq: event.seq, Type: event.kind, By: event.by, Author: event.author, Body: event.body, Note: event.note, Status: event.status,
				FixedIn: event.fixedIn, Reason: event.reason, Time: event.at,
			}
			if event.attachment != nil {
				sum := sha256.Sum256(event.attachment.Data)
				out.Attachment, out.ContentType = event.attachment.Kind, event.attachment.ContentType
				out.ByteCount, out.Sha256 = int64(len(event.attachment.Data)), hex.EncodeToString(sum[:])
			}
			shown.Events = append(shown.Events, out)
		}
		return shown
	}()
	if shown == nil {
		fakeSupportNotFound.write(w)
		return
	}
	fakeSupportWrite(w, http.StatusOK, shown)
}

// Reads a person's write strictly, false for one that names nobody.
func (self *FakeSupport) readDeskWrite(r *http.Request, write any, author *string) bool {
	data, err := io.ReadAll(r.Body)
	return err == nil && len(data) <= self.settings.BodyMaxByteCount && utf8.Valid(data) && fakeSupportDecode(data, write) == nil &&
		strings.TrimSpace(*author) != "" && fakeSupportIsPlain(*author, self.settings.TriageAuthorMaxLength)
}

// FB section 6's transitions: the event a status write makes, false for one the table does not have.
func (self *FakeSupport) transition(entry *fakeSupportEntry, write *SupportDeskWrite) (string, bool) {
	isExplained := strings.TrimSpace(write.Note) != ""
	isRelease := write.FixedIn == "next" || fakeSupportVersion.MatchString(write.FixedIn)
	if date, ok := strings.CutPrefix(write.FixedIn, "server:"); ok {
		_, err := time.Parse(time.DateOnly, date)
		isRelease = err == nil
	}
	isReason := write.Reason == "answered" || write.Reason == "thanks" || write.Reason == "not_actionable" && write.Note == ""
	switch {
	case write.To == fakeSupportFixed && (!isRelease || self.settings.FixedInMaxLength < len(write.FixedIn)),
		write.To != fakeSupportFixed && write.FixedIn != "",
		write.To == fakeSupportClosed && !isReason,
		write.To != fakeSupportClosed && write.Reason != "",
		write.To == fakeSupportWontFix && !isExplained:
		return "", false
	}
	switch entry.status {
	case fakeSupportReceived:
		return fakeSupportStatus, write.To != fakeSupportReceived && slices.Contains(fakeSupportStatuses, write.To)
	case fakeSupportInProgress:
		return fakeSupportStatus, write.To == fakeSupportFixed || write.To == fakeSupportWontFix || write.To == fakeSupportReceived && isExplained
	case fakeSupportFixed:
		if write.To == fakeSupportFixed {
			return fakeSupportFixedIn, entry.fixedIn == "next" && write.FixedIn != "next"
		}
		return fakeSupportStatus, write.To == fakeSupportInProgress && isExplained
	case fakeSupportWontFix:
		return fakeSupportStatus, isExplained && (write.To == fakeSupportInProgress || write.To == fakeSupportFixed)
	case fakeSupportClosed:
		return fakeSupportStatus, write.To == fakeSupportReceived
	}
	return "", false
}

// A person's note or status: written once under its key, and refused when the entry moved since they read it.
func (self *FakeSupport) serveDeskWrite(w http.ResponseWriter, r *http.Request) {
	entryText, writeId := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	if !fakeSupportEntryId.MatchString(entryText) {
		fakeSupportNotFound.write(w)
		return
	}
	isNote := strings.HasSuffix(r.URL.Path, "/notes")
	write := &SupportDeskWrite{}
	if !self.readDeskWrite(r, write, &write.Author) || !fakeSupportClientRef.MatchString(writeId) || write.ExpectedSeq < 1 ||
		self.settings.TextMaxByteCount < len(write.Note) || strings.ContainsRune(write.Note, 0) ||
		isNote && (strings.TrimSpace(write.Note) == "" || write.To != "" || write.FixedIn != "" || write.Reason != "") || !isNote && write.To == "" {
		fakeSupportInvalidWrite.write(w)
		return
	}
	answer, hint, refusal := func() (*fakeSupportAnswer, *FakeSupportHint, *fakeSupportRefusal) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.entryWithLock(entryText)
		if entry == nil || entry.isRemoved {
			return nil, nil, fakeSupportNotFound
		}
		for _, event := range entry.events {
			if event.writeId != writeId {
				continue
			}
			isSame := write.ExpectedSeq == event.seq-1 && write.Author == event.author && write.Note == event.note && isNote == (event.kind == fakeSupportNote) &&
				(isNote || write.To == event.status && write.Reason == event.reason && write.FixedIn == event.fixedIn)
			if !isSame {
				return nil, nil, fakeSupportConflict
			}
			return &fakeSupportAnswer{Id: entryText, Status: event.status, Seq: event.seq, IsReplayed: true, FixedIn: fakeSupportOptional(event.fixedIn), IsFinal: event.isFinal}, nil, nil
		}
		if write.ExpectedSeq != len(entry.events) {
			return nil, nil, fakeSupportConflict
		}
		event := &fakeSupportEvent{
			kind: fakeSupportNote, status: entry.status, fixedIn: entry.fixedIn, isFinal: entry.isFinal, by: "support",
			note: write.Note, author: write.Author, writeId: writeId,
		}
		if !isNote {
			kind, ok := self.transition(entry, write)
			if !ok {
				return nil, nil, fakeSupportBadTransition
			}
			event.kind, event.status, event.fixedIn, event.reason = kind, write.To, write.FixedIn, write.Reason
			event.isFinal = write.To == fakeSupportWontFix || write.To == fakeSupportClosed || write.To == fakeSupportFixed && write.FixedIn != "next"
		}
		hint := self.appendWithLock(entry, event)
		if write.Reason == "not_actionable" {
			// closed silently: nobody is woken
			hint = nil
		}
		return fakeSupportAnswerOf(entry, event.seq), hint, nil
	}()
	if refusal != nil {
		refusal.write(w)
		return
	}
	self.committed(hint)
	answer.write(w)
}

// Stops a network, or one agent of it, from sending.
func (self *FakeSupport) serveDeskPause(w http.ResponseWriter, r *http.Request) {
	pause := &SupportDeskPause{}
	if !self.readDeskWrite(r, pause, &pause.Author) {
		fakeSupportInvalidWrite.write(w)
		return
	}
	networkId, err := sidecar.ParseId(pause.Network)
	if err != nil || networkId == (sidecar.Id{}) || !fakeSupportIsPlain(pause.Agent, self.settings.NameMaxByteCount) || strings.TrimSpace(pause.Agent) != pause.Agent {
		fakeSupportInvalid("invalid_sender", "").write(w)
		return
	}
	isKnown := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.networkIds[networkId] {
			return false
		}
		self.pausedSenders[networkId.String()+"/"+pause.Agent] = true
		return true
	}()
	if !isKnown {
		fakeSupportNotFound.write(w)
		return
	}
	fakeSupportWrite(w, http.StatusOK, map[string]bool{"paused": true})
}

// Waits until the workspace holds count messages.
func (self *FakeSupport) AwaitMessages(ctx context.Context, count int) error {
	return self.party.Await(ctx, func() bool { return count <= len(self.Messages()) })
}
