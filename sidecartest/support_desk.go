// A person at URnetwork's support workspace, as their tool calls the service (FEEDBACK-SYSTEM.md sections 6 and 12):
// lists the items, reads one, replies, moves its status and pauses a sender, under the workspace's own credential and
// the person's name. It speaks the triage routes alone, so the same desk works against FakeSupport (its Desk) and
// against the real server/feedback, which is how a case qualifies the service apart from the fake.
//
// A write names the seq the person read last, and a new key each time, so one that lost a race fails with
// ErrSupportDeskRefused and its code rather than overwriting. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// The service refused a person's call: SupportDeskError holds its status and code.
var ErrSupportDeskRefused = errors.New("support desk: the service refused")

type SupportDeskError struct {
	Status int
	Code   string
}

func (self *SupportDeskError) Error() string {
	return fmt.Sprintf("%v: %d %s", ErrSupportDeskRefused, self.Status, self.Code)
}

func (self *SupportDeskError) Unwrap() error {
	return ErrSupportDeskRefused
}

type SupportDeskArgs struct {
	HttpClient *http.Client
	// The service's origin, https://support.example.
	Origin string
	// The workspace's credential, 32 bytes as unpadded base64url. NewSupportDeskCredential makes one.
	Credential string
	// The person's name, which the service keeps and never shows a customer.
	Author string
}

// A credential for a service under test, and the digest that service is configured with.
func NewSupportDeskCredential() (credential string, digest []byte, returnErr error) {
	key := make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(key)
	return base64.RawURLEncoding.EncodeToString(key), sum[:], nil
}

// One line of the workspace's list.
type SupportDeskSummary struct {
	Id      string    `json:"id"`
	Status  string    `json:"status"`
	Seq     int       `json:"seq"`
	Tier    string    `json:"tier"`
	Updated time.Time `json:"updated"`
	// a report that came again from a release at or past its fix (FEEDBACK-SYSTEM.md section 6)
	Regressed bool `json:"regressed,omitempty"`
}

// One event as the workspace sees it.
type SupportDeskEvent struct {
	Seq         int             `json:"seq"`
	Type        string          `json:"type"`
	By          string          `json:"by"`
	Author      string          `json:"author,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
	Note        string          `json:"note,omitempty"`
	Status      string          `json:"status"`
	FixedIn     string          `json:"fixed_in,omitempty"`
	Reason      string          `json:"reason,omitempty"`
	Attachment  string          `json:"attachment,omitempty"`
	ContentType string          `json:"content_type,omitempty"`
	ByteCount   int64           `json:"bytes,omitempty"`
	Sha256      string          `json:"sha256,omitempty"`
	Time        time.Time       `json:"at"`
}

// One item with its events: Body for a message, Report for an automatic report.
type SupportDeskEntry struct {
	Id         string              `json:"id"`
	Network    string              `json:"network"`
	Product    string              `json:"product"`
	Tier       string              `json:"tier"`
	Status     string              `json:"status"`
	Seq        int                 `json:"seq"`
	Disclosure int                 `json:"disclosure"`
	Body       json.RawMessage     `json:"body,omitempty"`
	Report     json.RawMessage     `json:"report,omitempty"`
	Regressed  bool                `json:"regressed,omitempty"`
	Events     []*SupportDeskEvent `json:"events"`
}

// A note or a status write as the service takes it.
type SupportDeskWrite struct {
	Author      string `json:"author"`
	ExpectedSeq int    `json:"expected_seq"`
	Note        string `json:"note,omitempty"`
	To          string `json:"to,omitempty"`
	FixedIn     string `json:"fixed_in,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// A pause of a network, or of one agent in it.
type SupportDeskPause struct {
	Network string `json:"network"`
	Agent   string `json:"agent,omitempty"`
	Author  string `json:"author"`
}

// What a write came to.
type SupportDeskAnswer struct {
	Id         string `json:"id"`
	Status     string `json:"status"`
	Seq        int    `json:"seq"`
	IsReplayed bool   `json:"replayed"`
	IsFinal    bool   `json:"final"`
}

type SupportDesk struct {
	args *SupportDeskArgs
}

func NewSupportDesk(args *SupportDeskArgs) *SupportDesk {
	return &SupportDesk{args: args}
}

// Every item in status, or in any with "", page by page.
func (self *SupportDesk) List(ctx context.Context, status string) ([]*SupportDeskSummary, error) {
	query := url.Values{}
	if status != "" {
		query.Set("status", status)
	}
	return self.list(ctx, query)
}

// Every fixed item whose failure came back from its fix or a later release, page by page.
func (self *SupportDesk) Regressed(ctx context.Context) ([]*SupportDeskSummary, error) {
	return self.list(ctx, url.Values{"regressed": {"true"}})
}

func (self *SupportDesk) list(ctx context.Context, query url.Values) ([]*SupportDeskSummary, error) {
	summaries := []*SupportDeskSummary{}
	after := ""
	for {
		page := struct {
			Entries []*SupportDeskSummary `json:"entries"`
		}{}
		if after != "" {
			query.Set("after", after)
		}
		if err := self.call(ctx, http.MethodGet, "/v1/triage/entries?"+query.Encode(), "", nil, &page); err != nil {
			return nil, err
		}
		if len(page.Entries) == 0 {
			return summaries, nil
		}
		summaries = append(summaries, page.Entries...)
		after = page.Entries[len(page.Entries)-1].Id
	}
}

// One item whole, its events from every page.
func (self *SupportDesk) Show(ctx context.Context, entry string) (*SupportDeskEntry, error) {
	var shown *SupportDeskEntry
	after := 0
	for {
		page := &SupportDeskEntry{}
		if err := self.call(ctx, http.MethodGet, "/v1/triage/entries/"+url.PathEscape(entry)+"?after="+strconv.Itoa(after), "", nil, page); err != nil {
			return nil, err
		}
		if shown == nil {
			shown = page
		} else {
			shown.Status, shown.Seq = page.Status, page.Seq
			shown.Events = append(shown.Events, page.Events...)
		}
		if len(page.Events) == 0 || page.Seq <= page.Events[len(page.Events)-1].Seq {
			return shown, nil
		}
		after = page.Events[len(page.Events)-1].Seq
	}
}

// Replies to entry, which wakes its sender's devices and changes no status.
func (self *SupportDesk) Reply(ctx context.Context, entry string, note string) (*SupportDeskAnswer, error) {
	return self.write(ctx, entry, "notes", &SupportDeskWrite{Note: note})
}

// Moves entry to in_progress, received or wont_fix, with the note the table asks for.
func (self *SupportDesk) SetStatus(ctx context.Context, entry string, to string, note string) (*SupportDeskAnswer, error) {
	return self.write(ctx, entry, "status", &SupportDeskWrite{To: to, Note: note})
}

// Marks entry fixed in a release, "next" or server:<date>.
func (self *SupportDesk) MarkFixed(ctx context.Context, entry string, fixedIn string, note string) (*SupportDeskAnswer, error) {
	return self.write(ctx, entry, "status", &SupportDeskWrite{To: "fixed", FixedIn: fixedIn, Note: note})
}

// Closes entry as answered, thanks or, silently, not_actionable.
func (self *SupportDesk) CloseEntry(ctx context.Context, entry string, reason string, note string) (*SupportDeskAnswer, error) {
	return self.write(ctx, entry, "status", &SupportDeskWrite{To: "closed", Reason: reason, Note: note})
}

// Stops networkId's messages, or one agent's when it names one.
func (self *SupportDesk) Pause(ctx context.Context, networkId string, agent string) error {
	return self.call(ctx, http.MethodPost, "/v1/triage/pause", "", &SupportDeskPause{Network: networkId, Agent: agent, Author: self.args.Author}, &struct{}{})
}

// Reads entry's place, then writes over exactly that place.
func (self *SupportDesk) write(ctx context.Context, entry string, route string, write *SupportDeskWrite) (*SupportDeskAnswer, error) {
	shown, err := self.Show(ctx, entry)
	if err != nil {
		return nil, err
	}
	write.ExpectedSeq = shown.Seq
	return self.Write(ctx, entry, route, "", write)
}

// A write as a test spells it out: route is notes or status, writeId the key a repeat names again, "" for a new one,
// and ExpectedSeq the place the person believed the item was at.
func (self *SupportDesk) Write(ctx context.Context, entry string, route string, writeId string, write *SupportDeskWrite) (*SupportDeskAnswer, error) {
	if writeId == "" {
		key := make([]byte, 16)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		writeId = hex.EncodeToString(key)
	}
	writeCopy := *write
	if writeCopy.Author == "" {
		writeCopy.Author = self.args.Author
	}
	answer := &SupportDeskAnswer{}
	if err := self.call(ctx, http.MethodPost, "/v1/triage/entries/"+url.PathEscape(entry)+"/"+route, writeId, &writeCopy, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// One call under the workspace's credential, its answer decoded, or a SupportDeskError.
func (self *SupportDesk) call(ctx context.Context, method string, path string, writeId string, body any, answer any) error {
	data := []byte{}
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		data = encoded
	}
	request, err := http.NewRequestWithContext(ctx, method, self.args.Origin+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Triage "+self.args.Credential)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if writeId != "" {
		request.Header.Set("Idempotency-Key", writeId)
	}
	response, err := self.args.HttpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || 300 <= response.StatusCode {
		refusal := struct {
			Error string `json:"error"`
		}{}
		json.Unmarshal(encoded, &refusal)
		return &SupportDeskError{Status: response.StatusCode, Code: refusal.Error}
	}
	return json.Unmarshal(encoded, answer)
}
