//go:build !ios_extension && !sidecar_http && !js

// One-click unsubscribe (mail_unsubscribe.go) on the MailClient test world's in-memory mailbox, its messages stored by
// the real ingest from receivers' deposits, so the sealed evidence above each is ingest's own; and a list's https
// server on loopback behind a test session that stands its address in for a public one and dials only it. The route:
// a person's confirmed tap files kind 30 and sends nothing until the gate passes it, then one POST of RFC 8058's fixed
// form, kept as sent, never sent again for the same use; under the real approval gate, a person's decision spends on
// that message's action. Each refusal the design names answers its error with nothing sent and no action filed.
// Every name and address is synthetic.

package sidecar

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One request the test list's server took.
type testMailUnsubscribeRequest struct {
	method string
	path   string
	header http.Header
	form   map[string][]string
	files  int
}

// A list's unsubscribe server on loopback, answering status, and the session a fetch leaves by, which resolves every
// name to a documentation address standing for a public one and dials only the server.
type testMailUnsubscribeList struct {
	t      *testing.T
	server *httptest.Server

	stateLock sync.Mutex
	status    int
	requests  []*testMailUnsubscribeRequest
	dials     int
}

func newTestMailUnsubscribeList(t *testing.T) *testMailUnsubscribeList {
	t.Helper()
	list := &testMailUnsubscribeList{t: t, status: http.StatusOK}
	list.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		taken := &testMailUnsubscribeRequest{method: request.Method, path: request.URL.RequestURI(), header: request.Header.Clone()}
		if err := request.ParseMultipartForm(4096); err == nil {
			taken.form = request.MultipartForm.Value
			taken.files = len(request.MultipartForm.File)
		}
		list.stateLock.Lock()
		list.requests = append(list.requests, taken)
		status := list.status
		list.stateLock.Unlock()
		if status == http.StatusFound {
			writer.Header().Set("Location", "https://example.com/elsewhere")
		}
		writer.WriteHeader(status)
		io.WriteString(writer, "unsubscribed")
	}))
	t.Cleanup(list.server.Close)
	return list
}

// Sets what the server answers.
func (self *testMailUnsubscribeList) answer(status int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.status = status
}

// What the server took, in order.
func (self *testMailUnsubscribeList) taken() []*testMailUnsubscribeRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*testMailUnsubscribeRequest{}, self.requests...)
}

// How many connections the session dialed.
func (self *testMailUnsubscribeList) dialCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dials
}

// A fetcher that trusts the server's certificate, and an opener of the list's session.
func (self *testMailUnsubscribeList) egress() (*FetchClient, FetchSessionOpener, error) {
	roots := x509.NewCertPool()
	roots.AddCert(self.server.Certificate())
	client, err := NewFetchClient(&FetchClientArgs{Version: "2026.12.15-1", RootCAs: roots})
	if err != nil {
		return nil, nil, err
	}
	return client, func(ctx context.Context) (FetchSession, error) {
		return &testMailUnsubscribeSession{list: self}, nil
	}, nil
}

// The list's session: a public stand-in address for every name, and dials to the server alone.
type testMailUnsubscribeSession struct {
	list *testMailUnsubscribeList
}

// Use a fresh exit identity with a fixed country in the synthetic session.
func (self *testMailUnsubscribeSession) Exit() (Id, string) { return NewId(), "US" }

func (self *testMailUnsubscribeSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.80")}, nil
}

func (self *testMailUnsubscribeSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.list.stateLock.Lock()
	self.list.dials += 1
	self.list.stateLock.Unlock()
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.list.server.Listener.Addr().String())
}

func (self *testMailUnsubscribeSession) Close() error {
	return nil
}

// What a test message holds: its list fields, its From and its DKIM signatures.
type testMailUnsubscribeShape struct {
	list       string
	post       string
	noPost     bool
	from       string
	signatures []testMailUnsubscribeSignature
}

// One DKIM-Signature field's d=, s= and h=, its b= and bh= synthetic: reception's sealed verdict stands for them.
type testMailUnsubscribeSignature struct {
	domain   string
	selector string
	headers  string
}

// The one-click message every test starts from: a mailto and one https list URL, the post field, and one signature
// of the sender's domain over both, the one the ingest world's sealed evidence passes (testMailIngestTrailer:
// sender.example, s1, pass, and DMARC pass).
func testMailUnsubscribeDefault() *testMailUnsubscribeShape {
	return &testMailUnsubscribeShape{
		list: "<mailto:leave@sender.example?subject=unsubscribe>, <https://example.com/u/opaque-token>",
		post: mailUnsubscribeOneClick,
		from: "Ada <ada@sender.example>",
		signatures: []testMailUnsubscribeSignature{
			{domain: "sender.example", selector: "s1", headers: "from:to:subject:list-unsubscribe:list-unsubscribe-post"},
		},
	}
}

// The message's bytes as a receiver took them.
func (self *testMailUnsubscribeShape) raw(subject string) []byte {
	builder := &strings.Builder{}
	bodyHash := base64.StdEncoding.EncodeToString(make([]byte, 32))
	signature := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("synthetic signature ", 8)))
	for _, sig := range self.signatures {
		builder.WriteString("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + sig.domain + "; s=" + sig.selector +
			";\r\n\th=" + sig.headers + "; bh=" + bodyHash + ";\r\n\tb=" + signature + "\r\n")
	}
	builder.WriteString("From: " + self.from + "\r\nTo: " + testMailIngestRecipient + "\r\nSubject: " + subject + "\r\n")
	builder.WriteString("Message-ID: <" + strings.ReplaceAll(strings.ToLower(subject), " ", "-") + "@sender.example>\r\n")
	if self.list != "" {
		builder.WriteString("List-Unsubscribe: " + self.list + "\r\n")
	}
	if !self.noPost {
		builder.WriteString("List-Unsubscribe-Post: " + self.post + "\r\n")
	}
	builder.WriteString("\r\nA synthetic list message.\r\n")
	return []byte(builder.String())
}

// Sets the client's way out to list's.
func testMailUnsubscribeUse(client *MailClient, list *testMailUnsubscribeList) {
	state := client.unsubscribeState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if list == nil {
		state.egress = nil
		return
	}
	state.egress = list.egress
}

// The world with mail on, bo@ an id, the list's server as its way out, and three recent messages of shape ingested, newest first.
func newTestMailUnsubscribeWorld(t *testing.T, shape *testMailUnsubscribeShape) (*mailClientTestWorld, *testMailUnsubscribeList, MailMessageRef) {
	t.Helper()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(t.Context(), &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	list := newTestMailUnsubscribeList(t)
	testMailUnsubscribeUse(world.client, list)
	clock := &mailTestClock{now: time.UnixMilli(int64(testMailIngestReceiveMillis)).Add(time.Hour)}
	world.client.clock = clock
	world.client.partsOverride = &mailCodesTestParts{
		mailClientTestParts: &mailClientTestParts{world: world}, vaultStore: newMailVaultTestStore(),
		authority: newMailVaultTestAuthority(world.device, world.member), clock: clock,
	}
	for _, subject := range []string{"Weekly list", "Weekly list two", "Weekly list three"} {
		world.ingest.depositMessage(shape.raw(subject))
	}
	world.ingestAll(mailboxId)
	page, err := world.client.ListSelected(t.Context(), &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(page.Messages) != 3 {
		t.Fatalf("the inbox %+v, %v", page, err)
	}
	ref, err := ParseMailMessageRef(page.Messages[0].Id)
	if err != nil {
		t.Fatal(err)
	}
	return world, list, ref
}

// The kind-30 actions the world's gate was handed: creating bo@ filed its own.
func testMailUnsubscribeFiled(world *mailClientTestWorld) int {
	world.gate.stateLock.Lock()
	defer world.gate.stateLock.Unlock()
	count := 0
	for _, action := range world.gate.actions {
		if action.Kind == SidecarActionMailUnsubscribe {
			count += 1
		}
	}
	return count
}

// The Version a test build names, as the User-Agent spells it.
func testMailUnsubscribeVersion() string {
	if Version == "" {
		return fetchUserAgentDevelopmentVersion
	}
	return Version
}

// The route: a confirmed tap files kind 30 and sends nothing while a person decides; once the gate passes it, one
// POST of the fixed form with the fixed headers alone, kept as sent; the same tap again answers the recorded result
// with nothing sent again.
func TestMailUnsubscribeSendsTheFixedFormOnceApproved(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx := t.Context()
	confirmed := &MailUnsubscribeArgs{Confirmed: true}
	_, runsBefore := world.gate.counts()

	world.gate.pending = true
	pending := &ApprovalPendingError{}
	if _, err := world.client.Unsubscribe(ctx, ref, confirmed); !errors.As(err, &pending) {
		t.Fatalf("while a person decides: %v", err)
	}
	if taken := list.taken(); len(taken) != 0 || list.dialCount() != 0 {
		t.Fatalf("sent before the gate passed: %d requests, %d dials", len(taken), list.dialCount())
	}
	action := world.gate.lastAction()
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	if action.Kind != SidecarActionMailUnsubscribe || stored.Action.GetVersion() != canonicalActionVersionCompute ||
		stored.Action.GetHost() != "example.com" || stored.Action.GetUrl() != "https://example.com/u/opaque-token" ||
		len(stored.Action.GetBodySha256()) != 32 || action.RunId != nil || action.AgentId != nil || action.Risk != SidecarRiskNormal {
		t.Fatalf("the action %+v, %+v", action, stored.Action)
	}

	world.gate.pending = false
	result, err := world.client.Unsubscribe(ctx, ref, confirmed)
	if err != nil || result.State != MailUnsubscribeStateSent || result.Status != http.StatusOK {
		t.Fatalf("approved: %+v, %v", result, err)
	}
	taken := list.taken()
	if len(taken) != 1 {
		t.Fatalf("%d requests", len(taken))
	}
	request := taken[0]
	if request.method != http.MethodPost || request.path != "/u/opaque-token" || request.files != 0 ||
		len(request.form) != 1 || len(request.form["List-Unsubscribe"]) != 1 || request.form["List-Unsubscribe"][0] != "One-Click" {
		t.Errorf("the request %s %s, form %v, %d files", request.method, request.path, request.form, request.files)
	}
	if request.header.Get("User-Agent") != "ur-unsubscribe/"+testMailUnsubscribeVersion() ||
		!strings.HasPrefix(request.header.Get("Content-Type"), "multipart/form-data; boundary=") {
		t.Errorf("the headers %v", request.header)
	}
	for _, name := range []string{"Cookie", "Authorization", "Referer", "Origin"} {
		if request.header.Get(name) != "" {
			t.Errorf("the request carried %s", name)
		}
	}

	again, err := world.client.Unsubscribe(ctx, ref, confirmed)
	if err != nil || again.State != MailUnsubscribeStateSent {
		t.Fatalf("the same tap again: %+v, %v", again, err)
	}
	if taken := list.taken(); len(taken) != 1 {
		t.Errorf("the same use sent again: %d requests", len(taken))
	}
	if _, runs := world.gate.counts(); runs-runsBefore != 1 {
		t.Errorf("the effect ran %d times", runs-runsBefore)
	}
	world.gate.stateLock.Lock()
	registered := world.gate.lookups[SidecarActionMailUnsubscribe] != nil
	world.gate.stateLock.Unlock()
	if !registered {
		t.Error("kind 30's Lookup is not registered on the gate")
	}
}

// A request counts while it is on its way, and not while a person decides nor once the list answered, however it did.
func TestMailUnsubscribingCountsTheRequestOnItsWay(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	confirmed := &MailUnsubscribeArgs{Confirmed: true}
	onItsWay := []MailUnsubscribing{}
	world.client.unsubscribeState().egress = func() (*FetchClient, FetchSessionOpener, error) {
		client, open, err := list.egress()
		return client, func(ctx context.Context) (FetchSession, error) {
			noted, _ := world.client.Unsubscribing()
			onItsWay = append(onItsWay, noted)
			return open(ctx)
		}, err
	}
	noted := func(want MailUnsubscribing) {
		t.Helper()
		if got, _ := world.client.Unsubscribing(); got != want {
			t.Fatalf("noted %+v for %+v", got, want)
		}
	}
	_, changed := world.client.Unsubscribing()
	world.gate.pending = true
	if _, err := world.client.Unsubscribe(t.Context(), ref, confirmed); err == nil {
		t.Fatal("sent while a person decides")
	}
	noted(MailUnsubscribing{})
	world.gate.pending = false
	list.answer(http.StatusInternalServerError)
	if _, err := world.client.Unsubscribe(t.Context(), ref, confirmed); err != nil {
		t.Fatal(err)
	}
	if len(onItsWay) != 1 || onItsWay[0] != (MailUnsubscribing{Running: 1, Started: 1}) {
		t.Fatalf("while it was sent: %+v", onItsWay)
	}
	select {
	case <-changed:
	default:
		t.Fatal("the request was not told of")
	}
	noted(MailUnsubscribing{Started: 1})
}

// A redirect or permanent refusal stops. A temporary failure waits for another exit.
func TestMailUnsubscribeRetriesOnlyTransientFailures(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusNotFound, http.StatusInternalServerError} {
		world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
		list.answer(status)
		result, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true})
		want := MailUnsubscribeStateRefused
		if status == http.StatusInternalServerError {
			want = MailUnsubscribeStateQueued
		}
		if err != nil || result.State != want || result.Status != status {
			t.Errorf("status %d: %+v, %v", status, result, err)
		}
		if taken := list.taken(); len(taken) != 1 {
			t.Errorf("status %d: %d requests", status, len(taken))
		}
	}
}

// Each refusal the design names, with nothing filed at the gate and nothing dialed.
func TestMailUnsubscribeRefusesBeforeAnythingLeaves(t *testing.T) {
	refusals := []struct {
		name  string
		shape func(shape *testMailUnsubscribeShape)
		want  error
	}{
		{name: "no list field", shape: func(shape *testMailUnsubscribeShape) { shape.list = "" }, want: ErrMailUnsubscribeHeader},
		{name: "no post field", shape: func(shape *testMailUnsubscribeShape) {
			shape.noPost = true
			shape.list = "<https://example.com/confirm>"
		}, want: ErrMailUnsubscribeHeader},
		{name: "another post value", shape: func(shape *testMailUnsubscribeShape) { shape.post = "List-Unsubscribe=Yes" }, want: ErrMailUnsubscribeHeader},
		{name: "an http link", shape: func(shape *testMailUnsubscribeShape) { shape.list = "<http://example.com/u/opaque-token>" }, want: ErrMailUnsubscribeTarget},
		{name: "ambiguous mailto addresses", shape: func(shape *testMailUnsubscribeShape) {
			shape.list = "<mailto:one@sender.example>, <mailto:two@sender.example>"
		}, want: ErrMailUnsubscribeTarget},
		{name: "two https links", shape: func(shape *testMailUnsubscribeShape) {
			shape.list = "<https://example.com/u/one>, <https://example.com/u/two>"
		}, want: ErrMailUnsubscribeTarget},
		{name: "a loopback host", shape: func(shape *testMailUnsubscribeShape) { shape.list = "<https://127.0.0.1/u/opaque-token>" }, want: ErrMailUnsubscribeTarget},
		{name: "a private address", shape: func(shape *testMailUnsubscribeShape) { shape.list = "<https://10.0.0.7/u/opaque-token>" }, want: ErrMailUnsubscribeTarget},
		{name: "localhost", shape: func(shape *testMailUnsubscribeShape) { shape.list = "<https://localhost/u/opaque-token>" }, want: ErrMailUnsubscribeTarget},
		{name: "credentials in the URL", shape: func(shape *testMailUnsubscribeShape) { shape.list = "<https://user:pass@example.com/u>" }, want: ErrMailUnsubscribeTarget},
		{name: "no signature", shape: func(shape *testMailUnsubscribeShape) { shape.signatures = nil }, want: ErrMailUnsubscribeSignature},
		{name: "a signature not over the post field", shape: func(shape *testMailUnsubscribeShape) {
			shape.signatures[0].headers = "from:to:subject:list-unsubscribe"
		}, want: ErrMailUnsubscribeSignature},
		{name: "an unrelated domain's signature", shape: func(shape *testMailUnsubscribeShape) {
			shape.signatures[0].domain = "other.example"
		}, want: ErrMailUnsubscribeSignature},
		{name: "a passing signature not aligned with From", shape: func(shape *testMailUnsubscribeShape) {
			shape.from = "Ada <ada@elsewhere.example>"
		}, want: ErrMailUnsubscribeSignature},
		{name: "two signatures of the same d= and s=", shape: func(shape *testMailUnsubscribeShape) {
			shape.signatures = append(shape.signatures, testMailUnsubscribeSignature{
				domain: "sender.example", selector: "s1", headers: "from:to:subject",
			})
		}, want: ErrMailUnsubscribeSignature},
	}
	for _, refusal := range refusals {
		shape := testMailUnsubscribeDefault()
		refusal.shape(shape)
		world, list, ref := newTestMailUnsubscribeWorld(t, shape)
		_, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true})
		if !errors.Is(err, refusal.want) {
			t.Errorf("%s: %v", refusal.name, err)
		}
		if actions := testMailUnsubscribeFiled(world); actions != 0 || len(list.taken()) != 0 || list.dialCount() != 0 {
			t.Errorf("%s: %d actions, %d requests, %d dials", refusal.name, actions, len(list.taken()), list.dialCount())
		}
	}

	// a tap that is not confirmed reads nothing
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	for _, args := range []*MailUnsubscribeArgs{nil, {}} {
		if _, err := world.client.Unsubscribe(t.Context(), ref, args); !errors.Is(err, ErrMailUnsubscribeConfirmation) {
			t.Errorf("unconfirmed: %v", err)
		}
	}
	// a message the person calls spam
	if _, err := world.client.SetMessageFlags(t.Context(), []MailMessageRef{ref}, &MailInboxFlags{Verdict: MailInboxVerdictSpam}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true}); !errors.Is(err, ErrMailUnsubscribeScope) {
		t.Errorf("spam: %v", err)
	}
	if actions := testMailUnsubscribeFiled(world); actions != 0 || len(list.taken()) != 0 {
		t.Errorf("unconfirmed or spam: %d actions, %d requests", actions, len(list.taken()))
	}
}

// A message at a burner's name, a category's, is never unsubscribed from, nor one with no sealed evidence, whose
// DMARC failed, or that a member signed.
func TestMailUnsubscribeScopeHoldsToInboxesWithEvidence(t *testing.T) {
	for _, change := range []struct {
		name  string
		entry func(entry *protocol.IndexEntry)
		want  error
	}{
		{name: "a burner's category", entry: func(entry *protocol.IndexEntry) { entry.Address = testMailInboxBurnerAddress }, want: ErrMailUnsubscribeScope},
		{name: "no evidence", entry: func(entry *protocol.IndexEntry) {
			entry.AuthResults = &protocol.MailAuthResults{EvidenceUnavailable: true}
		}, want: ErrMailUnsubscribeSignature},
		{name: "DMARC failed", entry: func(entry *protocol.IndexEntry) {
			entry.AuthResults = &protocol.MailAuthResults{Dkim: protocol.DkimVerdict_DKIM_PASS, Dmarc: protocol.DmarcVerdict_DMARC_FAIL}
		}, want: ErrMailUnsubscribeSignature},
		{name: "member-signed", entry: func(entry *protocol.IndexEntry) { entry.TlsLabel = protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED }, want: ErrMailUnsubscribeScope},
	} {
		entry := testMailInboxEntry(1, testMailIngestRecipient, 10)
		entry.AuthResults = &protocol.MailAuthResults{Dkim: protocol.DkimVerdict_DKIM_PASS, Dmarc: protocol.DmarcVerdict_DMARC_PASS}
		change.entry(entry)
		world, _ := newTestMailInboxWorld(t, entry)
		list := newTestMailUnsubscribeList(t)
		testMailUnsubscribeUse(world.client, list)
		ref := MailMessageRef{Month: MailYearMonthOf(entry.GetTime()), Id: testMailId(1)}
		if _, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true}); !errors.Is(err, change.want) {
			t.Errorf("%s: %v", change.name, err)
		}
		if actions := testMailUnsubscribeFiled(world); actions != 0 || len(list.taken()) != 0 {
			t.Errorf("%s: %d actions, %d requests", change.name, actions, len(list.taken()))
		}
	}
}

// With no egress on the device the call fails closed before anything is filed.
func TestMailUnsubscribeWithNoEgressFailsClosed(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	testMailUnsubscribeUse(world.client, nil)
	if _, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true}); !errors.Is(err, ErrMailUnsubscribeEgress) {
		t.Errorf("no egress: %v", err)
	}
	if actions := testMailUnsubscribeFiled(world); actions != 0 || len(list.taken()) != 0 {
		t.Errorf("%d actions, %d requests", actions, len(list.taken()))
	}
}

// Only ingest's own field counts: the evidence it renders reads as its passes, while a failed DMARC, a field in
// another shape, a quoted signer or a prefix that opens with another field reads as none.
func TestMailUnsubscribeReadsOnlyIngestsSealedField(t *testing.T) {
	message := testMailUnsubscribeDefault().raw("Weekly list")
	trailer := testMailIngestTrailer(NewId(), message)
	passes, ok := mailUnsubscribeSealedPasses(MailIngestHeaders(trailer, NewId(), "sender.example"))
	if !ok || len(passes) != 1 || passes[0] != (mailUnsubscribeSigner{domain: "sender.example", selector: "s1"}) {
		t.Fatalf("ingest's own field: %v, %t", passes, ok)
	}
	trailer.Evidence.Dmarc.Result = protocol.DmarcVerdict_DMARC_FAIL
	if _, ok := mailUnsubscribeSealedPasses(MailIngestHeaders(trailer, NewId(), "sender.example")); ok {
		t.Error("a failed DMARC read as passing")
	}
	for name, forged := range map[string]string{
		"another field first": "Received: from x\r\nAuthentication-Results: mx.acme.root.example;\r\n\tdkim=pass header.d=sender.example header.s=s1;\r\n\tdmarc=pass\r\n",
		"one line":            "Authentication-Results: mx.acme.root.example; dkim=pass header.d=sender.example header.s=s1; dmarc=pass\r\n",
		"a quoted signer":     "Authentication-Results: mx.acme.root.example;\r\n\tdkim=pass header.d=\"sender.example\" header.s=s1;\r\n\tdmarc=pass\r\n",
		"no field end":        "Authentication-Results: mx.acme.root.example;\r\n\tdkim=pass header.d=sender.example header.s=s1;\r\n\tdmarc=pass",
	} {
		if passes, ok := mailUnsubscribeSealedPasses([]byte(forged)); ok {
			t.Errorf("%s read as %v", name, passes)
		}
	}
}

// The action binds the message and the destination: the same message rebuilds it byte for byte, and another URL,
// another stored message or another repo is another action.
func TestMailUnsubscribeActionBindsMessageAndDestination(t *testing.T) {
	fetcher := &FetchClient{settings: DefaultFetchSettings()}
	target, err := fetcher.checkUrl("https://example.com/u/opaque-token")
	if err != nil {
		t.Fatal(err)
	}
	changedTarget, err := fetcher.checkUrl("https://example.com/u/changed")
	if err != nil {
		t.Fatal(err)
	}
	prepared := &mailUnsubscribePrepared{target: target, storedSha256: make([]byte, 32), host: "example.com"}
	ref := MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: testMailId(1)}
	repoId := evsTestId("mailbox")
	first, err := mailUnsubscribeAction(repoId, ref, prepared)
	if err != nil {
		t.Fatal(err)
	}
	again, err := mailUnsubscribeAction(repoId, ref, prepared)
	if err != nil || string(first.Bytes) != string(again.Bytes) {
		t.Fatalf("rebuilt: %v", err)
	}
	for name, other := range map[string]func() (*StoredCanonicalAction, error){
		"another URL": func() (*StoredCanonicalAction, error) {
			return mailUnsubscribeAction(repoId, ref, &mailUnsubscribePrepared{target: changedTarget, storedSha256: make([]byte, 32), host: "example.com"})
		},
		"another stored message": func() (*StoredCanonicalAction, error) {
			return mailUnsubscribeAction(repoId, ref, &mailUnsubscribePrepared{target: target, storedSha256: append(make([]byte, 31), 1), host: "example.com"})
		},
		"another repo": func() (*StoredCanonicalAction, error) {
			return mailUnsubscribeAction(evsTestId("group"), ref, prepared)
		},
	} {
		stored, err := other()
		if err != nil || string(stored.Bytes) == string(first.Bytes) {
			t.Errorf("%s: the same action, %v", name, err)
		}
	}
}

// Under the real approval gate (I-8): the tap files a request, a person approves it on another device, and the next
// tap spends it, one POST, one use.
func TestMailUnsubscribeSpendsAPersonsApproval(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	approvals := newTestApprovalWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	rebound := *binding
	rebound.Gate = &testMailUnsubscribeApprovalGate{world: approvals}
	world.client.Bind(&rebound)
	ctx := t.Context()
	confirmed := &MailUnsubscribeArgs{Confirmed: true}

	_, err = world.client.Unsubscribe(ctx, ref, confirmed)
	request := approvals.pendingRequest(err)
	if SidecarActionKind(request.Action.Action.GetKind()) != SidecarActionMailUnsubscribe || len(list.taken()) != 0 {
		t.Fatalf("the request's kind %d, %d requests", request.Action.Action.GetKind(), len(list.taken()))
	}
	approvals.log.putDecision(request.ApprovalId(), approvals.approve(request))
	if err := approvals.inbox.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	result, err := world.client.Unsubscribe(ctx, ref, confirmed)
	if err != nil || result.State != MailUnsubscribeStateSent {
		t.Fatalf("approved: %+v, %v", result, err)
	}
	if taken := list.taken(); len(taken) != 1 || taken[0].method != http.MethodPost {
		t.Fatalf("%d requests", len(taken))
	}
	if reserves := approvals.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Errorf("%d uses reserved", len(reserves))
	}
}

// The approval world's gate as MailConfigGate, its Lookups the world's.
type testMailUnsubscribeApprovalGate struct {
	world *testApprovalWorld
}

func (self *testMailUnsubscribeApprovalGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.world.gate.Authorize(ctx, action, decision)
}

func (self *testMailUnsubscribeApprovalGate) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	self.world.lookups[kind] = lookup
	return func() {
		delete(self.world.lookups, kind)
	}
}

// An approver's card for kind 30 shows the whole URL, its host in punycode and what approving sends, and takes an
// approval; one whose host is not its URL's takes none.
func TestMailUnsubscribeCardShowsTheDestination(t *testing.T) {
	fetcher := &FetchClient{settings: DefaultFetchSettings()}
	target, err := fetcher.checkUrl("https://bücher.example/u/opaque-token")
	if err != nil {
		t.Fatal(err)
	}
	ref := MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: testMailId(1)}
	prepared := &mailUnsubscribePrepared{target: target, storedSha256: make([]byte, 32), host: "xn--bcher-kva.example"}
	stored, err := mailUnsubscribeAction(evsTestId("mailbox"), ref, prepared)
	if err != nil {
		t.Fatal(err)
	}
	render := testComputeRender(t, stored, nil)
	if !render.Whole() || !strings.Contains(render.Text(), "url.host: xn--bcher-kva.example") ||
		!strings.Contains(render.Meaning, "Unsubscribe from the list at host xn--bcher-kva.example") ||
		!strings.Contains(render.Meaning, "List-Unsubscribe=One-Click to https://xn--bcher-kva.example/u/opaque-token") {
		t.Fatalf("the card:\n%s\n%s", render.Text(), render.Meaning)
	}
	mismatched := proto.Clone(stored.Action).(*protocol.CanonicalAction)
	mismatched.Host = "other.example"
	if render := testComputeRender(t, testComputeBuilt(t, mismatched, nil), nil); render.Whole() {
		t.Errorf("a host that is not the URL's takes an approval:\n%s", render.Text())
	}
}

// A standalone B19 approval creates the same bounded claim as the wizard before opening any egress.
func TestMailUnsubscribeStandaloneUsesTheMailboxClaimTimeout(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	vault, err := world.client.Vault()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultMailVaultSettings()
	settings.Block.ClaimTimeout = 37 * time.Second
	vault.settings = settings
	now := world.client.clock.Now()
	sawClaim := make(chan bool, 1)
	state := world.client.unsubscribeState()
	state.stateLock.Lock()
	state.egress = func() (*FetchClient, FetchSessionOpener, error) {
		fetch, open, err := list.egress()
		if err != nil {
			return nil, nil, err
		}
		return fetch, func(ctx context.Context) (FetchSession, error) {
			book, err := world.client.blockBook(ctx)
			if err != nil {
				return nil, err
			}
			for _, job := range book.decisions {
				if job.Claim == world.client.sidecarId && job.ClaimUntil == now.Add(settings.Block.ClaimTimeout).UnixMilli() {
					select {
					case sawClaim <- true:
					default:
					}
				}
			}
			return open(ctx)
		}, nil
	}
	state.stateLock.Unlock()
	if _, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sawClaim:
	default:
		t.Fatal("no claim under this mailbox's schedule before opening egress")
	}
}

// A use of the gate's record says when the list was asked; one that ran for this call does not.
func TestMailUnsubscribeSaysWhenTheListWasAskedBefore(t *testing.T) {
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	for _, test := range []struct {
		recorded time.Time
		want     int64
	}{{}, {recorded: at, want: at.UnixMilli()}} {
		result, err := mailUnsubscribeOutcome(&SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(MailUnsubscribeStateSent + ":200"),
			RecordedTime: test.recorded})
		if err != nil || result.State != MailUnsubscribeStateSent || result.AskedBeforeMillis != test.want {
			t.Errorf("recorded at %s: %+v, %v", test.recorded, result, err)
		}
	}
}
