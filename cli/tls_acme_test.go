// ur tls account (TLS-M6-05; DESIGN-DETAILS 17.2.13): status prints each account the daemon answers; create shows the
// CA's terms, needs --agree-tos and a yes on the terminal before its confirmed call, and prints the CAA records to
// publish; roll needs a yes and says when no change is due; and the daemon's methods refuse while no ACME directory is
// configured, before any CA or evs is reached. The daemon here is scripted; Pebble's runs are tls_acme_pebble_test.go.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One account as the scripted daemon answers it.
func testUrTlsAccountView() *urTlsAccountView {
	return &urTlsAccountView{
		Domain:     "customer.example",
		Ca:         "letsencrypt",
		AccountUri: "https://ca.example/acct/1",
		KeySeq:     2,
		KeyRepoId:  sidecar.NewId().String(),
		HeldKeySeq: 2,
		WorkCount:  3,
		AcmeName:   "abcdefghij.acme.sidecar.example",
	}
}

func TestUrTlsAccountStatusPrintsEachAccount(t *testing.T) {
	daemon := &testUrBridgeDaemon{}
	view := testUrTlsAccountView()
	due := testUrTlsAccountView()
	due.Domain = "other.example"
	due.RolloverDue = true
	due.MayRoll = true
	due.HoldNewMs = 90 * 1000
	cli, out, _ := startTestUrSocketCli(t, daemon.method(urMethodTlsAccountStatus, false, func(callCount int) (any, error) {
		return &urTlsAccountStatusReply{Accounts: []*urTlsAccountView{view, due}}, nil
	}))
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "status", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	printed := out.String()
	for _, want := range []string{
		"customer.example\n", "account   https://ca.example/acct/1 at letsencrypt, key 2", "this desktop holds key 2",
		"work      3 rows", "_acme-challenge.<host> CNAME abcdefghij.acme.sidecar.example",
		"a key change is due: ur tls account roll other.example", "held by the CA: renewals only for 2 min",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	calls, confirmed := daemon.calls()
	params := &urTlsAccountParams{}
	if len(calls) != 1 || confirmed[0] || json.Unmarshal(calls[0], params) != nil || params.Network != "acme" || params.Domain != "" {
		t.Fatalf("the call: %d, %v, %+v", len(calls), confirmed, params)
	}
}

// create shows the terms and asks for --agree-tos, asks on the terminal, files only a confirmed call, and prints the
// CAA records; an account the domain already has is printed and refused.
func TestUrTlsAccountCreateNeedsTheTermsAndAYes(t *testing.T) {
	statusDaemon := &testUrBridgeDaemon{}
	createDaemon := &testUrBridgeDaemon{}
	view := testUrTlsAccountView()
	repoId := sidecar.NewId()
	cli, out, _ := startTestUrSocketCli(t,
		statusDaemon.method(urMethodTlsAccountStatus, false, func(callCount int) (any, error) {
			return &urTlsAccountStatusReply{Accounts: []*urTlsAccountView{}, TermsOfService: "https://ca.example/terms"}, nil
		}),
		createDaemon.method(urMethodTlsAccountCreate, true, func(callCount int) (any, error) {
			return &urTlsAccountCreateReply{Account: view, RepoId: repoId.String(), RepoCreated: true}, nil
		}),
	)
	// no --agree-tos: the terms printed, nothing filed
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "create", "Customer.Example."}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "the CA's terms of service: https://ca.example/terms") {
		t.Fatalf("no terms in: %s", out.String())
	}
	// a no on the terminal: nothing filed
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "create", "customer.example", "--agree-tos"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if calls, _ := createDaemon.calls(); len(calls) != 0 {
		t.Fatalf("%d creates after a no", len(calls))
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	out.Reset()
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "create", "customer.example", "--agree-tos"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	calls, confirmed := createDaemon.calls()
	params := &urTlsAccountParams{}
	if len(calls) != 1 || !confirmed[0] || json.Unmarshal(calls[0], params) != nil || params.Domain != "customer.example" || !params.AgreeTos {
		t.Fatalf("the create: %d, %v, %+v", len(calls), confirmed, params)
	}
	printed := out.String()
	for _, want := range []string{
		"made your secret repo " + repoId.String(),
		`customer.example. CAA 0 issue "letsencrypt.org; accounturi=https://ca.example/acct/1"`,
		`customer.example. CAA 0 issuewild ";"`,
		"share secret repo " + repoId.String() + " with the ordering desktops' users",
	} {
		if !strings.Contains(printed, want) {
			t.Fatalf("no %q in: %s", want, printed)
		}
	}
	// a domain that has its account: printed and refused, nothing filed
	existsDaemon := &testUrBridgeDaemon{}
	refusedDaemon := &testUrBridgeDaemon{}
	cli, out, _ = startTestUrSocketCli(t,
		existsDaemon.method(urMethodTlsAccountStatus, false, func(callCount int) (any, error) {
			return &urTlsAccountStatusReply{Accounts: []*urTlsAccountView{view}}, nil
		}),
		refusedDaemon.method(urMethodTlsAccountCreate, true, func(callCount int) (any, error) {
			return nil, errors.New("no create here")
		}),
	)
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "create", "customer.example", "--agree-tos"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if calls, _ := refusedDaemon.calls(); len(calls) != 0 {
		t.Fatalf("a create for a domain that has an account")
	}
	if !strings.Contains(out.String(), "account   https://ca.example/acct/1") {
		t.Fatalf("the standing account not printed: %s", out.String())
	}
	// its records are what a run whose answer was lost never printed
	if !strings.Contains(out.String(), `customer.example. CAA 0 issue "letsencrypt.org; accounturi=https://ca.example/acct/1"`) {
		t.Errorf("no CAA records for the standing account: %s", out.String())
	}
}

func TestUrTlsAccountRollSaysWhatItDid(t *testing.T) {
	for _, step := range []struct {
		reply *urTlsAccountRollReply
		code  int
		want  string
	}{
		{reply: &urTlsAccountRollReply{}, code: urExitOk, want: "no key change is due for customer.example"},
		{reply: &urTlsAccountRollReply{Due: true}, code: urExitFailed, want: "which this desktop may not make"},
		{reply: &urTlsAccountRollReply{Due: true, MayRoll: true, Rolled: true, Account: &urTlsAccountView{KeySeq: 3}}, code: urExitOk, want: "the account key of customer.example changed: key 3"},
	} {
		daemon := &testUrBridgeDaemon{}
		cli, out, _ := startTestUrSocketCli(t, daemon.method(urMethodTlsAccountRoll, true, func(callCount int) (any, error) {
			return step.reply, nil
		}))
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(context.Background(), []string{"ur", "tls", "account", "roll", "customer.example"}); code != step.code {
			t.Fatalf("%+v: exit %d", step.reply, code)
		}
		if !strings.Contains(out.String(), step.want) {
			t.Fatalf("no %q in: %s", step.want, out.String())
		}
		if calls, confirmed := daemon.calls(); len(calls) != 1 || !confirmed[0] {
			t.Fatalf("the roll: %d, %v", len(calls), confirmed)
		}
	}
	// a no on the terminal files nothing
	daemon := &testUrBridgeDaemon{}
	cli, _, _ := startTestUrSocketCli(t, daemon.method(urMethodTlsAccountRoll, true, func(callCount int) (any, error) {
		return &urTlsAccountRollReply{}, nil
	}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if code := cli.main(context.Background(), []string{"ur", "tls", "account", "roll", "customer.example"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if calls, _ := daemon.calls(); len(calls) != 0 {
		t.Fatalf("a roll after a no")
	}
}

// With no ACME directory configured, every account method refuses before it reaches a Sidecar, a CA or evs; create
// and roll are a person's, confirmed, and create refuses terms not agreed first.
func TestUrTlsAccountMethodsRefuseWithNoDirectory(t *testing.T) {
	if urDesktopTlsSettings().DirectoryUrl == "" {
		t.Fatal("the stock daemon needs its ACME directory")
	}
	methods := urTlsAccountMethods(&urDaemonNetwork{})
	if len(methods) != 3 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		if !method.Network || method.Confirm != (method.Name != urMethodTlsAccountStatus) {
			t.Fatalf("%s: network %v, confirm %v", method.Name, method.Network, method.Confirm)
		}
		params := json.RawMessage(`{"domain":"customer.example","agree_tos":true}`)
		if _, err := method.Handler(context.Background(), &sidecar.DaemonCall{Params: params, Confirmed: true}); !errors.Is(err, errUrTlsNoDirectory) {
			t.Fatalf("%s: %v", method.Name, err)
		}
	}
	for _, method := range methods {
		if method.Name != urMethodTlsAccountCreate {
			continue
		}
		if _, err := method.Handler(context.Background(), &sidecar.DaemonCall{Params: json.RawMessage(`{"domain":"customer.example"}`), Confirmed: true}); !errors.Is(err, errUrTlsTermsNotAgreed) {
			t.Fatalf("terms not agreed: %v", err)
		}
	}
	if methods := urTlsAccountMethods(nil); methods != nil {
		t.Fatalf("methods on a target that hosts no Sidecar")
	}
}

func TestUrDesktopTlsReservesItsDaemonListeners(t *testing.T) {
	listeners := []sidecar.DaemonLocalListenerStatus{{Addresses: []string{"127.0.0.1:18001", "[::1]:18001", "[::1]:18002"}}}
	if got := urTlsDaemonPorts(listeners); !slices.Equal(got, []int{18001, 18002}) {
		t.Fatalf("reserved daemon ports: %v", got)
	}
}

// Only a path read as holding nothing is an absent key file, which a creation may write over: a store that does not
// answer and a file past its bound are ones this desktop cannot read, and no answer names the path.
func TestUrTlsKeyFileIsAbsentOnlyWhereNoneStands(t *testing.T) {
	path := sidecar.TlsCustomKeyFilePath("customer.example")
	for _, row := range []struct {
		err    error
		absent bool
	}{
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsPathAbsent), absent: true},
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsErased), absent: true},
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsObjectMissing)},
		{err: fmt.Errorf("read %s: %w", path, context.DeadlineExceeded)},
		{err: errUrTlsKeyFileSize},
	} {
		answer := urTlsKeyFileUnread(row.err)
		if !errors.Is(answer, sidecar.ErrTlsCustomKeyUnavailable) || errors.Is(answer, sidecar.ErrTlsCustomKeyFileAbsent) != row.absent || strings.Contains(answer.Error(), path) {
			t.Errorf("%v answers %v", row.err, answer)
		}
	}
}

// A key file kept in this device's queue is not written, or the CA would be asked for a key no other desktop can read.
func TestUrTlsKeyFileIsWrittenOnceItCommitted(t *testing.T) {
	failed := errors.New("no push")
	for _, row := range []struct {
		result *sidecar.EvsWriteResult
		err    error
		want   error
	}{
		{result: &sidecar.EvsWriteResult{Version: 1}},
		{result: &sidecar.EvsWriteResult{Queued: &sidecar.EvsQueued{QueueId: sidecar.NewId(), Count: 1}}, want: errUrTlsKeyFileQueued},
		{want: errUrTlsKeyFileQueued},
		{err: failed, want: failed},
	} {
		if err := urTlsKeyFileWritten(row.result, row.err); !errors.Is(err, row.want) {
			t.Errorf("%+v, %v answers %v", row.result, row.err, err)
		}
	}
}

// A secret repo whose store's holder is away: a read that would wait for it says so in waited, and a write is queued.
type testUrTlsKeyFileRepo struct {
	away       bool
	waited     bool
	writeCount int
	data       []byte
}

func (self *testUrTlsKeyFileRepo) ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error) {
	if self.away {
		self.waited = self.waited || !args.NoWait
		return nil, &sidecar.EvsHolderOfflineError{}
	}
	if self.data == nil {
		return nil, sidecar.ErrEvsPathAbsent
	}
	_, err := out.Write(self.data)
	return &sidecar.EvsFileInfo{}, err
}

func (self *testUrTlsKeyFileRepo) Write(ctx context.Context, args *sidecar.EvsWriteArgs) (*sidecar.EvsWriteResult, error) {
	self.writeCount += 1
	if self.away {
		return &sidecar.EvsWriteResult{Queued: &sidecar.EvsQueued{QueueId: sidecar.NewId(), Count: self.writeCount}}, nil
	}
	data, err := io.ReadAll(args.Content)
	self.data = data
	return &sidecar.EvsWriteResult{Version: 1}, err
}

// Away from the store's holder a key file's read ends at once, or the ordering pass would stand until the holder came
// back and never reach this desktop's local copy, and a write leaves nothing in the device's queue.
func TestUrTlsKeyFileWaitsForNoHolder(t *testing.T) {
	ctx := context.Background()
	repo := &testUrTlsKeyFileRepo{away: true}
	files := &urTlsCustomRepoFiles{
		repo:     func(repoId sidecar.Id) urTlsKeyFileRepo { return repo },
		settings: sidecar.DefaultTlsCustomSettings(),
	}
	repoId := sidecar.NewId()
	if _, err := files.ReadKeyFile(ctx, repoId, "customer.example"); !errors.Is(err, sidecar.ErrTlsCustomKeyUnavailable) || errors.Is(err, sidecar.ErrTlsCustomKeyFileAbsent) || repo.waited {
		t.Errorf("a read away from the holder: %v, waiting %t", err, repo.waited)
	}
	if err := files.WriteKeyFile(ctx, repoId, "customer.example", []byte("key")); !errors.Is(err, sidecar.ErrTlsCustomKeyUnavailable) || repo.writeCount != 0 {
		t.Errorf("a write away from the holder: %v, %d queued", err, repo.writeCount)
	}
	repo.away = false
	if err := files.WriteKeyFile(ctx, repoId, "customer.example", []byte("key")); err != nil {
		t.Errorf("a write with the holder back: %v", err)
	}
	if data, err := files.ReadKeyFile(ctx, repoId, "customer.example"); err != nil || string(data) != "key" || repo.writeCount != 1 {
		t.Errorf("the file reads %q, %v after %d writes", data, err, repo.writeCount)
	}
}

// A key change that the row does not record yet, its next key in this desktop's key file alone, shows as one in flight.
func TestUrTlsAccountViewShowsAChangeTheRowDoesNotRecord(t *testing.T) {
	account := &sidecar.TlsCustomAccount{Domain: "customer.example", KeySeq: 2}
	for _, inFlight := range []bool{false, true} {
		if view := newUrTlsAccountView(&sidecar.TlsCustomAccountStatus{Account: account, KeySeq: 2, InFlight: inFlight}); view.NextInFlight != inFlight {
			t.Errorf("a status in flight %t shows %t", inFlight, view.NextInFlight)
		}
	}
}

// A CA that takes a request and never answers ends it at CaRequestTimeout, as an outcome unknown.
func TestUrTlsAcmeRequestEndsWhereTheCaNeverAnswers(t *testing.T) {
	ended := make(chan struct{})
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-ended }))
	defer ca.Close()
	defer close(ended)
	settings := sidecar.DefaultTlsCustomSettings()
	settings.CaRequestTimeout = 20 * time.Millisecond
	client, err := newUrTlsAcmeClient(ca.URL, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	// far past the client's own tries: a request with no end of its own lasts until then
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err = client.TermsOfService(ctx)
	var problem *sidecar.TlsAcmeProblem
	if err == nil || ctx.Err() != nil || errors.As(err, &problem) {
		t.Errorf("a CA that never answers: %v, the caller's own bound reached %t", err, ctx.Err() != nil)
	}
}
