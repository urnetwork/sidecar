package main

// ur fetch (cmd_fetch.go; FETCH-M13-03): through a daemon serving the root's fetch method over stand-in backends (a
// fetch that answers a page, and the caller's runs' taint), ur sends the URL and its form, and prints what the daemon
// made only once the caller's ancestor runs were tainted, nothing where the taint failed; --json prints the whole page.
// The method is served without its network here, since the test daemon hosts none; the root's tests run its handler
// with one, and the fetcher's run the fetch.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The backends' stand: the page a fetch answers, and each fetch's URL and each taint's pid, in order.
type testUrFetchStand struct {
	page     *sidecar.FetchedPage
	taintErr error

	stateLock sync.Mutex
	events    []string
	pids      []int
}

func (self *testUrFetchStand) methods() []*sidecar.DaemonMethod {
	methods := sidecar.DaemonFetchMethods(&sidecar.DaemonFetchBackends{
		Fetch: func(ctx context.Context, running *sidecar.Sidecar, rawUrl string) (*sidecar.FetchedPage, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, "fetch "+rawUrl)
			return self.page, nil
		},
		TaintAncestors: func(ctx context.Context, running *sidecar.Sidecar, pid int) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, "taint")
			self.pids = append(self.pids, pid)
			return self.taintErr
		},
	})
	for _, method := range methods {
		// the test daemon hosts no network
		method.Network = false
	}
	return methods
}

func (self *testUrFetchStand) recorded() ([]string, []int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.events...), append([]int{}, self.pids...)
}

// A ur over a daemon serving the stand's methods.
func testUrFetchCli(t *testing.T, stand *testUrFetchStand) (*urCli, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return newTestUrCli(daemon.socketPath)
}

// A page with text a terminal must not take as it is.
func testUrFetchPage() *sidecar.FetchedPage {
	return &sidecar.FetchedPage{
		Url: "https://site.example/a", FinalUrl: "https://site.example/a", Status: 200, ContentType: "text/html",
		Title: "A synthetic page", SiteName: "The Synthetic Gazette",
		Text:   "The first paragraph.\n\nA second, with \x1b]8;;https://other.example/\x1b\\a planted link\x1b]8;;\x1b\\.\n",
		Render: sidecar.FetchRenderStatic,
	}
}

// ur fetch sends the URL as given, and prints the header and the text exactly as the daemon made them, every line
// printable, only after the daemon tainted the runs of ur's harness ancestors by ur's own pid; a taint that fails
// prints nothing of the page.
func TestUrFetchPrintsAndTaints(t *testing.T) {
	stand := &testUrFetchStand{page: testUrFetchPage()}
	cli, stdout, stderr := testUrFetchCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "fetch", "https://site.example/a"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if stdout.String() != sidecar.FetchRenderTerminal(stand.page) {
		t.Errorf("printed %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stdout.String(), "title: A synthetic page\n") ||
		!strings.Contains(stdout.String(), "\nThe first paragraph.\n") {
		t.Errorf("the output %q", stdout.String())
	}
	events, pids := stand.recorded()
	if strings.Join(events, ",") != "fetch https://site.example/a,taint" || len(pids) != 1 || pids[0] != os.Getpid() {
		t.Errorf("the daemon did %v for pids %v", events, pids)
	}

	stand = &testUrFetchStand{page: testUrFetchPage(), taintErr: errors.New("synthetic taint failure")}
	cli, stdout, stderr = testUrFetchCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "fetch", "https://site.example/a"}); code != urExitFailed {
		t.Fatalf("a failed taint: exit %d", code)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "withheld") {
		t.Errorf("a failed taint printed %q, %q", stdout.String(), stderr.String())
	}
}

// --json prints the whole page, which reads back as it was; --network rides with the call.
func TestUrFetchJson(t *testing.T) {
	stand := &testUrFetchStand{page: testUrFetchPage()}
	cli, stdout, stderr := testUrFetchCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "fetch", "https://site.example/a", "--json", "--network=acme"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Errorf("the JSON is not terminal-safe: %q", stdout.String())
	}
	page := &sidecar.FetchedPage{}
	if err := json.Unmarshal([]byte(stdout.String()), page); err != nil {
		t.Fatal(err)
	}
	if page.Title != stand.page.Title || page.Text != stand.page.Text || page.SiteName != stand.page.SiteName || page.Status != 200 {
		t.Errorf("the page read back %+v", page)
	}
}

// The host's locale as one language tag: the locale variables in POSIX's order, the encoding and modifier dropped, C
// and POSIX none.
func TestUrFetchHostLanguage(t *testing.T) {
	cases := []struct {
		env  map[string]string
		want string
	}{
		{env: map[string]string{"LANG": "de_DE.UTF-8"}, want: "de-DE"},
		{env: map[string]string{"LANG": "fr_FR", "LC_ALL": "ja_JP.eucJP@synthetic"}, want: "ja-JP"},
		{env: map[string]string{"LC_MESSAGES": "pt_BR.UTF-8", "LANG": "en_US.UTF-8"}, want: "pt-BR"},
		{env: map[string]string{"LANG": "C.UTF-8"}, want: ""},
		{env: map[string]string{"LC_ALL": "POSIX"}, want: ""},
		{env: map[string]string{}, want: ""},
	}
	for _, c := range cases {
		if got := urFetchHostLanguage(func(name string) string { return c.env[name] }); got != c.want {
			t.Errorf("%v: %q", c.env, got)
		}
	}

	// the daemon's settings take the locale as a canonical tag, and keep the default for none or one that is no tag
	for env, want := range map[string]string{"de_DE.UTF-8": "de-DE", "": "en", "C": "en", "not a locale": "en"} {
		settings := sidecar.DefaultSidecarSettings()
		urFetchSetHostLanguage(settings, func(name string) string {
			if name == "LANG" {
				return env
			}
			return ""
		})
		if settings.Fetch.AcceptLanguage != want {
			t.Errorf("LANG %q: %q", env, settings.Fetch.AcceptLanguage)
		}
	}
}
