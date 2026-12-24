package main

import (
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ur account names one page of the site for each act that only ur.io takes, and needs no daemon and starts none.
func TestUrAccountNamesThePages(t *testing.T) {
	cli, stdout, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "none.sock"))
	cli.spawnDaemon = func(args []string) error {
		t.Error("ur account started a daemon")
		return nil
	}
	if code := testUrRun(cli, "account"); code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("exit %d, %q", code, stderr)
	}
	pages := []string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		does, address, _ := strings.Cut(line, "  ")
		page, err := url.Parse(strings.TrimSpace(address))
		if err != nil || page.Scheme != "https" || page.Host != "ur.io" || does == "" {
			t.Errorf("no page of ur.io in %q", line)
			continue
		}
		pages = append(pages, strings.TrimPrefix(page.Path, "/app/account/"))
	}
	if want := []string{"profile", "sessions", "api-keys", "connected-apps", "settings"}; !slices.Equal(pages, want) {
		t.Errorf("ur account names %q, want %q", pages, want)
	}
}
