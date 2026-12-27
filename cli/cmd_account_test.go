package cli

import (
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ur account names a page of the site for what only ur.io shows, and ur's own command for each act that it does itself since
// owner decision 1430. It needs no daemon and starts none.
func TestUrAccountNamesThePages(t *testing.T) {
	cli, stdout, stderr := newTestUrCli(filepath.Join(shortTestDirectory(t), "none.sock"))
	cli.spawnDaemon = func(args []string) error {
		t.Error("ur account started a daemon")
		return nil
	}
	if code := testUrRun(cli, "account"); code != urExitOk || stderr.Len() != 0 {
		t.Fatalf("exit %d, %q", code, stderr)
	}
	pages, commands := []string{}, []string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		does, address, _ := strings.Cut(line, "  ")
		if command := strings.TrimSpace(address); strings.HasPrefix(command, "ur ") && does != "" {
			commands = append(commands, command)
			continue
		}
		page, err := url.Parse(strings.TrimSpace(address))
		if err != nil || page.Scheme != "https" || page.Host != "ur.io" || does == "" {
			t.Errorf("no page of ur.io in %q", line)
			continue
		}
		pages = append(pages, strings.TrimPrefix(page.Path, "/app/account/"))
	}
	if want := []string{"profile"}; !slices.Equal(pages, want) {
		t.Errorf("ur account names %q, want %q", pages, want)
	}
	if want := []string{"ur account name", "ur account sessions", "ur account api-keys", "ur account apps", "ur account delete"}; !slices.Equal(commands, want) {
		t.Errorf("ur account names the commands %q, want %q", commands, want)
	}
}
