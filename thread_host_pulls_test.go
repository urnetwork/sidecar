//go:build !ios_extension && !sidecar_http

package sidecar

// The repository a git remote's address names (thread_host_pulls.go).

import "testing"

// Which repository of which host a remote's address names, however git writes it. A folder, another scheme and a path
// that is no owner and name give none, so no connection is asked about them.
func TestThreadPullsNameTheRemotesRepository(t *testing.T) {
	for address, want := range map[string][2]string{
		"https://git.example/acme/api.git":        {"git.example", "acme/api"},
		"https://token@Git.Example:8443/acme/api": {"git.example", "acme/api"},
		"ssh://git@git.example:2222/acme/api.git": {"git.example", "acme/api"},
		"git@git.example:acme/api.git":            {"git.example", "acme/api"},
		"/srv/git/acme/api.git":                   {},
		"file:///srv/git/acme/api.git":            {},
		"ur://fixture/repo":                       {},
		"https://git.example/acme":                {},
		"https://git.example/acme/api/wiki":       {},
		"https://git.example/acme/..":             {},
	} {
		if host, repository := threadRemoteAddress(address); [2]string{host, repository} != want {
			t.Errorf("%s names %q %q, want %q", address, host, repository, want)
		}
	}
}
