//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// EvsSettings.GitLocalOnly: the Linux app's daemon starts git where every program leaves outside the person's VPN, so a git
// that would fetch what a partial clone left out reaches no remote.

package sidecar

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A repository whose remote promises what it lacks makes git ask that remote for a missing object, in any command that reads
// it. With the setting nothing is asked, for this and for a fetch by address, and what lies on this computer is still read.
func TestEvsGitRunnerWithLocalOnlyReachesNoRemote(t *testing.T) {
	var requests atomic.Int64
	remote := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		http.NotFound(writer, request)
	}))
	defer remote.Close()
	git := evsTestGitRunner(t)
	partial, beside := t.TempDir(), t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet", partial},
		{"init", "--quiet", beside},
		{"-C", beside, "-c", "user.name=T", "-c", "user.email=t@x.example", "commit", "--quiet", "--allow-empty", "-m", "one"},
		{"-C", partial, "config", "core.repositoryFormatVersion", "1"},
		{"-C", partial, "config", "extensions.partialClone", "origin"},
		{"-C", partial, "config", "remote.origin.url", remote.URL + "/repository"},
		{"-C", partial, "config", "remote.origin.promisor", "true"},
		// the repository's own config allows it too
		{"-C", partial, "config", "protocol.allow", "always"},
	} {
		if _, err := git.Run(t.Context(), "", args...); err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
	}
	settings := *git.settings
	settings.GitLocalOnly = true
	local, err := NewEvsGitRunner(t.Context(), git.Path(), t.TempDir(), &settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	reads := [][]string{
		{"cat-file", "-s", strings.Repeat("ab", 20)},
		{"fetch", "--quiet", remote.URL + "/repository", "HEAD"},
	}
	for _, args := range reads {
		if _, err := local.Run(t.Context(), partial, args...); err == nil {
			t.Errorf("git %s found what is nowhere", args[0])
		}
		if asked := requests.Swap(0); asked != 0 {
			t.Errorf("git %s asked the remote %d times", args[0], asked)
		}
	}
	if _, err := local.Run(t.Context(), partial, "fetch", "--quiet", beside, "HEAD"); err != nil {
		t.Errorf("a fetch from a repository on this computer: %v", err)
	}
	// without the setting each of them asks, or the test shows nothing
	for _, args := range reads {
		if _, err := git.Run(t.Context(), partial, args...); err == nil || requests.Swap(0) == 0 {
			t.Fatalf("git %s doesn't ask the remote: %v", args[0], err)
		}
	}
}
