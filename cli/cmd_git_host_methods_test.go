package main

// ur daemon's guard over the git host and repository methods (cmd_git_host_methods.go): which it lets through to a
// caller below a harness, and which not.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrGitHostMethodsUnderHarness(t *testing.T) {
	under := urGitHostUnderHarness
	t.Cleanup(func() { urGitHostUnderHarness = under })
	underHarness := false
	urGitHostUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return underHarness }

	ran := []string{}
	methods := append(sidecar.DaemonGitHostMethods(), sidecar.DaemonGitRepositoryMethods()...)
	for _, method := range methods {
		method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			ran = append(ran, method.Name)
			return nil, nil
		}
	}
	call := func(want error) {
		t.Helper()
		for _, method := range urGitHostGuardMethods(methods) {
			_, err := method.Handler(context.Background(), &sidecar.DaemonCall{})
			read := method.Name == sidecar.DaemonMethodGitHostsShow || method.Name == sidecar.DaemonMethodGitRepositoriesList
			if wanted := want; read && err != nil || !read && !errors.Is(err, wanted) {
				t.Errorf("%s: %v", method.Name, err)
			}
		}
	}
	call(nil)
	if len(ran) != len(methods) {
		t.Errorf("a person's call reached %q", ran)
	}
	ran, underHarness = []string{}, true
	call(errUrGitHostUnderHarness)
	if !slices.Equal(ran, []string{sidecar.DaemonMethodGitHostsShow, sidecar.DaemonMethodGitRepositoriesList}) {
		t.Errorf("an agent's call reached %q", ran)
	}
	// a caller with no process the daemon can read counts as an agent
	if !under(context.Background(), &sidecar.DaemonCall{}) {
		t.Error("a caller without a process is taken for a person")
	}
}
