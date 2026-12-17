// The shared name lookup over a synthetic local control daemon.

package main

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon knows one saved name and one ambiguous name.
type testUrEnclaveResolver struct {
	testUrDaemonTarget
	id sidecar.Id
}

// Returns no settings or provider access to the caller.
func (self *testUrEnclaveResolver) resolveEnclaveId(ctx context.Context, call *sidecar.DaemonCall, network string, name string) (sidecar.Id, error) {
	if network != "work" {
		return sidecar.Id{}, sidecar.ErrEnclaveSettingsUnavailable
	}
	switch name {
	case "studio":
		return self.id, nil
	case "duplicate":
		return sidecar.Id{}, sidecar.ErrEnclaveNameAmbiguous
	default:
		return sidecar.Id{}, sidecar.ErrEnclaveNameMissing
	}
}

// Names are mandatory. A string that looks like an id is still a name.
func TestUrEnclaveResolveId(t *testing.T) {
	target := &testUrEnclaveResolver{id: sidecar.NewId()}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	if id, err := urResolveEnclaveId(ctx, cli, "work", "studio"); err != nil || id != target.id {
		t.Fatalf("studio: %s, %v", id, err)
	}
	for _, name := range []string{"", "duplicate", target.id.String()} {
		if id, err := urResolveEnclaveId(ctx, cli, "work", name); err == nil || id != (sidecar.Id{}) {
			t.Fatalf("name %q: %s, %v", name, id, err)
		}
	}
}
