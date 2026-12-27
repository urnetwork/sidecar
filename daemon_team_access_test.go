//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's reads of the access policy (daemon_team_access.go): the core's own answers, for the person's app alone.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestDaemonTeamAccessAnswersTheCoresOwn(t *testing.T) {
	world := newTestTeamAccessWorld(t)
	world.standing(world.running, world.network)
	call := func(mode string, name string, params string) (string, error) {
		for _, method := range sidecar.DaemonTeamAccessMethods(nil) {
			if method.Name != name {
				continue
			}
			if !method.Network || method.Confirm {
				t.Errorf("%s: network %t, confirm %t", name, method.Network, method.Confirm)
			}
			reply, err := method.Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode}, Sidecar: world.running, Params: json.RawMessage(params)})
			if err != nil {
				return "", err
			}
			encoded, err := json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			return string(encoded), nil
		}
		t.Fatalf("no method %s", name)
		return "", nil
	}
	text := func(value any, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}

	access, err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamAccess, `{"network":"any"}`)
	if want := text(world.running.TeamAccess()); err != nil || access != want {
		t.Errorf("the read: %v\n%s\nnot\n%s", err, access, want)
	}
	question := &sidecar.TeamAccessQuestion{Role: "group:design", Host: world.database.SidecarId, Protocol: "tcp", Port: 8443}
	params := text(&sidecar.DaemonTeamAccessCheckParams{Question: question}, nil)
	answer, err := call(sidecar.DaemonModeControl, sidecar.DaemonMethodTeamAccessCheck, params)
	if want := text(world.running.CheckTeamAccess(question)); err != nil || answer != want {
		t.Errorf("the check: %v\n%s\nnot\n%s", err, answer, want)
	}

	for name, params := range map[string]string{sidecar.DaemonMethodTeamAccess: `{}`, sidecar.DaemonMethodTeamAccessCheck: params} {
		if answer, err := call(sidecar.DaemonModeMcp, name, params); !errors.Is(err, sidecar.ErrSidecarActMode) {
			t.Errorf("%s answered an agent: %s, %v", name, answer, err)
		}
	}
	for name, params := range map[string]string{sidecar.DaemonMethodTeamAccess: `{"netwrk":"any"}`, sidecar.DaemonMethodTeamAccessCheck: `{}`} {
		if answer, err := call(sidecar.DaemonModeControl, name, params); !errors.Is(err, sidecar.ErrTeamAccessQuestion) {
			t.Errorf("%s of %s: %s, %v", name, params, answer, err)
		}
	}
}
