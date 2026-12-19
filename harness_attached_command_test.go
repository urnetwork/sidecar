//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// A local capture replacing the installed API. Never execute a process.
type testAttachedCommand struct {
	path    string
	process ProcessIdentity
	sent    [][]string
}

func (self *testAttachedCommand) VerifiedPath(ctx context.Context, process ProcessIdentity, binary string) (string, error) {
	if self.process != process {
		return "", errAttachedSession
	}
	return self.path, nil
}

func (self *testAttachedCommand) Submit(ctx context.Context, process ProcessIdentity, path string, args []string) error {
	if self.process != process || path != self.path {
		return errAttachedSession
	}
	self.sent = append(self.sent, slices.Clone(args))
	return nil
}

// An authenticated App sidecar sends only to the bound conversation.
// The Codex queue uses the established process's binary. Missing paths,
// stale bindings and subsequent worker passes never submit a second time.
func TestAttachedSessionCommands(t *testing.T) {
	for _, test := range []struct {
		binary, version, path, program string
		arguments                      []string
	}{
		{"agy", "1.5.24", "sidecar", "agentapi", []string{"send-message", "session", "--", "read the project"}},
		{"codex", "0.172.0", "queue", "codex", []string{"queue", "--resume", "session", "--", "read the project"}},
	} {
		row := testAttachedSession()
		row.Harness, row.Version, row.Path = test.binary, test.version, test.path
		row.Models = []*attachedModel{{Id: "current", Name: "current", By: "current", Efforts: []string{"current"}}}
		d := testAttachedDispatchFor(t, row)
		d.relay.Process = ProcessIdentity{Pid: 7, StartMillis: 9}
		ctx := t.Context()
		owner := &testAttachedCommand{path: test.program, process: d.relay.Process}
		if err := d.host.SubmitSession(ctx, d.relay, row.Session, row.Path, owner); err == nil {
			t.Fatal("relative program")
		}
		owner.path = "/synthetic/" + test.program
		if err := d.host.SubmitSession(ctx, d.relay, "another", row.Path, owner); err == nil {
			t.Fatal("other conversation")
		}
		if err := d.local.publish(ctx, "laptop", []*attachedSession{row}); err != nil {
			t.Fatal(err)
		}
		if err := d.host.SubmitSession(ctx, d.relay, row.Session, row.Path, owner); err != nil {
			t.Fatal(err)
		}
		if err := d.host.SubmitSession(ctx, d.relay, row.Session, row.Path, owner); err == nil {
			t.Fatal("repeated")
		}
		if len(owner.sent) != 1 || !slices.Equal(owner.sent[0], test.arguments) {
			t.Fatal(owner.sent)
		}
	}
}
