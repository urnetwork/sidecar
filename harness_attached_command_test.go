//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Exercise the handoff from an attached session to a local command.
package sidecar

import (
	"context"
	"slices"
	"testing"
)

// A local capture replacing the installed API. Never execute a process.
type testAttachedCommand struct {
	session   string
	directory string
	uncertain bool
	path      string
	process   ProcessIdentity
	sent      [][]string
}

// Supply a fixed conversation independently of the watch request.
func (self *testAttachedCommand) Session() string {
	return self.session
}

// Only this synthetic project is covered by the configuration proof.
func (self *testAttachedCommand) Directory() string {
	return self.directory
}

// Refuse replacement of the original process.
func (self *testAttachedCommand) VerifiedPath(ctx context.Context, process ProcessIdentity, binary string) (string, error) {
	if self.process != process {
		return "", errAttachedSession
	}
	return self.path, nil
}

// Simulate a lost reply after the adapter received its one message.
func (self *testAttachedCommand) Submit(ctx context.Context, process ProcessIdentity, path string, args []string) error {
	if self.process != process || path != self.path {
		return errAttachedSession
	}
	self.sent = append(self.sent, slices.Clone(args))
	if self.uncertain {
		return errAttachedStale
	}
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
		{binary: "agy", version: "1.5.24", path: "sidecar", program: "agentapi", arguments: []string{"send-message", "session", "--", "read the project"}},
		{binary: "codex", version: "0.172.0", path: "queue", program: "codex", arguments: []string{"queue", "--resume", "session", "--", "read the project"}},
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
		owner.path = testRootedPath("/synthetic/" + test.program)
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

// The App's trusted process is synthetic. Only the pinned conversation
// receives the reviewed message, and no part is returned to a waiter.
func TestAttachedAppWatch(t *testing.T) {
	ctx := t.Context()
	row := testAttachedSession()
	row.Harness, row.Version = "agy", "1.5.24"
	row.Models = []*attachedModel{{Id: "current", Name: "current", By: "current", Efforts: []string{"current"}}}
	d := testAttachedDispatchFor(t, row)
	d.session.registration = testConfigId("app registration")
	d.relay.Process = ProcessIdentity{Pid: 3, StartMillis: 15}
	if err := d.local.publish(ctx, "laptop", []*attachedSession{row}); err != nil {
		t.Fatal(err)
	}
	d.session.hook.Directory = testRootedPath("/synthetic/project")
	owner := &testAttachedCommand{process: d.relay.Process, path: testRootedPath("/synthetic/agentapi"), session: row.Session, directory: d.session.hook.Directory}
	if _, err := d.host.BeginAppWatch(ctx, d.relay, "", owner); err == nil {
		t.Fatal("open release admitted")
	}
	for _, pin := range d.local.paths.Paths {
		if pin.Binary == "agy" && pin.Version == row.Version && pin.Path == "sidecar" {
			pin.State = "pass"
		}
	}
	if _, err := d.host.BeginAppWatch(ctx, d.relay, "", nil); err == nil {
		t.Fatal("no process owner")
	}
	watch, err := d.host.BeginAppWatch(ctx, d.relay, "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if task, err := watch.Next(ctx); err == nil || task != nil {
		t.Fatal("companion leaked task text")
	}
	owner.path = testRootedPath("/replacement/agentapi")
	if ok, err := watch.Submit(ctx); err == nil || ok || len(d.origins) != 0 {
		t.Fatal("executable changed")
	}
	if err := watch.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := watch.Renew(ctx); err == nil || len(owner.sent) != 0 {
		t.Fatal("new executable inherited the earlier registration")
	}
	other, err := d.host.BeginAppWatch(ctx, d.relay, "", owner)
	if err != nil || other.SameRegistration(watch) {
		t.Fatal("old watcher inherited", err)
	}
	if ok, err := other.Submit(ctx); err != nil || !ok || len(owner.sent) != 1 ||
		!slices.Equal(owner.sent[0], []string{"send-message", "session", "--", "read the project"}) {
		t.Fatal("unexpected submission", err, owner.sent)
	}
	if ok, _ := other.Submit(ctx); ok || len(owner.sent) != 1 {
		t.Fatal("duplicate submission")
	}
	if err := other.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
