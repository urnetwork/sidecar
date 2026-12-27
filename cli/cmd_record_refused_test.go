// ur record log refused and forget: what a person reads of the entries this device refused, and that an agent's shell and
// a no on the terminal get nothing.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that keeps refused entries, as a test sets them.
type testUrRecordRefusedTarget struct {
	testUrDaemonTarget
	kept      []*urRecordRefusedEntry
	opened    map[sidecar.Id]*urRecordRefusedOpenReply
	forgotten []sidecar.Id
}

func (self *testUrRecordRefusedTarget) recordRefused(ctx context.Context, network string, log string) (*urRecordRefusedReply, error) {
	return &urRecordRefusedReply{Entries: self.kept}, nil
}

func (self *testUrRecordRefusedTarget) recordRefusedOpen(ctx context.Context, network string, log string, depositorId sidecar.Id, entryId sidecar.Id) (*urRecordRefusedOpenReply, error) {
	if opened := self.opened[entryId]; opened != nil {
		return opened, nil
	}
	return nil, errors.New("no such entry")
}

func (self *testUrRecordRefusedTarget) recordRefusedForget(ctx context.Context, network string, log string, depositorId sidecar.Id) (*urRecordRefusedForgetReply, error) {
	self.forgotten = append(self.forgotten, depositorId)
	return &urRecordRefusedForgetReply{EntryCount: len(self.kept)}, nil
}

// The list names each entry, its device and why; an entry's id shows what it says, with nothing in it that drives the
// terminal; and only a yes deletes a device's.
func TestUrRecordLogRefusedListsReadsAndForgets(t *testing.T) {
	entryId, phone := sidecar.NewId(), sidecar.NewId()
	target := &testUrRecordRefusedTarget{
		kept: []*urRecordRefusedEntry{{EntryId: entryId, DepositorSidecarId: phone, RefusedTimeMillis: 1766700000000, ByteCount: 321, Reason: string(sidecar.SidecarRecordAlarmBadEntry)}},
		opened: map[sidecar.Id]*urRecordRefusedOpenReply{entryId: {
			Kind: "note", TimeMillis: 1766600000000,
			Fields: map[string]json.RawMessage{"text": json.RawMessage(`"the build \u001b[2Jis green"`), "result": json.RawMessage(`1`)},
		}},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	run := func(args ...string) (string, int) {
		stdout.Reset()
		stderr.Reset()
		code := cli.main(context.Background(), append([]string{"ur", "record", "log"}, args...))
		return stdout.String(), code
	}
	if shown, code := run("refused"); code != urExitOk || !strings.Contains(shown, entryId.String()) || !strings.Contains(shown, "from "+phone.String()) ||
		!strings.Contains(shown, "failed a check") || !strings.Contains(shown, "none is in the record") {
		t.Fatalf("the list: exit %d, %s%s", code, shown, stderr)
	}
	shown, code := run("refused", entryId.String(), "--log=team")
	if code != urExitOk || !strings.Contains(shown, "nothing below was checked") || !strings.Contains(shown, "is green") || !strings.Contains(shown, "result: 1") {
		t.Fatalf("the entry: exit %d, %s%s", code, shown, stderr)
	}
	if strings.ContainsRune(shown, 0x1b) {
		t.Errorf("a refused entry drives the terminal: %q", shown)
	}
	if _, code := run("refused", sidecar.NewId().String()); code == urExitOk {
		t.Error("an entry that isn't kept was shown")
	}

	if _, code := run("forget", phone.String()); code == urExitOk || len(target.forgotten) != 0 {
		t.Fatalf("with no terminal: exit %d, %v", code, target.forgotten)
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if _, code := run("forget", phone.String()); code != urExitOk || len(target.forgotten) != 0 {
		t.Fatalf("a no: exit %d, %v", code, target.forgotten)
	}
	tty = &testTty{lines: []string{"y"}}
	if shown, code := run("forget", phone.String()); code != urExitOk || len(target.forgotten) != 1 || target.forgotten[0] != phone || !strings.Contains(shown, "deleted 1") {
		t.Fatalf("a yes: exit %d, %v, %s%s", code, target.forgotten, shown, stderr)
	}
}

// The three are refused to an agent's shell by their rows, and deleting takes a confirmation besides.
func TestUrRecordRefusedIsThePersonsAlone(t *testing.T) {
	methods := urRecordRefusedMethods(&testUrRecordRefusedTarget{})
	if len(methods) != 3 {
		t.Fatalf("%d methods", len(methods))
	}
	for _, method := range methods {
		rule, ok := sidecar.DaemonMethodRuleOf(method.Name)
		if !ok || rule.Confirms() != method.Confirm || method.Confirm != (method.Name == urMethodRecordLogRefusedForget) {
			t.Errorf("%s: rule %v (%t), confirm %t", method.Name, rule, ok, method.Confirm)
		}
		if gives, held := rule.Gives(); !method.Confirm && (!gives || !held) {
			t.Errorf("%s gives an agent's shell what was refused", method.Name)
		}
	}
}

// The methods stand over the record of the network a daemon really hosts.
func TestUrRecordRefusedReadsTheHostedRecord(t *testing.T) {
	device := newTestUrRepoDevice(t, urRecordRefusedMethods)
	if stdout, stderr, code := device.ur("", "record", "log", "refused", "--log=vault"); code != urExitOk || !strings.Contains(stdout, "keeps no refused entry") {
		t.Fatalf("exit %d, %s%s", code, stdout, stderr)
	}
}
