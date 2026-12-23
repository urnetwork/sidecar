// ur record disclose, open and verify: the plan shown on the terminal before a yes, --dry-run printing it and building
// nothing, the packet written only after the daemon answered, a file never replaced, the caller's pid handed to the
// daemon's ancestry check, and verify's three exit codes on the committed packet vector with no daemon at all.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that runs a record's disclosure, as a test sets it.
type testUrRecordDiscloseTarget struct {
	testUrDaemonTarget
	plan      *urRecordDisclosedReply
	packet    []byte
	plans     []*urRecordDiscloseParams
	disclosed []*urRecordDiscloseParams
	opened    []*urRecordOpenParams
	pids      []int
}

func (self *testUrRecordDiscloseTarget) recordDisclosePlan(ctx context.Context, params *urRecordDiscloseParams, pid int) (*urRecordDisclosedReply, error) {
	self.plans = append(self.plans, params)
	self.pids = append(self.pids, pid)
	return self.plan, nil
}

func (self *testUrRecordDiscloseTarget) recordDisclose(ctx context.Context, params *urRecordDiscloseParams, pid int, confirmed bool) (*urRecordDisclosedReply, error) {
	if !confirmed {
		return nil, sidecar.ErrRecordDisclosureUnconfirmed
	}
	self.disclosed = append(self.disclosed, params)
	self.pids = append(self.pids, pid)
	reply := *self.plan
	reply.Packet, reply.PacketSha256 = self.packet, "00ff"
	return &reply, nil
}

func (self *testUrRecordDiscloseTarget) recordOpen(ctx context.Context, params *urRecordOpenParams, pid int, confirmed bool) (*urRecordDisclosedReply, error) {
	if !confirmed {
		return nil, sidecar.ErrRecordDisclosureUnconfirmed
	}
	self.opened = append(self.opened, params)
	return &urRecordDisclosedReply{Packet: self.packet, PacketSha256: "00ff"}, nil
}

func TestRecordDiscloseShowsThePlanAndWritesOnAYes(t *testing.T) {
	approvalId := sidecar.NewId()
	entryId := sidecar.NewId()
	target := &testUrRecordDiscloseTarget{
		packet: []byte("packet bytes"),
		plan: &urRecordDisclosedReply{LogId: sidecar.NewId(), Profile: "approval", Items: []*urRecordDiscloseItem{
			{EntryId: entryId, Kind: "approval", TimeMillis: 1762387200000, Opened: true, Fields: []string{"canonical_action", "summary"}},
			{EntryId: sidecar.NewId(), Kind: "coverage", TimeMillis: 1762387200000},
		}},
	}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	out := filepath.Join(t.TempDir(), "packet.bin")
	args := []string{"ur", "record", "disclose", "--log=team", "--approval=" + approvalId.String(), "--recipient=client.example", "--out=" + out}

	if code := cli.main(context.Background(), append(args, "--dry-run")); code != urExitOk || len(target.disclosed) != 0 {
		t.Fatalf("a dry run: exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{"profile approval: 2 entries", "opens: canonical_action, summary", "its header alone"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("the dry run lacks %q: %s", want, stdout.String())
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a dry run wrote the file")
	}
	if len(target.pids) != 1 || target.pids[0] != os.Getpid() {
		t.Errorf("the daemon was handed pid %v, and this process is %d", target.pids, os.Getpid())
	}

	if code := cli.main(context.Background(), args); code != urExitFailed || len(target.disclosed) != 0 {
		t.Fatalf("with no terminal: exit %d", code)
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.disclosed) != 0 {
		t.Fatalf("a no disclosed: exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "opens: canonical_action, summary") {
		t.Errorf("the terminal was not shown what the packet opens: %q", tty.written.String())
	}
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.disclosed) != 1 {
		t.Fatalf("a yes: exit %d: %s", code, stderr.String())
	}
	params := target.disclosed[0]
	if params.Log != "team" || params.Approval == nil || *params.Approval != approvalId || params.Recipient != "client.example" || len(params.Expect) != 2 || params.Expect[0] != entryId {
		t.Errorf("the params: %+v", params)
	}
	written, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(written, target.packet) {
		t.Fatalf("the file: %q, %v", written, err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file's mode: %v", info.Mode())
	}
	// a file is never replaced, and nothing is disclosed for one that cannot be written
	tty = &testTty{lines: []string{"yes"}}
	if code := cli.main(context.Background(), args); code != urExitFailed || len(target.disclosed) != 1 {
		t.Fatalf("over a file that exists: exit %d, %d disclosures", code, len(target.disclosed))
	}
}

func TestRecordOpenAsksAndWrites(t *testing.T) {
	target := &testUrRecordDiscloseTarget{packet: []byte("openings")}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	entryId := sidecar.NewId()
	out := filepath.Join(t.TempDir(), "openings.bin")
	args := []string{"ur", "record", "open", "--entry=" + entryId.String(), "--purpose=for the packet", "--out=" + out}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.opened) != 0 {
		t.Fatalf("a no opened: exit %d", code)
	}
	tty = &testTty{lines: []string{"y"}}
	if code := cli.main(context.Background(), args); code != urExitOk || len(target.opened) != 1 || target.opened[0].Entries[0] != entryId {
		t.Fatalf("a yes: exit %d: %s", code, stderr.String())
	}
	if written, err := os.ReadFile(out); err != nil || string(written) != "openings" {
		t.Fatalf("the file: %q, %v", written, err)
	}
}

// plan runs unconfirmed, since it builds nothing; the packet and the opening are Confirm methods.
func TestRecordDiscloseMethodsConfirm(t *testing.T) {
	confirm := map[string]bool{}
	for _, method := range urRecordDiscloseMethods(&testUrRecordDiscloseTarget{}) {
		confirm[method.Name] = method.Confirm
	}
	if len(confirm) != 3 || confirm[urMethodRecordDisclosePlan] || !confirm[urMethodRecordDisclose] || !confirm[urMethodRecordOpen] {
		t.Errorf("the methods' confirm flags: %v", confirm)
	}
	if methods := urRecordDiscloseMethods(&testUrDaemonTarget{}); len(methods) != 0 {
		t.Error("a target with no record serves the disclosure methods")
	}
}

// A require of the root module by its versioned path, which only a version branch's go.mod holds: the release moves
// the root into v2026/ beside this module and sidecar_cli_release_edit requires it there (§4.9). smtpproof's
// versioned path, which goes on past the root's, does not match.
var testUrVersionedRootRequirePattern = regexp.MustCompile(`(?m)^\s*(?:require\s+)?github\.com/urnetwork/sidecar/(v[0-9]+)\s`)

// The root module's directory from this module's, by this module's go.mod: its parent in development, and on a
// version branch the v2026/ beside it, which the root's testdata/ moves into with it.
func testUrRootDirectory(goMod []byte) string {
	if match := testUrVersionedRootRequirePattern.FindSubmatch(goMod); match != nil {
		return filepath.Join("..", string(match[1]))
	}
	return ".."
}

// The root's directory in each layout, by the go.mod sidecar_cli_release_edit leaves: on a version branch the
// release's make check found no ../testdata, where the committed vectors had been (QD-1003).
func TestRootDirectoryInEitherLayout(t *testing.T) {
	development := "module github.com/urnetwork/sidecar/cli\n\ngo 1.27.5\n\nrequire (\n" +
		"\tgithub.com/urnetwork/sidecar v0.0.0\n\tgithub.com/urnetwork/sidecar/smtpproof v0.0.0\n)\n"
	release := "module github.com/urnetwork/sidecar/cli\n\ngo 1.27.5\n\nrequire (\n" +
		"\tgithub.com/urnetwork/sidecar/smtpproof/v2026 v2026.11.6-1234567\n\tgithub.com/urnetwork/sidecar/v2026 v2026.11.6-1234567\n)\n"
	single := "module github.com/urnetwork/sidecar/cli\n\nrequire github.com/urnetwork/sidecar/v2026 v2026.11.6-1234567\n"
	cases := []struct {
		goMod string
		want  string
	}{
		{goMod: development, want: ".."},
		{goMod: release, want: filepath.Join("..", "v2026")},
		{goMod: single, want: filepath.Join("..", "v2026")},
	}
	for _, c := range cases {
		if got := testUrRootDirectory([]byte(c.goMod)); got != c.want {
			t.Errorf("the root's directory reads as %q, want %q, from:\n%s", got, c.want, c.goMod)
		}
	}
}

// ur record verify needs no daemon: exit 0 for the committed vector under its log key, 1 under another key or with a
// byte changed, and 2 for a file that cannot be read.
func TestRecordVerifyExitCodes(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(testUrRootDirectory(goMod), "testdata", "record", "packets", "approval.json"))
	if err != nil {
		t.Fatal(err)
	}
	vector := struct {
		LogKey      string `json:"log_key"`
		LogMlDsaKey string `json:"log_mldsa_key"`
		Packet      string `json:"packet"`
	}{}
	if err := json.Unmarshal(content, &vector); err != nil {
		t.Fatal(err)
	}
	packet, err := base64.StdEncoding.DecodeString(vector.Packet)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	good := filepath.Join(directory, "good.bin")
	garbage := filepath.Join(directory, "garbage.bin")
	if err := os.WriteFile(good, packet, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(garbage, []byte("not a packet"), 0o600); err != nil {
		t.Fatal(err)
	}
	// no daemon answers at this socket, and none may be spawned
	cli, stdout, stderr := newTestUrCli(filepath.Join(directory, "no-daemon.sock"))
	logKeys := []string{"--log-key=" + vector.LogKey, "--log-key=" + vector.LogMlDsaKey}
	if code := cli.main(context.Background(), append([]string{"ur", "record", "verify", good}, logKeys...)); code != urExitOk {
		t.Fatalf("a good packet: exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "every check passed") || !strings.Contains(stdout.String(), "the team's statement") ||
		!strings.Contains(stdout.String(), "signed by both halves of a log key given") {
		t.Errorf("the report: %s", stdout.String())
	}
	stdout.Reset()
	if code := cli.main(context.Background(), append([]string{"ur", "record", "verify", good, "--format=json"}, logKeys...)); code != urExitOk || !strings.Contains(stdout.String(), `"Ok": true`) {
		t.Errorf("the json report: exit %d: %s", code, stdout.String())
	}
	// A valid pair followed by a stray half is ambiguous. The log's own cosignature is no witness.
	for _, extra := range []string{logKeys[0], "--witness=" + vector.LogMlDsaKey} {
		if code := cli.main(context.Background(), []string{"ur", "record", "verify", good, logKeys[0], logKeys[1], extra}); code != urExitFailed {
			t.Errorf("an incomplete pair or a log key as witness: exit %d", code)
		}
	}
	// either half alone fails every note (owner decision 821)
	for _, half := range logKeys {
		if code := cli.main(context.Background(), []string{"ur", "record", "verify", good, half}); code != urExitFailed {
			t.Errorf("under one half of the log key, %s: exit %d", half, code)
		}
	}
	other, err := sidecar.NewRecordLogVerifierKey("ur.io/app/log/another", sidecar.RecordLogKeyTypeEd25519, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if code := cli.main(context.Background(), []string{"ur", "record", "verify", good, "--log-key=" + other.String()}); code != urExitFailed {
		t.Errorf("under another log key: exit %d", code)
	}
	if code := cli.main(context.Background(), append([]string{"ur", "record", "verify", good, "--ssh-key=allowed_signers"}, logKeys...)); code != urExitFailed {
		t.Errorf("an ssh check that is not built: exit %d", code)
	}
	if code := cli.main(context.Background(), append([]string{"ur", "record", "verify", garbage}, logKeys...)); code != urExitUnreadable {
		t.Errorf("a file that is no packet: exit %d", code)
	}
	if code := cli.main(context.Background(), append([]string{"ur", "record", "verify", filepath.Join(directory, "absent.bin")}, logKeys...)); code != urExitUnreadable {
		t.Errorf("a file that is not there: exit %d", code)
	}
}

// The report names a mail receipt's relay, quoted, and says of a receipt that names none that no relay is known.
func TestRecordVerifyReportSaysWhichRelayIsKnown(t *testing.T) {
	cli, stdout, _ := newTestUrCli(filepath.Join(t.TempDir(), "no-daemon.sock"))
	entry := func(relays []string) *sidecar.RecordVerifyEntry {
		return &sidecar.RecordVerifyEntry{Kind: sidecar.RecordKindReach, Opened: true, Relays: relays, NoRelayKnown: len(relays) == 0}
	}
	printUrRecordVerifyReport(cli, &sidecar.RecordVerifyReport{Ok: true, Entries: []*sidecar.RecordVerifyEntry{
		entry([]string{"mx.example - -"}), entry(nil), {Kind: sidecar.RecordKindChange, Opened: true},
	}})
	lines := []string{}
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "entry ") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 3 || !strings.HasSuffix(lines[0], `; relays: "mx.example - -"`) || !strings.HasSuffix(lines[1], "; no relay is known") ||
		strings.Contains(lines[2], "relay") {
		t.Errorf("the report: %q", lines)
	}
}
