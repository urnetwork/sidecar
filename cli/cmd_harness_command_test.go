package cli

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// HSTR-16. An absolute EVS operand gets the shared delete grammar. A repository id retains the
// existing repository-control command. Neither a flag nor a person's text is retokenized.
func TestUrHarnessCommandGrammarAndText(t *testing.T) {
	args := []string{"evs", "delete", "ur://acme/docs/file name.md", "--network", "office", "--base-version=4", "--json"}
	usage, input := sidecar.HarnessCommandUsage(args)
	if usage == "" || input || !strings.Contains(usage, "--base-version") {
		t.Fatalf("file deletion %q %t", usage, input)
	}
	if usage, _ := sidecar.HarnessCommandUsage([]string{"evs", "delete", "repo"}); usage != "" {
		t.Fatalf("intercepted a repository command: %s", usage)
	}
	params, asJson, err := urHarnessCommandParams(args)
	if err != nil || !asJson || params.Network != "office" || !slices.Equal(params.Words, []string{"evs", "delete", "ur://acme/docs/file name.md", "--base-version=4"}) {
		t.Fatalf("words %+v %t %v", params, asJson, err)
	}
	params, asJson, err = urHarnessCommandParams([]string{"agents", "summary", "--", "--json"})
	if err != nil || asJson || len(params.Words) != 4 {
		t.Fatalf("literal flag %+v %t %v", params, asJson, err)
	}
	if _, _, err := urHarnessCommandParams([]string{"mail", "list", "--network=one", "--network=two"}); err == nil {
		t.Fatal("accepted two networks")
	}
	reply := &sidecar.HarnessCommandReply{Text: "first\nsecond\x1b\n", Details: json.RawMessage(`{"count":2}`)}
	var out bytes.Buffer
	if err := urPrintHarnessCommand(&out, reply, false); err != nil || out.String() != "first\nsecond\n" {
		t.Fatalf("unsafe text %q %v", out.String(), err)
	}
	out.Reset()
	if err := urPrintHarnessCommand(&out, reply, true); err != nil || out.String() != "{\"count\":2}\n" {
		t.Fatalf("details %q %v", out.String(), err)
	}
	// the mailbox's id has dashes as every id that ur writes, and a message's text keeps its words
	digits := strings.Repeat("ab", 16)
	reply.Details = json.RawMessage(`{"mail_reference":{"repo_id":"` + digits + `"},"text":"\"repo_id\":\"` + digits + `\""}`)
	out.Reset()
	if err := urPrintHarnessCommand(&out, reply, true); err != nil ||
		out.String() != `{"mail_reference":{"repo_id":"`+sidecar.ToolIdTextOf(digits)+`"},"text":"\"repo_id\":\"`+digits+`\""}`+"\n" {
		t.Fatalf("details %q %v", out.String(), err)
	}
}

// Help is local even for an unbound run command, and usage errors never open the daemon.
func TestUrHarnessCommandHelpWithoutAnyRun(t *testing.T) {
	cli := newUrCli()
	var stdout, stderr bytes.Buffer
	cli.stdout, cli.stderr = &stdout, &stderr
	if code := cli.main(t.Context(), []string{"ur", "help", "jobs", "read"}); code != urExitOk || !strings.Contains(stdout.String(), "jobs read") {
		t.Fatalf("help %d %q %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	if code := cli.main(t.Context(), []string{"ur", "help", "skills", "read"}); code != urExitOk || !strings.Contains(stdout.String(), "skills read <name>") {
		t.Fatalf("help %d %q %q", code, stdout.String(), stderr.String())
	}
	if params, _, err := urHarnessCommandParams([]string{"skills", "read", "sidecar-go"}); err != nil || !slices.Equal(params.Words, []string{"skills", "read", "sidecar-go"}) {
		t.Fatalf("words %+v %v", params, err)
	}
	cli.stdinIsTerminal = func() bool { return true }
	if code := cli.main(t.Context(), []string{"ur", "evs", "write", "ur://acme/docs/test.md"}); code != urExitUsage || !strings.Contains(stderr.String(), "stdin") {
		t.Fatalf("stdin %d %q", code, stderr.String())
	}
}
