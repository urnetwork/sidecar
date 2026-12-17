// `ur status`'s context lines (Q-CTXH-14; CTXH-M13-01): a harness not set to the gateway named with the command that
// sets it, and nothing for a network whose gateway saw every call.

package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStatusNamesHarnessNotOnGateway(t *testing.T) {
	networkId, runId := sidecar.NewId(), sidecar.NewId()
	reply := &urStatusContextReply{Lines: urStatusContextLines(networkId, []*sidecar.SessionGatewayPartial{{Harness: "claude", RunId: runId, Millis: 1}})}
	reply.Lines = append(reply.Lines, urStatusContextLines(sidecar.NewId(), nil)...)
	cli, stdout, _ := newTestUrCli("")
	printUrStatusContextReply(cli, reply)
	text := stdout.String()
	if strings.Count(text, "\n") != 1 || !strings.Contains(text, "network "+networkId.String()+": claude calls its own provider") ||
		!strings.Contains(text, "context_partial, run "+runId.String()) || !strings.Contains(text, "`ur install claude --gateway`") {
		t.Errorf("the lines:\n%s", text)
	}
}

// A historical name still describes its transcript but supplies no install alias.
func TestUrStatusDoesNotOfferLegacyGatewayInstall(t *testing.T) {
	lines := urStatusContextLines(sidecar.NewId(), []*sidecar.SessionGatewayPartial{{Harness: "claude-code", RunId: sidecar.NewId()}})
	if len(lines) != 1 || !strings.Contains(lines[0], "claude-code") || strings.Contains(lines[0], "ur install") {
		t.Fatalf("legacy gateway advice %v", lines)
	}
}
