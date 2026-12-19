// The reader, the active restriction and the existing mail switch all precede the one install approval.
package main

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Settings come from the already-running daemon for both the named and grouped preview.
func TestInstallReadersWithLocalReadFloor(t *testing.T) {
	for _, group := range []bool{false, true} {
		for _, rule := range []sidecar.ComputeModelRule{"", sidecar.ComputeModelRuleTeeOnly, sidecar.ComputeModelRuleFloor} {
			name := "single"
			if group {
				name = "group"
			}
			t.Run(name+"/"+string(rule), func(t *testing.T) {
				cli, tty := newTestInstallHarnessCli(t, t.TempDir(), t.TempDir(), "n")
				socket := startTestSettingsDaemon(t, &urNetworkSettings{NetworkId: sidecar.NewId(), McpReadRule: rule})
				cli.socketPath = func(string) (string, error) { return socket, nil }
				args := []string{"ur", "install", "claude"}
				if group {
					args = append(args, "codex")
				}
				if code := cli.main(t.Context(), args); code != urExitOk {
					t.Fatalf("install failed with %d", code)
				}
				text := tty.written.String()
				if strings.Count(text, urInstallHarnessMailSwitchLine) != 1 || strings.Count(text, "[y/N]") != 1 {
					t.Fatalf("expected one mail switch and one approval: %s", text)
				}
				for _, harness := range args[2:] {
					line := "ur gives it none of them until its model calls go through ur: ur install " + harness + " --gateway"
					where := strings.Index(text, line)
					if rule == "" {
						if where >= 0 {
							t.Fatal("claimed a floor without evidence")
						}
						continue
					}
					prefix := "With TEE only on, "
					if rule == sidecar.ComputeModelRuleFloor {
						prefix = "Where your team requires a model in a TEE or on your device, "
					}
					if !strings.Contains(text, testInstallWhoReadsLines[harness]+"\n"+prefix+line+"\n") || where >= strings.Index(text, "[y/N]") {
						t.Fatalf("missing current reader and restriction for %s before approval", harness)
					}
				}
			})
		}
	}
}

// A restricted network dominates a personal switch. Do not suggest an unsupported gateway.
func TestInstallReadersMixedAndWithoutGateway(t *testing.T) {
	reply := &urStatusSettingsReply{Networks: []*urNetworkSettings{
		{NetworkId: sidecar.NewId(), McpReadRule: sidecar.ComputeModelRuleTeeOnly},
		{NetworkId: sidecar.NewId(), McpReadRule: sidecar.ComputeModelRuleFloor},
		{NetworkId: sidecar.NewId(), Unknown: true},
	}}
	if reply.readRule() != sidecar.ComputeModelRuleFloor {
		t.Fatal("personal switch hid a Team restriction")
	}
	cli, stdout, _ := newTestUrCli("")
	urInstallReaders(cli, "test reader", "grok", reply.readRule())
	if strings.Contains(stdout.String(), "--gateway") || !strings.Contains(stdout.String(), "ur gives it none of them.") {
		t.Fatalf("advice for a harness with no gateway %q", stdout.String())
	}
}
