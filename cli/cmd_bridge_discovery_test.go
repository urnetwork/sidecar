// ur bridge devices, share, unshare and discovery parse as §17.11's rows write them, and print what the daemon lists.

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func TestUrBridgeDiscoveryCommandsParse(t *testing.T) {
	parse := func(args ...string) docopt.Opts {
		t.Helper()
		command := urCommands[args[0]]
		parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
		options, err := parser.ParseArgs("Usage:\n"+command.usage+"\n", args, "")
		if err != nil {
			t.Fatalf("%v does not parse: %v", args, err)
		}
		return options
	}
	if options := parse("bridge", "devices", "--json", "--network=acme"); options["devices"] != true || options["--json"] != true {
		t.Errorf("devices: %v", options)
	}
	if options := parse("bridge", "share", "synthetic-phone"); options["share"] != true || options["<device>"] != "synthetic-phone" {
		t.Errorf("share: %v", options)
	}
	if options := parse("bridge", "unshare", "synthetic-phone"); options["unshare"] != true {
		t.Errorf("unshare: %v", options)
	}
	for _, args := range [][]string{{"off"}, {"on"}, {"hide", "445"}, {"unhide", "51820/udp"}, {"proxy", "off"}} {
		options := parse(append([]string{"bridge", "discovery"}, args...)...)
		if options["discovery"] != true || options["<setting>"] != args[0] {
			t.Errorf("discovery %v: %v", args, options)
		}
	}
	// the existing forms still parse
	if options := parse("bridge", "expose", ":5432"); options["expose"] != true {
		t.Errorf("expose: %v", options)
	}
}

// The listing names each device's share, why a service is withheld, what is published and what each host gives.
// Turning discovery off prints the command to hide the whole device from the listeners list.
func TestUrBridgeDevicesPrints(t *testing.T) {
	stdout := &bytes.Buffer{}
	cli := &urCli{stdout: stdout}
	printUrBridgeDevices(cli, &sidecar.DaemonBridgeDevicesReply{
		Notice: sidecar.BridgeDiscoveryOwnNotice,
		Own:    true,
		Lan: []*sidecar.DaemonBridgeLanDevice{{
			HostLabel: "synthetic-phone", Address: "192.168.80.5", Share: "moved",
			Services: []*sidecar.DaemonBridgeInstance{{Name: "Synthetic Phone", Service: "_remotepairing._tcp", Port: 49152, Withheld: "share moved"}},
		}},
		Published: []*sidecar.DaemonBridgeInstance{{Name: "Host Files", Service: "_smb._tcp", Address: "100.80.1.2", Port: 445}},
		Remote:    []*sidecar.DaemonBridgeRemoteHost{{Name: "host-b", DroppedCount: 2}},
	})
	text := stdout.String()
	for _, want := range []string{"ur bridge discovery off", "synthetic-phone 192.168.80.5, moved", "share it again", "published  Host Files _smb._tcp 100.80.1.2:445", "2 instances dropped"} {
		if !strings.Contains(text, want) {
			t.Errorf("the listing lacks %q:\n%s", want, text)
		}
	}

	daemon := &testUrBridgeDaemon{}
	offCli, offStdout, offStderr := startTestUrSocketCli(t, daemon.method(sidecar.DaemonMethodBridgeDiscovery, true, func(int) (any, error) {
		return &sidecar.DaemonBridgeDevicesReply{}, nil
	}))
	if code := offCli.main(t.Context(), []string{"ur", "bridge", "discovery", "off"}); code != urExitOk {
		t.Fatalf("discovery off: exit %d, stderr %q", code, offStderr.String())
	}
	if printed := offStdout.String(); !strings.Contains(printed, "ur listeners hide device") || strings.Contains(printed, "ur listeners hide --device") {
		t.Errorf("discovery off printed the wrong hide command: %q", printed)
	}
}

// A share that waits for an approval asks once, then the daemon again at each poll, and goes on as soon as it is given. One
// that nobody gives ends when the wait does.
func TestUrBridgeShareGoesOnOnceItIsApproved(t *testing.T) {
	waits := setTestUrBridgeWait(t, &urBridgeSettings{ApprovalPollInterval: time.Second, ApprovalWaitTimeout: 5 * time.Second})
	daemon := &testUrBridgeDaemon{}
	approvalId := sidecar.NewId()
	// the first call reads what a share tells others
	approvedAt := 4
	cli, out, stderr := startTestUrSocketCli(t,
		daemon.method(sidecar.DaemonMethodBridgeShare, true, func(callCount int) (any, error) {
			if callCount < approvedAt {
				return &sidecar.DaemonBridgeShareReply{ApprovalPendingId: &approvalId}, nil
			}
			return &sidecar.DaemonBridgeShareReply{State: "shared"}, nil
		}))
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y", "y"}}, nil }
	if code := cli.main(t.Context(), []string{"ur", "bridge", "share", "synthetic-phone"}); code != urExitOk || *waits != 2 ||
		strings.Count(out.String(), "approval pending") != 1 || !strings.Contains(out.String(), "synthetic-phone, shared") {
		t.Fatalf("exit %d after %d waits: %s%s", code, *waits, out, stderr)
	}
	*waits, approvedAt = 0, 100
	if code := cli.main(t.Context(), []string{"ur", "bridge", "share", "synthetic-phone"}); code != urExitFailed || *waits != 5 || !strings.Contains(stderr.String(), "still pending") {
		t.Fatalf("exit %d after %d waits: %s", code, *waits, stderr)
	}
}
