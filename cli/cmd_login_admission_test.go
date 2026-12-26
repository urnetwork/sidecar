package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// ur login ends by saying where the device stands: in, waiting with the number to compare, or unknown.
func TestLoginSaysWhetherTheDeviceWaits(t *testing.T) {
	networkId := sidecar.NewId()
	number := strings.Repeat("12345", 12)
	for _, row := range []struct {
		reply    urLoginAdmissionReply
		want     string
		unwanted string
	}{
		{reply: urLoginAdmissionReply{Admitted: true}, unwanted: "approv"},
		{reply: urLoginAdmissionReply{Waiting: true, SafetyNumber: number}, want: "waits for approval by another of your devices, or by your Team's admin"},
		{reply: urLoginAdmissionReply{Admitted: true, ApproveSafetyNumber: number}, want: "This device is on the network, and " + sidecar.ErrDeviceUnconsented.Error(), unwanted: "Team"},
		{want: "ur status shows it", unwanted: "safety number"},
	} {
		row.reply.NetworkId = networkId
		cli, stdout, _ := newTestUrCli("unused")
		printUrLoginWait(cli, &row.reply)
		said := stdout.String()
		if !strings.Contains(said, row.want) || row.unwanted != "" && strings.Contains(said, row.unwanted) ||
			(row.reply.Waiting || row.reply.ApproveSafetyNumber != "") != strings.Contains(said, sidecar.FormatSafetyNumber(number)) {
			t.Fatalf("%+v reads %q", row.reply, said)
		}
	}
}

// An island's daemon that hosts the networks a test lists.
type testUrIslandNetworksTarget struct {
	*testUrIslandRecoveryTarget
	networks []urNetworkStatus
}

func (self *testUrIslandNetworksTarget) networkStatuses() []urNetworkStatus { return self.networks }

func (self *testUrIslandNetworksTarget) localListeners() []sidecar.DaemonLocalListenerStatus {
	return nil
}

// A mistyped recovery code or a cancelled key prompt comes after the enrollment: ur login still ends by saying that the
// device waits and which number to compare, and its error says that the sign-in stands and what to run for the rest, by
// the network's id where the daemon hosts another one too, which would refuse that command without it.
func TestLoginSaysTheWaitWhenAnOfferFails(t *testing.T) {
	number := strings.Repeat("12345", 12)
	for _, row := range []struct {
		name     string
		lines    []string
		presence error
		several  bool
		want     string
	}{
		{name: "a mistyped code", lines: []string{"yes", "abandon abandon abandon"}, want: "To try again, run ur keychain recovery-bind"},
		{name: "a mistyped code beside another network", lines: []string{"yes", "abandon abandon abandon"}, several: true, want: "To try again, run ur keychain recovery-bind"},
		{name: "a cancelled key prompt", lines: []string{"n"}, presence: errors.New("the prompt was cancelled"), want: "the prompt was cancelled. To try again, run ur keys add-presence"},
		{name: "a cancelled key prompt beside another network", lines: []string{"n"}, presence: errors.New("the prompt was cancelled"), several: true, want: "the prompt was cancelled. To try again, run ur keys add-presence"},
	} {
		target := &testUrIslandNetworksTarget{testUrIslandRecoveryTarget: newTestIslandRecoveryTarget(true)}
		target.networks = []urNetworkStatus{{NetworkId: target.networkId}}
		option := ""
		if row.several {
			target.networks = append(target.networks, urNetworkStatus{NetworkId: sidecar.NewId()})
			option = " --network=" + target.networkId.String()
		}
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			noStores := func() []sidecar.SidecarHostCredentialStore { return nil }
			if err := registerUrDaemonMethods(daemon, "test", target, osKeyStoreKeyFile, noStores); err != nil {
				t.Fatal(err)
			}
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodLoginAdmission, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				return &urLoginAdmissionReply{NetworkId: target.networkId, Waiting: true, SafetyNumber: number}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		})
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.login = func(context.Context, *urCli, string) (string, func(), error) {
			return "ur-authkey-synthetic", func() {}, nil
		}
		cli.offerPresenceKey = func(context.Context, *urCli, string) error { return row.presence }
		tty := &testTty{lines: row.lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), []string{"ur", "login"})
		if code == urExitOk || len(target.authKeys) != 1 || len(target.bindings) != 0 {
			t.Errorf("%s: exit %d, %d enrollments, %d bindings", row.name, code, len(target.authKeys), len(target.bindings))
		}
		if said := stdout.String(); !strings.Contains(said, "waits for approval") || !strings.Contains(said, sidecar.FormatSafetyNumber(number)) {
			t.Errorf("%s: the login ended with %q", row.name, said)
		}
		if refused := stderr.String(); !strings.Contains(refused, "this device is signed in") || !strings.HasSuffix(refused, row.want+option+"\n") {
			t.Errorf("%s: the error reads %q", row.name, refused)
		}
	}
}

// ur login names its network by the label api gives it, which the daemon may read a moment after the enrollment, and by
// its id when none comes within the bound.
func TestLoginNamesItsNetworkByItsLabel(t *testing.T) {
	settings := &urLoginAdmissionSettings{NameTimeout: urTestTimeout, ReadInterval: time.Millisecond}
	reads := 0
	name := awaitUrLoginNetworkName(t.Context(), func() string {
		reads++
		if reads < 3 {
			return ""
		}
		return "k7q2m9"
	}, settings)
	if name != "k7q2m9" || reads != 3 {
		t.Fatalf("the login names its network %q after %d reads", name, reads)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if name := awaitUrLoginNetworkName(ended, func() string { return "" }, settings); name != "" {
		t.Fatalf("a network with no label read is named %q", name)
	}
	networkId := sidecar.NewId()
	cli, _, _ := newTestUrCli("unused")
	if said := urSignedInName(cli, networkId, name); !strings.HasPrefix(said, "k7q2m9 on ") {
		t.Fatalf("the sign-in reads %q", said)
	}
	if said := urSignedInName(cli, networkId, ""); !strings.HasPrefix(said, networkId.String()+" on ") {
		t.Fatalf("a sign-in with no label read reads %q", said)
	}
}
