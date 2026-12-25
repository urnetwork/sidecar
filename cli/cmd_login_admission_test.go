package main

import (
	"context"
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
