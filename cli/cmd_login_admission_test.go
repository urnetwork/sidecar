package main

import (
	"strings"
	"testing"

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
		{want: "ur status shows it", unwanted: "safety number"},
	} {
		row.reply.NetworkId = networkId
		cli, stdout, _ := newTestUrCli("unused")
		printUrLoginWait(cli, &row.reply)
		said := stdout.String()
		if !strings.Contains(said, row.want) || row.unwanted != "" && strings.Contains(said, row.unwanted) ||
			row.reply.Waiting != strings.Contains(said, sidecar.FormatSafetyNumber(number)) {
			t.Fatalf("%+v reads %q", row.reply, said)
		}
	}
}
