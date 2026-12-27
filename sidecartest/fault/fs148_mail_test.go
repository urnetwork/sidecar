//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

package fault

// FS-148's mail case on T2 (fs148_mail.go), each run on a Net of its own.

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The main case: a paired device reads and acts on the receiver's mailbox, an unpaired one is told who holds it.
func TestFs148MailPairedReadsTheReceiver(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148MailPairedReadsTheReceiver(t, net)
}

// Its twin: the unpaired device pairs and then reads.
func TestFs148MailUnpairedPairsAndReads(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148MailUnpairedPairsAndReads(t, net)
}

// The row's own twin: on one shared store a device reads the mailbox itself.
func TestFs148MailProSharesOneStore(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	Fs148MailProSharesOneStore(t, net)
}
