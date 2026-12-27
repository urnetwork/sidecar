//go:build !sidecar_http && !ios_extension

package sidecar

import "testing"

func TestEveryLogStartsWithTheSpendCheck(t *testing.T) {
	if _, ok := DefaultConfigLogSettings().AclSpendCheck.(*SpendCheck); !ok {
		t.Fatal("the default installs no spend check")
	}
	if _, ok := DefaultConfigSequencerSettings().Verifier.AclSpendCheck.(*SpendCheck); !ok {
		t.Fatal("a sequencer's default installs no spend check")
	}
	net, grantAt := newTestSpentGrantNet(t)
	log, err := net.replay(testConfigLogSettings(), grantAt)
	if err != nil {
		t.Fatal(err)
	}
	if kept := log.keptEntry(grantAt); !kept.verdictHeld || !kept.verdict.Accepted() {
		t.Fatalf("the approval at the default: %+v", kept.verdict)
	}
}
