package smtpproof_test

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/smtpproof"
	"github.com/urnetwork/sidecar/smtpproof/proofprocess"
)

// The edge's verifier over the check program itself, as ur smtpedge runs it: it holds the one proof version, a true
// proof passes, a false one is refused, and a program that can't run says nothing of the proof.
func TestPartVerifierChecksInAProcessOfItsOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Fatalf("the edge's check runs on linux, not %s", runtime.GOOS)
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	processSettings := proofprocess.DefaultSettings()
	processSettings.Path, processSettings.Args = path, []string{testCheckProgramArg}
	verifier, err := smtpproof.NewPartVerifier(smtpproof.DefaultVerifierSettings(), proofprocess.NewChecker(processSettings).Check)
	if err != nil {
		t.Fatal(err)
	}
	version := smtpproof.PartProofVersion()
	if !verifier.HoldsKeySet(version[:]) || verifier.HoldsKeySet(nil) || verifier.HoldsKeySet(make([]byte, 32)) {
		t.Error("the verifier holds another proof version than this build's")
	}
	verify := smtpproof.ExportCheckedPart(t)
	start := time.Now()
	if err := verify(verifier, smtpproof.ExportCheckedPartSendId); err != nil {
		t.Fatalf("the honest proof: %v", err)
	}
	t.Logf("checked in %v", time.Since(start))
	if err := verify(verifier, "another-id"); err == nil || errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("the proof under another send: %v", err)
	}
	processSettings.Path = path + ".missing"
	broken, err := smtpproof.NewPartVerifier(smtpproof.DefaultVerifierSettings(), proofprocess.NewChecker(processSettings).Check)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(broken, smtpproof.ExportCheckedPartSendId); !errors.Is(err, sidecar.ErrSmtpPartUnchecked) {
		t.Errorf("with no program: %v", err)
	}
}
