//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A signature cmd/ur-sign itself made passes the operator check's ML-DSA-87 half, and over other bytes doesn't: the two
// copies of the line forms agree. ur-sign links only the standard library, so neither can import the other.
// The go command builds it, which a js program can't start.
func TestComputeOperatorSignatureTakesUrSigns(t *testing.T) {
	directory := t.TempDir()
	urSign := filepath.Join(directory, "ur-sign")
	if runtime.GOOS == "windows" {
		urSign += ".exe"
	}
	build := exec.Command("go", "build", "-o", urSign, "./cmd/ur-sign")
	build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building ur-sign: %v\n%s", err, output)
	}
	private, public := filepath.Join(directory, "operator.private"), filepath.Join(directory, "operator.mldsa")
	file, signature := filepath.Join(directory, "message"), filepath.Join(directory, "message.mldsa")
	message := []byte("urnetwork test message\n")
	if err := os.WriteFile(file, message, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"keygen", private, public}, {"sign", private, file, signature}} {
		if output, err := exec.Command(urSign, args...).CombinedOutput(); err != nil {
			t.Fatalf("ur-sign %s: %v\n%s", args[0], err, output)
		}
	}
	publicLine, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	encoding, err := base64.StdEncoding.DecodeString(strings.Fields(string(publicLine))[1])
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encoding)
	if err != nil {
		t.Fatal(err)
	}
	signatureLine, err := os.ReadFile(signature)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCloudReleaseMldsa(message, signatureLine, key); err != nil {
		t.Errorf("ur-sign's signature was refused: %v", err)
	}
	if err := verifyCloudReleaseMldsa(append(message, 'x'), signatureLine, key); err == nil {
		t.Error("ur-sign's signature passed over other bytes")
	}
}
