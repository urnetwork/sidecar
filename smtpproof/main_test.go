package smtpproof_test

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/urnetwork/sidecar/smtpproof"
	"github.com/urnetwork/sidecar/smtpproof/proofprocess"
)

// The argument that makes this test program the edge's check program, cmd/smtpproofcheck.
const testCheckProgramArg = "smtpproof-test-check"

func TestMain(m *testing.M) {
	if 1 < len(os.Args) && os.Args[1] == testCheckProgramArg {
		settings := smtpproof.DefaultPartVerifySettings()
		os.Exit(proofprocess.Main(os.Stdin, os.Stdout, func(statement []byte, proof io.Reader, proofByteCount int64) (bool, error) {
			return smtpproof.CheckPart(context.Background(), settings, statement, proof, proofByteCount)
		}))
	}
	os.Exit(m.Run())
}
