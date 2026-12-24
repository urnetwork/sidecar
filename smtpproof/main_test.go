package smtpproof

import (
	"context"
	"io"
	"os"
	"testing"

	"github.com/urnetwork/sidecar/smtpedgeservice/proofprocess"
)

// The argument that makes this test program the edge's check program, cmd/smtpproofcheck.
const testCheckProgramArg = "smtpproof-test-check"

// For the package's external tests.
const ExportTestCheckProgramArg = testCheckProgramArg

func TestMain(m *testing.M) {
	if 1 < len(os.Args) && os.Args[1] == testCheckProgramArg {
		settings := DefaultPartVerifySettings()
		os.Exit(proofprocess.Main(os.Stdin, os.Stdout, func(statement []byte, proof io.Reader, proofByteCount int64) (bool, error) {
			return CheckPart(context.Background(), settings, statement, proof, proofByteCount)
		}))
	}
	os.Exit(m.Run())
}
