// smtpproofcheck checks one part of a send's proof and answers whether it holds: the program that ur smtpedge starts for
// each part (smtpedgeservice/proofprocess, which says what it reads and writes and puts its limits on it). It takes no
// argument, file, environment or network, and prints nothing a sender wrote.
package main

import (
	"context"
	"io"
	"os"

	"github.com/urnetwork/sidecar/smtpedgeservice/proofprocess"
	"github.com/urnetwork/sidecar/smtpproof"
)

func main() {
	settings := smtpproof.DefaultPartVerifySettings()
	os.Exit(proofprocess.Main(os.Stdin, os.Stdout, func(statement []byte, proof io.Reader, proofByteCount int64) (bool, error) {
		// its processor time is its bound (proofprocess), and its parent ends it
		return smtpproof.CheckPart(context.Background(), settings, statement, proof, proofByteCount)
	}))
}
