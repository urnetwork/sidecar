//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"golang.org/x/crypto/ssh"
)

const cloudReleaseManifestName = "ur-cloud-images.json"

// The lowercase digest, two spaces and plain file name that build/all/ursums emits.
var cloudReleaseSumLine = regexp.MustCompile(`^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._+-]*$`)

var errCloudReleaseManifestHash = errors.New("cloud release manifest checksum refused")

// Checks the SSH signature over SHA256SUMS and the digest of the exact manifest artifact named by those sums.
// The caller bounds the input sizes. Cloud admission also requires the ML-DSA-87 signature, a measurement from the
// publisher's manifest format, a current signed policy and verified evidence (DESIGN §4.10, DESIGN-COMPUTE §11.3).
func verifyCloudReleaseManifestSsh(sums []byte, signature []byte, manifest []byte, releaseKeys []ssh.PublicKey) error {
	if err := VerifyComputeReleaseSignature(sums, signature, releaseKeys); err != nil {
		return err
	}
	if len(manifest) == 0 {
		return fmt.Errorf("%w: empty manifest", errCloudReleaseManifestHash)
	}

	// Ursums writes names in order. Tracking the previous name also catches duplicate rows.
	var previousName []byte
	found := false
	for line := range bytes.Lines(sums) {
		row, terminated := bytes.CutSuffix(line, []byte("\n"))
		if !terminated || !cloudReleaseSumLine.Match(row) {
			return fmt.Errorf("%w: malformed SHA256SUMS row", errCloudReleaseManifestHash)
		}
		digest, name, _ := bytes.Cut(row, []byte("  "))
		if bytes.Compare(previousName, name) >= 0 {
			return fmt.Errorf("%w: SHA256SUMS names are repeated or out of order", errCloudReleaseManifestHash)
		}
		previousName = name
		if string(name) != cloudReleaseManifestName {
			continue
		}
		hash := sha256.Sum256(manifest)
		var hashHex [sha256.Size * 2]byte
		hex.Encode(hashHex[:], hash[:])
		if !bytes.Equal(digest, hashHex[:]) {
			return fmt.Errorf("%w: manifest differs from SHA256SUMS", errCloudReleaseManifestHash)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("%w: manifest is missing from SHA256SUMS", errCloudReleaseManifestHash)
	}
	return nil
}
