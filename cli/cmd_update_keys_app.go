// The keys our apps' own updates are signed with, as urReleaseKeys (cmd_update_keys.go): an Ed25519 key and an ML-DSA-87
// key, whose signatures over SHA256SUMS connect's releasesig writes and checks for every updater of ours.
//
// These sign ur's releases (owner decision 1149), and factury/release signs with them already. Here they stand beside
// the offline pair they replace, tested with keys the tests make: newUrUpdateHost's releaseKeys line still answers that
// pair, which this build doesn't pin, so ur refuses every release until the line answers urAppReleaseKeys with
// releasesig.ReleaseKeys, the public keys every updater of ours is built with.
//
// A release signed by them carries SHA256SUMS.sig, the Ed25519 signature, and SHA256SUMS.sigs, both signatures with their
// keys' ids. Both are demanded here, whatever releasesig's DefaultPolicy asks of the apps: no ur is out that knows less.
// A list signed for another product of ours cannot stand in for one of ur's: only ur's lists its archives and its
// ur-release.json, whose exact bytes the check holds to it.

package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/urnetwork/connect/releasesig"
)

// The line every release of ur has for its Linux archive, which names the release.
var urReleaseArchiveLine = regexp.MustCompile(`(?m)^[0-9a-f]{64}  (ur-([0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,19})-linux-amd64\.tar\.gz)$`)

// The app update keys as urReleaseKeys.
type urAppReleaseKeys struct {
	keys releasesig.Keys
}

func (self *urAppReleaseKeys) signatureNames() []string {
	return []string{releasesig.SigName, releasesig.SigsName}
}

func (self *urAppReleaseKeys) kinds() []string {
	return []string{"Ed25519", "ML-DSA-87"}
}

// Both signatures must verify, and sums must be a release of ur's.
func (self *urAppReleaseKeys) verify(ctx context.Context, sums []byte, signatures map[string][]byte, fetch urReleaseFetch) error {
	archive := urReleaseArchiveLine.FindSubmatch(sums)
	if archive == nil {
		return errors.New("refused: SHA256SUMS lists no archive of ur")
	}
	_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, self.keys, releasesig.Release{
		Version:    string(archive[2]),
		Sha256Sums: sums,
		Sig:        signatures[releasesig.SigName],
		Sigs:       signatures[releasesig.SigsName],
	}, string(archive[1]))
	if err != nil {
		return fmt.Errorf("refused: SHA256SUMS is not signed by both release keys: %w", err)
	}
	return nil
}
