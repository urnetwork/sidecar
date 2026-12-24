// The keys a release of ur is checked with (DESIGN-COMPUTE §45.7, D-UPD-2, D-UPD-5; owner decision 1149): the ones our
// apps' releases are signed with, an Ed25519 key and an ML-DSA-87 key, whose signatures over SHA256SUMS connect's
// releasesig checks for every updater of ours. factury/release signs with them.
//
//	SHA256SUMS.sig      the Ed25519 signature, base64
//	SHA256SUMS.sigs     both signatures, each with its key's id
//	SHA256SUMS.sshsig   the Ed25519 key's again, for install.sh, which runs before there is any ur. Never read here
//
// Both signatures are demanded, whatever releasesig's DefaultPolicy asks of the apps: no ur is out that knows less. ur
// update, its daily check, ur release fetch and ur release verify all ask here, so none is weaker than another.
//
// A build holds two public keys of each kind, today's and a spare (releasesig.ReleaseKeys), and takes either, so today's
// can be put aside by signing with the spare. Keys a release publishes are never read. Where neither key of a kind can
// sign any more, a person installs once more through install.sh.
//
// A list signed for another product of ours cannot stand in for one of ur's: only ur's lists its archives and its
// ur-release.json, whose exact bytes the check holds to it.

package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/urnetwork/connect/releasesig"
)

// The line every release of ur has for its Linux archive, which names the release.
var urReleaseArchiveLine = regexp.MustCompile(`(?m)^[0-9a-f]{64}  (ur-([0-9]{4}\.[0-9]{1,2}\.[0-9]{1,2}-[0-9]{1,19})-linux-amd64\.tar\.gz)$`)

// A SHA256SUMS line as shasum -a 256 writes it.
var urReleaseSumLine = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)$`)

// The files a release carries beside SHA256SUMS for this check.
func urReleaseSignatureNames() []string {
	return []string{releasesig.SigName, releasesig.SigsName}
}

// Reads a release's file, at most limit bytes of it; false where the release has none.
type urReleaseFetch func(ctx context.Context, name string, limit int64) ([]byte, bool, error)

// Reads a release's SHA256SUMS and its signatures through fetch and verifies both, answering each listed file's SHA-256
// by its name. Nothing the release says is in an error before the signatures verify.
func urReleaseVerifySums(ctx context.Context, settings *urUpdateSettings, keys releasesig.Keys, fetch urReleaseFetch) (map[string]string, error) {
	required := func(name string, limit int64) ([]byte, error) {
		data, found, err := fetch(ctx, name, limit)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("refused: the release has no %s; its sums and both signature files are required", name)
		}
		return data, nil
	}
	sums, err := required(urReleaseSumsName, settings.SumsByteCount)
	if err != nil {
		return nil, err
	}
	signatures := map[string][]byte{}
	for _, name := range urReleaseSignatureNames() {
		if signatures[name], err = required(name, settings.SignatureByteCount); err != nil {
			return nil, err
		}
	}
	if err := urReleaseCheckSignatures(keys, sums, signatures); err != nil {
		return nil, err
	}
	listed := map[string]string{}
	for index, line := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		match := urReleaseSumLine.FindStringSubmatch(line)
		if match == nil {
			return nil, fmt.Errorf("refused: SHA256SUMS line %d is not shasum -a 256's", index+1)
		}
		if _, ok := listed[match[2]]; ok {
			return nil, fmt.Errorf("refused: SHA256SUMS lists %s twice", match[2])
		}
		listed[match[2]] = match[1]
	}
	return listed, nil
}

// Nil only when sums is a release of ur's and both kinds of key signed it, signatures holding each of
// urReleaseSignatureNames.
func urReleaseCheckSignatures(keys releasesig.Keys, sums []byte, signatures map[string][]byte) error {
	archive := urReleaseArchiveLine.FindSubmatch(sums)
	if archive == nil {
		return errors.New("refused: SHA256SUMS lists no archive of ur")
	}
	_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, keys, releasesig.Release{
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
