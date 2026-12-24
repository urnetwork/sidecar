// ur release verify (DESIGN §4.10, D-REPO-12; owner decisions 821's answer 6, 822 and 1149): checks a directory holding a
// release's files, as they are downloaded from github.com/urnetwork/sidecar/releases or as the holders signed them:
// SHA256SUMS with every signature this build demands, and every file beside them that the sums list.
//
//	ur release verify <dir> [--key=<rsa>] [--mldsa-key=<mldsa>]
//
// It asks the same keys as ur update (cmd_update_keys.go), and a release with a signature missing or bad is refused.
// Today they are the two offline ones: SHA256SUMS.sig, the RSA-4096 key's SSH signature under namespace ur-release, and
// SHA256SUMS.mldsa, the ML-DSA-87 key's signature under FIPS 204 context ur-release, as cmd/ur-sign writes it. This build
// pins them (attest_policy_root.go's RSA line and urReleaseMldsaKeys below), empty in a source build until the key
// ceremony, so a source build refuses every release unless the person names both published key files, RELEASE-KEY.pub
// and RELEASE-KEY.mldsa. An older key form is refused by name: an Ed25519 or shorter RSA line, an ML-DSA-65 key.
//
// Once everything passes it prints the commit of github.com/urnetwork/sidecar that ur-release.json says ur was built
// from, so anyone can build it again.
//
// The ML-DSA-87 lines' forms are cmd/ur-sign's, written again here because that program links only the standard
// library and cannot be imported; cmd_release_verify_test.go checks a signature ur-sign itself made.

package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"
	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar"
)

// The release's ML-DSA-87 key as RELEASE-KEY.mldsa writes it, beside attest_policy_root.go's RSA line. A
// cryptographic constant, set once by the key ceremony; empty pins nothing.
const urReleaseMldsaKeys = ""

// A release's signed sums.
const urReleaseSumsName = "SHA256SUMS"

const (
	// The FIPS 204 context and SSH namespace both release signatures are made under.
	urReleaseContext = "ur-release"
	// The ML-DSA-87 lines' algorithm word.
	urReleaseMldsaType = "ml-dsa-87"
	// The RSA key's size: no other is a release key.
	urReleaseRsaBits = 4096
	// The longest key file read.
	urReleaseLineMaxByteCount = 64 << 10
)

// A SHA256SUMS line as shasum -a 256 writes it.
var urReleaseSumLine = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]*)$`)

func init() {
	registerUrCommand(&urCommand{
		name:    "release",
		usage:   "  ur release verify <dir> [--key=<rsa>] [--mldsa-key=<mldsa>]\n  ur release fetch <dir> [<file>...]",
		summary: "check a release's SHA256SUMS against both release keys, and the files it lists, or fetch the newest release checked so",
		run:     runUrRelease,
	})
}

func runUrRelease(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if urOptionBool(options, "fetch") {
		return runUrReleaseFetch(ctx, cli, options)
	}
	return runUrReleaseVerify(ctx, cli, options)
}

func runUrReleaseVerify(ctx context.Context, cli *urCli, options docopt.Opts) error {
	updater := cli.updater()
	keys, err := urReleaseVerifyKeys(updater, urOptionString(options, "--key"), urOptionString(options, "--mldsa-key"))
	if err != nil {
		return err
	}
	verified, err := urReleaseVerifyDirectory(ctx, updater.settings, urOptionString(options, "<dir>"), keys)
	if err != nil {
		return err
	}
	for _, line := range verified {
		cli.printf("%s\n", line)
	}
	return nil
}

// The keys ur update checks with, or the two offline keys where the person names a file for either.
func urReleaseVerifyKeys(updater *urUpdater, rsaPath string, mldsaPath string) (urReleaseKeys, error) {
	if rsaPath == "" && mldsaPath == "" {
		keys, err := updater.host.releaseKeys(updater.settings)
		if err != nil {
			return nil, fmt.Errorf("%w; name RELEASE-KEY.pub with --key and RELEASE-KEY.mldsa with --mldsa-key", err)
		}
		return keys, nil
	}
	rsaKeys, err := urReleaseRsaKeys(rsaPath)
	if err != nil {
		return nil, err
	}
	mldsaKey, err := urReleaseMldsaKey(mldsaPath)
	if err != nil {
		return nil, err
	}
	return &urOfflineReleaseKeys{pair: &urUpdateKeyPair{rsaKeys: rsaKeys, mldsaKey: mldsaKey}}, nil
}

// The RSA keys: the named file's, else this build's pin. Each must be a bare ssh-rsa key of 4096 bits.
func urReleaseRsaKeys(path string) ([]ssh.PublicKey, error) {
	if path == "" {
		keys := sidecar.ComputeReleaseKeys()
		if len(keys) == 0 {
			return nil, errors.New("this build pins no RSA release key; name RELEASE-KEY.pub with --key")
		}
		for _, key := range keys {
			if err := urReleaseRsaKeyAllowed(key); err != nil {
				return nil, err
			}
		}
		return keys, nil
	}
	data, err := urReleaseReadBounded(path, urReleaseLineMaxByteCount)
	if err != nil {
		return nil, err
	}
	key, err := urReleaseParseRsaKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return []ssh.PublicKey{key}, nil
}

// RELEASE-KEY.pub's one line: one ssh-rsa key of 4096 bits, never a certificate.
func urReleaseParseRsaKey(data []byte) (ssh.PublicKey, error) {
	if bytes.Count(bytes.TrimSpace(data), []byte("\n")) != 0 {
		return nil, errors.New("not one key line")
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, errors.New("not an authorized_keys line")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not one key line")
	}
	return key, urReleaseRsaKeyAllowed(key)
}

func urReleaseRsaKeyAllowed(key ssh.PublicKey) error {
	if key.Type() != ssh.KeyAlgoRSA {
		return fmt.Errorf("a %s key is not a release key: the release keys are RSA-4096 and ML-DSA-87 (owner decision 822)", key.Type())
	}
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return errors.New("the RSA key does not parse")
	}
	rsaKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() != urReleaseRsaBits {
		return errors.New("the RSA key is not 4096 bits: the release keys are RSA-4096 and ML-DSA-87 (owner decision 822)")
	}
	return nil
}

// The ML-DSA-87 key: the named file's, else this build's pin.
func urReleaseMldsaKey(path string) (*mldsa.PublicKey, error) {
	data := []byte(urReleaseMldsaKeys)
	if path == "" {
		if urReleaseMldsaKeys == "" {
			return nil, errors.New("this build pins no ML-DSA-87 release key; name RELEASE-KEY.mldsa with --mldsa-key")
		}
	} else {
		var err error
		if data, err = urReleaseReadBounded(path, urReleaseLineMaxByteCount); err != nil {
			return nil, err
		}
	}
	key, err := urReleaseParseMldsaKey(data)
	if err != nil && path != "" {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, err
}

// RELEASE-KEY.mldsa's one line, "ml-dsa-87 <base64> [comment]"; an ML-DSA-65 key or any other form is refused.
func urReleaseParseMldsaKey(data []byte) (*mldsa.PublicKey, error) {
	fields, err := urReleaseOneLine(data)
	if err != nil {
		return nil, err
	}
	if fields[0] != urReleaseMldsaType {
		if strings.HasPrefix(fields[0], "ml-dsa-") || strings.HasPrefix(fields[0], "ssh-") {
			return nil, fmt.Errorf("a %s key is not a release key: the release key is ML-DSA-87 (owner decision 822)", fields[0])
		}
		return nil, errors.New("not an ml-dsa-87 public key line")
	}
	if len(fields) != 2 && len(fields) != 3 {
		return nil, errors.New("not an ml-dsa-87 public key line")
	}
	encoding, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil || len(encoding) != mldsa.MLDSA87PublicKeySize {
		return nil, errors.New("the ml-dsa-87 public key is not 2592 bytes of base64")
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), encoding)
}

// Nil only when signature, a SHA256SUMS.mldsa line "ml-dsa-87 ur-release <base64>", is key's over message.
func urReleaseVerifyMldsa(key *mldsa.PublicKey, message []byte, signature []byte) error {
	fields, err := urReleaseOneLine(signature)
	if err != nil {
		return err
	}
	if len(fields) != 3 || fields[0] != urReleaseMldsaType || fields[1] != urReleaseContext {
		return errors.New("not an ml-dsa-87 ur-release signature line")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(raw) != mldsa.MLDSA87SignatureSize {
		return errors.New("the signature is not 4627 bytes of base64")
	}
	if err := mldsa.Verify(key, message, raw, &mldsa.Options{Context: urReleaseContext}); err != nil {
		return errors.New("the ML-DSA-87 signature does not verify")
	}
	return nil
}

// The fields of exactly one line of single-space-separated fields, ending in one newline or none.
func urReleaseOneLine(data []byte) ([]string, error) {
	text := string(bytes.TrimSuffix(data, []byte("\n")))
	if strings.ContainsAny(text, "\r\n") {
		return nil, errors.New("more than one line")
	}
	fields := strings.Split(text, " ")
	for _, field := range fields {
		if field == "" {
			return nil, errors.New("not one line of single-space-separated fields")
		}
	}
	return fields, nil
}

// Checks directory's SHA256SUMS against every one of keys, then each listed file present beside it, answering a line per
// check for the person. Any failure refuses the whole release.
func urReleaseVerifyDirectory(ctx context.Context, settings *urUpdateSettings, directory string, keys urReleaseKeys) ([]string, error) {
	listed, err := urReleaseVerifySums(ctx, settings, keys, func(ctx context.Context, name string, limit int64) ([]byte, bool, error) {
		data, err := urReleaseReadBounded(filepath.Join(directory, name), limit)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return data, err == nil, err
	})
	if err != nil {
		return nil, err
	}
	verified := []string{}
	for _, kind := range keys.kinds() {
		verified = append(verified, "SHA256SUMS: "+kind+" signature good")
	}
	for _, name := range slices.Sorted(maps.Keys(listed)) {
		sum, err := urReleaseFileSum(filepath.Join(directory, name))
		if errors.Is(err, os.ErrNotExist) {
			verified = append(verified, name+": not here")
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("refused: %s: %w", name, err)
		}
		if sum != listed[name] {
			return nil, fmt.Errorf("refused: %s does not match its signed sum", name)
		}
		verified = append(verified, name+": good")
	}
	if commit := urReleaseVerifiedCommit(settings, directory, listed); commit != "" {
		verified = append(verified, "built from github.com/urnetwork/sidecar at "+commit)
	}
	return append(verified, "release verified"), nil
}

// The commit the release's statement in directory names, the bytes the signed sums list; empty where it is not here or
// names none.
func urReleaseVerifiedCommit(settings *urUpdateSettings, directory string, listed map[string]string) string {
	data, err := urReleaseReadBounded(filepath.Join(directory, urUpdateStatementName), settings.StatementByteCount)
	if err != nil || listed[urUpdateStatementName] != fmt.Sprintf("%x", sha256.Sum256(data)) {
		return ""
	}
	statement, _, err := parseUrUpdateStatement(data)
	if err != nil {
		return ""
	}
	return statement.Commit
}

func urReleaseResult(err error) string {
	if err == nil {
		return "good"
	}
	return err.Error()
}

// A regular file's SHA-256 in hex.
func urReleaseFileSum(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func urReleaseReadBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if limit < int64(len(data)) {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), limit)
	}
	return data, nil
}
