// ur-sign makes and checks the ML-DSA-87 half of a file's two offline signatures (owner decisions 821's answer 6 and
// 822): one by an RSA-4096 key with `ssh-keygen -Y sign -n ur-release`, one by an ML-DSA-87 key with this, under FIPS
// 204 context ur-release. ur's own releases aren't signed this way since owner decision 1149. An operator's clearing of
// a compute stop is (computeservice/chain_stop.go), and VerifyComputeOperatorSignature (cloud_release.go) checks both. It
// links nothing but Go's standard library, so an offline machine builds it from a reviewed tree with nothing fetched.
//
//	ur-sign keygen <private> <public>         a new key: the private seed and the public line, neither overwritten
//	ur-sign public <private>                   prints the public line of a private key
//	ur-sign fingerprint <public>               prints a public key's SHA256: fingerprint
//	ur-sign sign <private> <file> <signature>  signs file's bytes; never overwrites signature
//	ur-sign verify <public> <file> <signature> exits 0 only when the signature is the public key's over file's bytes
//
// The file forms, each one line of space-separated fields:
//
//	public key         ml-dsa-87 <base64 public key, 2592 bytes> [comment]
//	private key        ml-dsa-87-private <base64 seed, 32 bytes>
//	signature          ml-dsa-87 ur-release <base64 signature, 4627 bytes>
//
// Any other form is refused, an ML-DSA-65 key above all: these keys are ML-DSA-87 (owner decision 822), apart
// from the ML-DSA-65 statement and token contracts. Generating a key here is the key ceremony's step, the holders'
// alone: tests make throwaway keys in temporary directories, and no key is written to this repository.
//
// exit: 0 done; 1 refused or failed; 64 usage
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// The release keys' FIPS 204 context, the same word as the SSH signature's namespace.
	releaseContext = "ur-release"
	// The algorithm word of the public key and signature lines.
	publicKeyType = "ml-dsa-87"
	// The algorithm word of the private key line.
	privateKeyType = "ml-dsa-87-private"
	// The longest key or signature file read: a signature line is about 6.2 KiB.
	maxLineFileSize = 16 << 10
	// The longest file signed or verified: SHA256SUMS is a few KiB, so this bound is far from any real one.
	maxSignedFileSize = 16 << 20
)

const (
	exitOk      = 0
	exitRefused = 1
	exitUsage   = 64
)

var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	err := dispatch(args, stdout)
	switch {
	case err == nil:
		return exitOk
	case errors.Is(err, errUsage):
		fmt.Fprintln(stderr, "usage: ur-sign keygen <private> <public> | public <private> | fingerprint <public> | "+
			"sign <private> <file> <signature> | verify <public> <file> <signature>")
		return exitUsage
	default:
		fmt.Fprintf(stderr, "ur-sign: %v\n", err)
		return exitRefused
	}
}

func dispatch(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	command, args := args[0], args[1:]
	switch {
	case command == "keygen" && len(args) == 2:
		return keygen(args[0], args[1])
	case command == "public" && len(args) == 1:
		privateKey, err := readPrivateKey(args[0])
		if err != nil {
			return err
		}
		_, err = io.WriteString(stdout, FormatPublicKey(privateKey.PublicKey()))
		return err
	case command == "fingerprint" && len(args) == 1:
		publicKey, err := readPublicKey(args[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, Fingerprint(publicKey))
		return err
	case command == "sign" && len(args) == 3:
		return sign(args[0], args[1], args[2])
	case command == "verify" && len(args) == 3:
		publicKey, err := readPublicKey(args[0])
		if err != nil {
			return err
		}
		message, err := readBounded(args[1], maxSignedFileSize)
		if err != nil {
			return err
		}
		signature, err := readBounded(args[2], maxLineFileSize)
		if err != nil {
			return err
		}
		if err := VerifyRelease(publicKey, message, signature); err != nil {
			return fmt.Errorf("%s: %w", args[2], err)
		}
		_, err = fmt.Fprintf(stdout, "good ML-DSA-87 ur-release signature by %s\n", Fingerprint(publicKey))
		return err
	default:
		return errUsage
	}
}

func keygen(privatePath string, publicPath string) error {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return err
	}
	if err := writeNew(privatePath, []byte(privateKeyType+" "+base64.StdEncoding.EncodeToString(privateKey.Bytes())+"\n"), 0o600); err != nil {
		return err
	}
	return writeNew(publicPath, []byte(FormatPublicKey(privateKey.PublicKey())), 0o644)
}

func sign(privatePath string, messagePath string, signaturePath string) error {
	privateKey, err := readPrivateKey(privatePath)
	if err != nil {
		return err
	}
	message, err := readBounded(messagePath, maxSignedFileSize)
	if err != nil {
		return err
	}
	signature, err := privateKey.Sign(nil, message, &mldsa.Options{Context: releaseContext})
	if err != nil {
		return err
	}
	line := []byte(publicKeyType + " " + releaseContext + " " + base64.StdEncoding.EncodeToString(signature) + "\n")
	// the signature is checked before it is written, as ur-sign-release.zsh checks the SSH one
	if err := VerifyRelease(privateKey.PublicKey(), message, line); err != nil {
		return fmt.Errorf("the new signature does not verify; nothing is written: %w", err)
	}
	return writeNew(signaturePath, line, 0o644)
}

// The public key's line as RELEASE-KEY.mldsa holds it.
func FormatPublicKey(publicKey *mldsa.PublicKey) string {
	return publicKeyType + " " + base64.StdEncoding.EncodeToString(publicKey.Bytes()) + " " + releaseContext + "\n"
}

// SHA256: and the unpadded base64 of the public key's encoding's SHA-256, as ssh-keygen -l prints its own.
func Fingerprint(publicKey *mldsa.PublicKey) string {
	sum := sha256.Sum256(publicKey.Bytes())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// The one ML-DSA-87 key a RELEASE-KEY.mldsa line holds; any other form is refused.
func ParsePublicKey(data []byte) (*mldsa.PublicKey, error) {
	fields, err := oneLine(data)
	if err != nil {
		return nil, err
	}
	if fields[0] != publicKeyType {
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

// Nil only when signature, a SHA256SUMS.mldsa line, is publicKey's ML-DSA-87 signature over message's exact bytes
// under context ur-release.
func VerifyRelease(publicKey *mldsa.PublicKey, message []byte, signature []byte) error {
	fields, err := oneLine(signature)
	if err != nil {
		return err
	}
	if len(fields) != 3 || fields[0] != publicKeyType || fields[1] != releaseContext {
		return errors.New("not an ml-dsa-87 ur-release signature line")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(fields[2])
	if err != nil || len(raw) != mldsa.MLDSA87SignatureSize {
		return errors.New("the signature is not 4627 bytes of base64")
	}
	if err := mldsa.Verify(publicKey, message, raw, &mldsa.Options{Context: releaseContext}); err != nil {
		return errors.New("the ML-DSA-87 signature does not verify")
	}
	return nil
}

func parsePrivateKey(data []byte) (*mldsa.PrivateKey, error) {
	fields, err := oneLine(data)
	if err != nil {
		return nil, err
	}
	if len(fields) != 2 || fields[0] != privateKeyType {
		return nil, errors.New("not an ml-dsa-87-private key line")
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, errors.New("the private key is not a 32-byte seed in base64")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
}

// The fields of exactly one non-empty line, ending in one newline or none.
func oneLine(data []byte) ([]string, error) {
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

func readPublicKey(path string) (*mldsa.PublicKey, error) {
	data, err := readBounded(path, maxLineFileSize)
	if err != nil {
		return nil, err
	}
	publicKey, err := ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return publicKey, nil
}

func readPrivateKey(path string) (*mldsa.PrivateKey, error) {
	data, err := readBounded(path, maxLineFileSize)
	if err != nil {
		return nil, err
	}
	privateKey, err := parsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return privateKey, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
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
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// Writes a file that must not exist yet, removing it again if the write fails.
func writeNew(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
