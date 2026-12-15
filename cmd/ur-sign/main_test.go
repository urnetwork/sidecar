// SPDX-License-Identifier: MPL-2.0

// ur-sign's round trip and refusals. Every key is a throwaway one, made in a temporary directory and gone with it.

package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func runUrSign(t *testing.T, args ...string) (int, string) {
	t.Helper()
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	code := run(args, stdout, stderr)
	return code, stdout.String() + stderr.String()
}

// A throwaway key pair and a file to sign, in a temporary directory.
func newSignFixture(t *testing.T) (string, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	private := filepath.Join(directory, "release.private")
	public := filepath.Join(directory, "RELEASE-KEY.mldsa")
	if code, output := runUrSign(t, "keygen", private, public); code != exitOk {
		t.Fatalf("keygen: %d %s", code, output)
	}
	sums := filepath.Join(directory, "SHA256SUMS")
	if err := os.WriteFile(sums, []byte(strings.Repeat("0", 64)+"  ur-release.json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return private, public, sums, filepath.Join(directory, "SHA256SUMS.mldsa")
}

func TestSignThenVerify(t *testing.T) {
	private, public, sums, signature := newSignFixture(t)
	if code, output := runUrSign(t, "sign", private, sums, signature); code != exitOk {
		t.Fatalf("sign: %d %s", code, output)
	}
	code, output := runUrSign(t, "verify", public, sums, signature)
	if code != exitOk {
		t.Fatalf("verify: %d %s", code, output)
	}
	_, fingerprint := runUrSign(t, "fingerprint", public)
	if !strings.HasPrefix(fingerprint, "SHA256:") || !strings.Contains(output, strings.TrimSpace(fingerprint)) {
		t.Errorf("verify names no fingerprint %q: %s", fingerprint, output)
	}
	_, derived := runUrSign(t, "public", private)
	published, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	if derived != string(published) {
		t.Errorf("public prints %q, keygen wrote %q", derived, published)
	}
	info, err := os.Stat(private)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the private key's mode is not 0600: %v %v", info, err)
	}
	if line := strings.Fields(string(published)); len(line) != 3 || line[0] != "ml-dsa-87" || line[2] != "ur-release" {
		t.Errorf("RELEASE-KEY.mldsa's form: %q", published)
	}
}

func TestVerifyRefusesTamperedSums(t *testing.T) {
	private, public, sums, signature := newSignFixture(t)
	if code, output := runUrSign(t, "sign", private, sums, signature); code != exitOk {
		t.Fatalf("sign: %d %s", code, output)
	}
	if err := os.WriteFile(sums, []byte(strings.Repeat("1", 64)+"  ur-release.json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, output := runUrSign(t, "verify", public, sums, signature); code != exitRefused || !strings.Contains(output, "does not verify") {
		t.Fatalf("tampered sums verified: %d %s", code, output)
	}
}

func TestVerifyRefusesABadSignature(t *testing.T) {
	private, public, sums, signature := newSignFixture(t)
	otherPrivate, _, _, _ := newSignFixture(t)
	if code, output := runUrSign(t, "sign", otherPrivate, sums, signature); code != exitOk {
		t.Fatalf("sign: %d %s", code, output)
	}
	if code, output := runUrSign(t, "verify", public, sums, signature); code != exitRefused {
		t.Fatalf("another key's signature verified: %d %s", code, output)
	}

	// right key, another context: a signature made for something other than a release never passes for one
	data, err := os.ReadFile(private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := parsePrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	message, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	for name, options := range map[string]*mldsa.Options{"no context": nil, "another context": {Context: "ur-compute-policy"}} {
		raw, err := key.Sign(nil, message, options)
		if err != nil {
			t.Fatal(err)
		}
		line := "ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(raw) + "\n"
		if err := VerifyRelease(key.PublicKey(), message, []byte(line)); err == nil {
			t.Errorf("%s: a signature outside ur-release verified", name)
		}
	}

	// malformed lines
	raw, err := key.Sign(nil, message, &mldsa.Options{Context: releaseContext})
	if err != nil {
		t.Fatal(err)
	}
	good := base64.StdEncoding.EncodeToString(raw)
	flipped := append([]byte{}, raw...)
	flipped[100] ^= 1
	for name, line := range map[string]string{
		"good":            "ml-dsa-87 ur-release " + good + "\n",
		"flipped":         "ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(flipped) + "\n",
		"ml-dsa-65 word":  "ml-dsa-65 ur-release " + good + "\n",
		"other context":   "ml-dsa-87 ur-compute-policy " + good + "\n",
		"short":           "ml-dsa-87 ur-release " + base64.StdEncoding.EncodeToString(raw[:100]) + "\n",
		"two lines":       "ml-dsa-87 ur-release " + good + "\n\n",
		"double space":    "ml-dsa-87  ur-release " + good + "\n",
		"empty":           "",
		"trailing field":  "ml-dsa-87 ur-release " + good + " x\n",
		"carriage return": "ml-dsa-87 ur-release " + good + "\r\n",
	} {
		err := VerifyRelease(key.PublicKey(), message, []byte(line))
		if (err == nil) != (name == "good") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The old forms: an ML-DSA-65 key (owner decision 821's, replaced by 822's ML-DSA-87), an SSH key line and a
// truncated key.
func TestOldKeyFormsAreRefused(t *testing.T) {
	old, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	current, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(current.PublicKey().Bytes())
	for name, line := range map[string]string{
		"ML-DSA-65 key":              "ml-dsa-65 " + base64.StdEncoding.EncodeToString(old.PublicKey().Bytes()) + " ur-release\n",
		"ML-DSA-65 bytes, 87's word": "ml-dsa-87 " + base64.StdEncoding.EncodeToString(old.PublicKey().Bytes()) + " ur-release\n",
		"ssh-ed25519 line":           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE ur-release\n",
		"truncated":                  "ml-dsa-87 " + encoded[:100] + "\n",
		"two keys":                   "ml-dsa-87 " + encoded + "\nml-dsa-87 " + encoded + "\n",
		"placeholder":                "# the key goes here after the ceremony\n",
	} {
		if _, err := ParsePublicKey([]byte(line)); err == nil {
			t.Errorf("%s was taken as a release key", name)
		}
	}
	if _, err := ParsePublicKey([]byte(FormatPublicKey(current.PublicKey()))); err != nil {
		t.Errorf("the current form was refused: %v", err)
	}

	_, public, sums, signature := newSignFixture(t)
	if err := os.WriteFile(public, []byte("ml-dsa-65 "+base64.StdEncoding.EncodeToString(old.PublicKey().Bytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signature, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, output := runUrSign(t, "verify", public, sums, signature); code != exitRefused || !strings.Contains(output, "owner decision 822") {
		t.Errorf("an ML-DSA-65 key file was not refused by name: %d %s", code, output)
	}
}

func TestNothingIsOverwritten(t *testing.T) {
	private, public, sums, signature := newSignFixture(t)
	if code, _ := runUrSign(t, "keygen", private, filepath.Join(t.TempDir(), "other")); code != exitRefused {
		t.Errorf("keygen overwrote a private key")
	}
	if code, _ := runUrSign(t, "keygen", filepath.Join(t.TempDir(), "other"), public); code != exitRefused {
		t.Errorf("keygen overwrote a public key")
	}
	if code, _ := runUrSign(t, "sign", private, sums, signature); code != exitOk {
		t.Fatal("sign failed")
	}
	if code, _ := runUrSign(t, "sign", private, sums, signature); code != exitRefused {
		t.Errorf("sign overwrote a signature")
	}
	if code, _ := runUrSign(t, "sign", private); code != exitUsage {
		t.Errorf("a short argument list is not usage")
	}
}

// ur-sign links nothing but Go's standard library (§4.10).
func TestStandardLibraryOnly(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.Split(path, "/")[0], ".") {
				t.Errorf("%s imports %s, which is not the standard library", entry.Name(), path)
			}
		}
	}
}
