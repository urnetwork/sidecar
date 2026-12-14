//go:build linux && ur_enclave && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Set in the child TestEnclaveHostKeySocketRefusesOtherUids starts under another uid: the socket it dials.
const testEnclaveHostKeyChildSocketEnv = "UR_ENCLAVE_TEST_HOST_KEY_SOCKET"

// A daemon signer and its Linux signing socket, which only root may start.
func testEnclaveHostKeySocket(t *testing.T) (*EnclaveHostKeySocket, *EnclaveDaemonSettings) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the signing socket is the root daemon's: run as root in a disposable Linux guest or container")
	}
	seed := sha256.Sum256([]byte("test enclave host key socket"))
	signer, err := NewEnclaveHostKeySigner(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Close)
	settings := DefaultEnclaveDaemonSettings()
	socket, err := ListenEnclaveHostKey(t.Context(), signer, settings)
	if err != nil {
		t.Fatal(err)
	}
	return socket, settings
}

// TestEnclaveHostKeySocketServesSshHandshake runs the daemon's Linux signing channel end to end: the private socket in
// the daemon's /run, the SSH server's client of it holding no key, and an SSH handshake a client pins to the daemon's
// key. Closing the channel removes the socket, after which nothing signs.
func TestEnclaveHostKeySocketServesSshHandshake(t *testing.T) {
	socket, settings := testEnclaveHostKeySocket(t)
	closed := false
	defer func() {
		if !closed {
			socket.Close()
		}
	}()
	directory := filepath.Dir(socket.Path)
	if filepath.Dir(directory) != "/run" {
		t.Fatalf("the socket is outside the daemon's /run: %s", socket.Path)
	}
	for path, want := range map[string]os.FileMode{directory: 0o700, socket.Path: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s has mode %v, want %v", path, info.Mode().Perm(), want)
		}
	}
	client, err := NewEnclaveHostKeyClient(socket.Path, socket.PublicKey, settings)
	if err != nil {
		t.Fatal(err)
	}
	service, address, err := startTestEnclaveSshServer(client)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	pinned, err := ssh.NewPublicKey(socket.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := testEnclaveSshHandshake(t.Context(), address, pinned); err != nil {
		t.Fatalf("an SSH handshake through the socket: %v", err)
	}
	socket.Close()
	closed = true
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the socket's directory outlived its channel: %v", err)
	}
	if _, err := client.Sign(nil, []byte("a transcript after the close"), crypto.Hash(0)); err == nil {
		t.Fatal("the client signed through a closed channel")
	}
}

// TestEnclaveHostKeySocketRefusesOtherUids holds the channel's second lock: a process of another uid that reaches the
// socket (its modes widened here, as a mistaken mount would) is closed on before its transcript is read, and gets no
// signature, while root's next request is still signed. The test starts itself again under uid 65534 as that process,
// which needs CAP_SETUID and CAP_SETGID.
func TestEnclaveHostKeySocketRefusesOtherUids(t *testing.T) {
	if path := os.Getenv(testEnclaveHostKeyChildSocketEnv); path != "" {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("the widened socket refused the dial itself: %v", err)
		}
		defer conn.Close()
		signature, err := requestEnclaveHostKeySignature(conn, []byte("a transcript from another uid"), DefaultEnclaveDaemonSettings().HostKeySignMaxByteCount)
		if err == nil {
			t.Fatalf("another uid got a signature: %x", signature)
		}
		return
	}
	socket, settings := testEnclaveHostKeySocket(t)
	defer socket.Close()
	if err := os.Chmod(filepath.Dir(socket.Path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket.Path, 0o666); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEnclaveHostKeySocketRefusesOtherUids$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), testEnclaveHostKeyChildSocketEnv+"="+socket.Path)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := command.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skip("starting a child under another uid needs CAP_SETUID and CAP_SETGID")
	}
	if err != nil || !strings.Contains(string(output), "--- PASS: TestEnclaveHostKeySocketRefusesOtherUids") {
		t.Fatalf("the other uid's process: %v\n%s", err, output)
	}
	client, err := NewEnclaveHostKeyClient(socket.Path, socket.PublicKey, settings)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("root's transcript after the refusal")
	signature, err := client.Sign(nil, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(socket.PublicKey, message, signature) {
		t.Fatalf("root's request after the refusal: %v", err)
	}
}
