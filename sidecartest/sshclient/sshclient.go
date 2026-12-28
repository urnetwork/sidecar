//go:build !js

// The ssh client that tests drive git's ssh front with. The front takes a post-quantum key exchange alone, which OpenSSH has
// from 9.9 on (evs_local_ssh.go). Where this computer's ssh is older, the test program itself is the client: git starts it by
// a link that is named ssh, and it reads those of ssh's options that the tests and git give.
//
// Imported by tests alone: a program that links this package turns into the client when it is started by such a link.

package sshclient

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// The folder of the link that a test program is started by as the client.
const linkFolderName = "ur-test-ssh-client"

// What ssh itself exits with where the connection failed, and not the command.
const connectionExitCode = 255

func init() {
	if len(os.Args) == 0 || filepath.Base(os.Args[0]) != "ssh" || filepath.Base(filepath.Dir(os.Args[0])) != linkFolderName {
		return
	}
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}

// The ssh to run: this computer's where it has the key exchange, and otherwise this test program. The test is skipped where
// neither can be.
func Path(t testing.TB) string {
	t.Helper()
	if path, err := exec.LookPath("ssh"); err == nil {
		offered, err := exec.Command(path, "-Q", "kex").Output()
		if err == nil && slices.Contains(strings.Fields(string(offered)), ssh.KeyExchangeMLKEM768X25519) {
			return path
		}
	}
	program, err := os.Executable()
	if err != nil {
		t.Skipf("no ssh client: %v", err)
	}
	folder := filepath.Join(t.TempDir(), linkFolderName)
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(folder, "ssh")
	if err := os.Symlink(program, link); err != nil {
		t.Skipf("no ssh client: %v", err)
	}
	return link
}

// Runs one command as ssh would and answers what to exit with.
func run(args []string) (int, error) {
	keyPath, port, options := "", "22", map[string]string{}
	for ; 0 < len(args) && strings.HasPrefix(args[0], "-"); args = args[1:] {
		option := args[0]
		if len(args) < 2 {
			return connectionExitCode, fmt.Errorf("ssh: %s lacks its value", option)
		}
		args = args[1:]
		switch option {
		case "-F":
			// no configuration is read
		case "-i":
			keyPath = args[0]
		case "-p":
			port = args[0]
		case "-o":
			name, value, _ := strings.Cut(args[0], "=")
			options[strings.ToLower(name)] = value
		default:
			return connectionExitCode, fmt.Errorf("ssh: this client knows no %s", option)
		}
	}
	if len(args) < 2 {
		return connectionExitCode, errors.New("ssh: a host and a command are needed")
	}
	user, host, ok := strings.Cut(args[0], "@")
	if !ok {
		return connectionExitCode, errors.New("ssh: a user is needed")
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return connectionExitCode, err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return connectionExitCode, err
	}
	isHost, err := knownhosts.New(options["userknownhostsfile"])
	if err != nil {
		return connectionExitCode, err
	}
	config := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: isHost}
	if exchanges := options["kexalgorithms"]; exchanges != "" {
		config.KeyExchanges = strings.Split(exchanges, ",")
	}
	client, err := ssh.Dial("tcp", net.JoinHostPort(host, port), config)
	if err != nil {
		return connectionExitCode, err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return connectionExitCode, err
	}
	defer session.Close()
	session.Stdin, session.Stdout, session.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = session.Run(strings.Join(args[1:], " "))
	exited := (*ssh.ExitError)(nil)
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exited):
		return exited.ExitStatus(), nil
	}
	return connectionExitCode, err
}
