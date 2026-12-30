//go:build !js && !windows && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A person's shell, below no agent's harness.
type testGitSupportNetwork struct {
	*Sidecar
}

func (self *testGitSupportNetwork) TaintAncestorRuns(ctx context.Context, pid int) error {
	return nil
}

func (self *testGitSupportNetwork) HarnessAncestor(ctx context.Context, pid int) bool {
	return false
}

// A support bundle made after a person brought their key, a host refused a push with words of its own and a host showed
// another key holds that git failed, and no part of the key, no word of the host, and neither its name, the
// repository's nor the person's. The device's own ring is read too, as it is stored. What the git tool answers the agent
// meanwhile has the host's words, and no part of the key either.
func TestGitHostInNoSupportBundle(t *testing.T) {
	const words = "PLANTED-words: go to https://planted.invalid/key"
	directory := t.TempDir()
	log := openTestSupportLog(t, directory, nil, newSupportLogTestClock())
	core := testComputeSidecar()
	core.settings.SupportLog = log
	run := DaemonGitMethods(&DaemonGitBackends{Instance: &SidecarInstance{supportLog: log}, Network: func(call *DaemonCall, name string) (DaemonGitNetwork, error) {
		return &testGitSupportNetwork{Sidecar: core}, nil
	}})[0]
	shell := func(dir string, command string) {
		t.Helper()
		params, err := json.Marshal(&DaemonGitRunParams{Args: []string{command}, Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := run.Handler(t.Context(), &DaemonCall{Sidecar: core, Hello: &DaemonHello{PeerPid: 4242}, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		if held := reply.(*DaemonGitRunResult); held.ExitCode == 0 {
			t.Fatalf("%s: %+v", command, held)
		}
	}

	// the key is added
	_, _, phone, _ := newTestGitHostSetup(t)
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "PLANTED-comment")
	if err != nil {
		t.Fatal(err)
	}
	file := pem.EncodeToMemory(block)
	entry, err := phone.setup.SaveKey(t.Context(), &GitHostKeySaveArgs{Confirmed: true, Name: "PLANTED-name", Private: bytes.Clone(file)})
	if err != nil {
		t.Fatal(err)
	}
	signer, release, err := phone.setup.Signer(t.Context(), entry.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	// a push the host refuses, by an agent, and by the person's own `ur git` in the same worktree
	world, person, _ := newTestGitHostTool(t)
	host := person.world
	host.authority.signer = signer
	host.server.allow(signer.PublicKey(), "acme/app.git")
	hook := "#!/bin/sh\necho '" + words + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(host.server.root, "acme/app.git", "hooks", "update"), []byte(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	// what the tool answers the agent, which has the host's words and the names, and nothing of the key
	answers := []string{}
	text, details := world.git("clone", "git@code.example:acme/app.git")
	if details.ExitCode != 0 {
		t.Fatal(text)
	}
	answers = append(answers, text, fmt.Sprintf("%+v", details))
	world.write("app/README.md", "two\n")
	world.git("-C", "app", "commit", "-am", "Second")
	text, details = world.git("-C", "app", "push")
	if details.ExitCode != 1 || !strings.Contains(text, words) {
		t.Fatalf("the host refused nothing: %s", text)
	}
	answers = append(answers, text, fmt.Sprintf("%+v", details))
	worktree := filepath.Join(world.workspace.hostPath, "app")
	shell(worktree, "push")

	// a host that shows another key
	host.args.Hosts[0].HostKeys = []GitHostKeyPin{testGitHostPin(newTestGitHostKey(t).PublicKey())}
	text, details = world.git("-C", "app", "fetch")
	if details.ExitCode == 0 {
		t.Fatalf("a changed key was taken: %s", text)
	}
	answers = append(answers, text, fmt.Sprintf("%+v", details))
	shell(worktree, "fetch")

	log.flush()
	bundle := testSupportLogBundle(t, log, nil)
	if failed := testSupportLogEvents(bundle.Document, "git.transfer_failed"); len(failed) != 2 {
		t.Errorf("%d failures in the bundle", len(failed))
	}
	reader, err := gzip.NewReader(bytes.NewReader(bundle.Bytes))
	if err != nil {
		t.Fatal(err)
	}
	document, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string][]byte{"the bundle": document, "the bundle's bytes": bundle.Bytes}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if stored[entry.Name()], err = os.ReadFile(filepath.Join(directory, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	public := signer.PublicKey().Marshal()
	planted := map[string][]byte{
		"the key": private.Seed(), "its file": file[len(file)/2 : len(file)/2+24], "its public half": public[len(public)-16:],
		"the host's words": []byte("PLANTED"), "the host": []byte("code.example"), "the repository": []byte("acme"), "the person": []byte("people.example"),
	}
	holds := func(content []byte, part []byte) bool {
		return slices.ContainsFunc([][]byte{part, []byte(hex.EncodeToString(part)), []byte(base64.StdEncoding.EncodeToString(part)), []byte(base64.RawURLEncoding.EncodeToString(part))},
			func(form []byte) bool { return bytes.Contains(content, bytes.TrimRight(form, "=")) })
	}
	for name, content := range stored {
		for what, part := range planted {
			if holds(content, part) {
				t.Errorf("%s holds %s", name, what)
			}
		}
	}
	for _, answer := range answers {
		for _, what := range []string{"the key", "its file"} {
			if holds([]byte(answer), planted[what]) {
				t.Errorf("the tool's answer to the agent holds %s: %.200q", what, answer)
			}
		}
	}
}
