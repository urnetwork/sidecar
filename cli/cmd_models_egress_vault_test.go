package main

// ur models set --egress through the registered command and the daemon's own model methods (urModelsMethods), over a
// real Sidecar on sidecartest's Net with native EVS and GKM (daemon_search_reader_test.go's world), DESIGN-COMPUTE
// §30.8: the person's yes on /dev/tty writes the choice into the member's harness config in their vault, which the
// member's other device reads back from EVS; a no writes nothing; a second choice keeps the first; and ur models
// settings shows the choices and what this device may choose from its standing policy, models.egresses's answer.

import (
	"maps"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestUrModelsSetEgressWritesTheMembersVault(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, false)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	member := world.networks[0].Owner().MemberId
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	vaultId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ConfigFollower().Client().WaitFor(world.ctx, writer.ConfigFollower().Client().Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}
	testDaemonGkmRepoReader(t, world, writer, reader, vaultId)

	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(pair.networkId, writer); err != nil {
			t.Fatal(err)
		}
		for _, method := range urModelsMethods(&urDaemonNetwork{}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	network := "--network=" + pair.networkId.String()
	run := func(answer string, args ...string) (int, string, string) {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(world.ctx, append([]string{"ur", "models"}, args...))
		return code, stdout.String() + stderr.String(), tty.written.String()
	}
	writerId := writer.Identity().SidecarId
	// device's read of the key, which must come from the member's vault as source says, written by the writer where
	// it holds a file
	readOf := func(device *sidecar.Sidecar, source sidecar.MemberHarnessConfigSource) *sidecar.HarnessModelsKeyRead {
		t.Helper()
		read, err := device.ModelsKey(world.ctx)
		if err != nil || read.Unreadable || read.Config == nil || read.Config.Source != source || read.Config.VaultId != vaultId ||
			(source == sidecar.MemberHarnessConfigSourceFile && read.Config.WriterSidecarId != writerId) {
			t.Fatalf("%s's models key: %+v (%+v), %v", device.Identity().SidecarId, read, read.Config, err)
		}
		return read
	}

	// a no at the terminal writes nothing
	code, out, shown := run("no", "set", network, "--egress=exit:studio", "--provider=chatgpt")
	if code != urExitOk || !strings.Contains(out, "nothing changed") ||
		!strings.Contains(shown, "network "+pair.networkId.String()+"\negress chatgpt: unset -> exit:studio\n") {
		t.Fatalf("a declined set: %d %q, shown %q", code, out, shown)
	}
	if read := readOf(writer, sidecar.MemberHarnessConfigSourceMissing); len(read.Key.Egress) != 0 {
		t.Fatalf("a declined set wrote %v", read.Key.Egress)
	}

	// a yes writes the person's choice through the daemon into the member's vault
	code, out, _ = run("yes", "set", network, "--egress=exit:studio", "--provider=chatgpt")
	if code != urExitOk || !strings.Contains(out, "egress chatgpt: exit:studio\n") {
		t.Fatalf("a confirmed set: %d %q", code, out)
	}
	first := map[string]sidecar.ModelEgress{"chatgpt": "exit:studio"}
	firstRead := readOf(writer, sidecar.MemberHarnessConfigSourceFile)
	if !maps.Equal(firstRead.Key.Egress, first) || firstRead.Config.Version == 0 {
		t.Fatalf("the writer reads %v at version %d, want %v", firstRead.Key.Egress, firstRead.Config.Version, first)
	}

	// a second choice, the default's, keeps the first; the member's other device reads both from the vault
	code, out, _ = run("yes", "set", network, "--egress=auto:ca")
	if code != urExitOk || !strings.Contains(out, "egress default: auto:ca\n") || !strings.Contains(out, "egress chatgpt: exit:studio\n") {
		t.Fatalf("a second confirmed set: %d %q", code, out)
	}
	both := map[string]sidecar.ModelEgress{"chatgpt": "exit:studio", "default": "auto:ca"}
	secondRead := readOf(writer, sidecar.MemberHarnessConfigSourceFile)
	if !maps.Equal(secondRead.Key.Egress, both) || secondRead.Config.Version <= firstRead.Config.Version {
		t.Fatalf("the writer reads %v at version %d after %d, want %v", secondRead.Key.Egress, secondRead.Config.Version,
			firstRead.Config.Version, both)
	}
	read := readOf(reader, sidecar.MemberHarnessConfigSourceFile)
	if !maps.Equal(read.Key.Egress, both) || read.Config.Version != secondRead.Config.Version ||
		read.Key.ModelEgressFor("grok", true) != "auto:ca" || read.Key.ModelEgressFor("chatgpt", true) != "exit:studio" {
		t.Fatalf("the member's other device reads %v at version %d, want %v at %d", read.Key.Egress, read.Config.Version, both,
			secondRead.Config.Version)
	}
	if file := string(read.Config.Bytes()); !strings.Contains(file, `"egress":{`) || !strings.Contains(file, `"chatgpt":"exit:studio"`) ||
		!strings.Contains(file, `"default":"auto:ca"`) {
		t.Fatalf("the vault's file: %s", file)
	}

	// the settings show the choices made and what this device may choose under its standing policy
	code, out, _ = run("", "settings", network)
	if code != urExitOk || !strings.Contains(out, "egress default: auto:ca\n") ||
		!strings.Contains(out, "egress choice device: the company sees this device's address, through your VPN while it is on\n") ||
		!strings.Contains(out, "egress choice auto: the company sees an exit's address, the network choosing it\n") {
		t.Fatalf("ur models settings: %d %q", code, out)
	}
}
