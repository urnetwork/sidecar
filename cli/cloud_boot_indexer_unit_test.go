// The cloud indexer image's unit (build/cloud/indexer/ur-daemon@.service; STORAGE-814 T72, cloud-images) starts this
// daemon's first start on a cloud VM (cloud_boot.go, D-CORE-26). The unit is read from the build checkout beside this
// one, the monoroot's layout, so a change to either side that parts them fails here.

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
)

// The unit's ExecStart, instanced on each cloud the image is built for, parses under ur daemon's own usage and
// passes every check --cloud-boot makes before the daemon starts: that cloud, under the unit and not auto-spawned or
// ephemeral, local services on loopback alone, as the unit's unprivileged user with the serial group the boot
// record is written through. Without a build checkout beside this one it skips.
func TestCloudBootIndexerUnitStartsTheDaemon(t *testing.T) {
	unit, err := os.ReadFile(filepath.Join("..", "..", "build", "cloud", "indexer", "ur-daemon@.service"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no build checkout beside sidecar holding the cloud indexer's unit")
	}
	if err != nil {
		t.Fatal(err)
	}
	values := map[string][]string{}
	for _, line := range strings.Split(string(unit), "\n") {
		if key, value, found := strings.Cut(line, "="); found && !strings.HasPrefix(line, "#") {
			values[key] = append(values[key], value)
		}
	}
	if len(values["ExecStart"]) != 1 || len(values["User"]) != 1 || values["User"][0] == "" || values["User"][0] == "root" {
		t.Fatalf("the unit runs %q as %q, want one ExecStart as one unprivileged user", values["ExecStart"], values["User"])
	}
	if len(values["SupplementaryGroups"]) != 1 || !strings.Contains(" "+values["SupplementaryGroups"][0]+" ", " dialout ") {
		t.Errorf("the unit's user is not in dialout, which owns %s: %q", defaultCloudBootSettings().Console.DevicePath, values["SupplementaryGroups"])
	}
	command := strings.Fields(values["ExecStart"][0])
	if len(command) < 2 || command[0] != "/usr/bin/ur" || command[1] != "daemon" {
		t.Fatalf("the unit starts %q, want /usr/bin/ur daemon", command)
	}

	write := func(string, []byte) (int, error) { return 0, nil }
	for _, cloud := range []cloudBootProvider{cloudBootGcp, cloudBootAws} {
		args := []string{}
		for _, arg := range command[1:] {
			args = append(args, strings.ReplaceAll(arg, "%i", string(cloud)))
		}
		parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
		options, err := parser.ParseArgs("Usage:\n"+urCommands["daemon"].usage+"\n", args, "")
		if err != nil {
			t.Fatalf("%s: ur daemon's usage refuses the unit's %q: %v", cloud, args, err)
		}
		if unitMode, _ := options.Bool("--unit"); !unitMode {
			t.Errorf("%s: the unit does not run ur daemon --unit: %q", cloud, args)
		}
		if provider, err := urCloudBootProvider(options, 1000, write); provider != cloud || err != nil {
			t.Errorf("%s: --cloud-boot answered %q (%v) for the unit's %q", cloud, provider, err, args)
		}
	}
}
