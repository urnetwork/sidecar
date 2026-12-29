//go:build !js

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A launch is written once, as three private files that read back as a launch, and never over another one. A console
// without an answer, and a word this tool doesn't know, print nothing.
func TestLaunchAndRead(t *testing.T) {
	folder := t.TempDir()
	ur := func(arguments ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(arguments, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	root := strings.Repeat("5a", 32)
	if code, _, stderr := ur("launch", "gcp", "2026.12.27-1", root, folder); code != exitOk {
		t.Fatalf("launch: %d %s", code, stderr)
	}
	metadata := map[string]string{}
	for _, name := range launchNames {
		info, err := os.Stat(filepath.Join(folder, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info, err)
		}
		value, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		metadata[name] = string(value)
	}
	if _, err := sidecar.ParseEnclaveRecordedLaunch("gcp", metadata); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := ur("launch", "gcp", "2026.12.27-1", root, folder); code != exitRefused {
		t.Errorf("a launch was written over another one")
	}
	// the machine is the apps' own, but for the image, the network and a data disk that goes with it
	code, stdout, stderr := ur("machine", "gcp", "images-synthetic", "us-synthetic1-a", "n2d-standard-2", "ur-boot-1", "ur-enclave-2026-12-27-1", "default", folder)
	machine := struct {
		Name     string
		Metadata struct{ Items []struct{ Key, Value string } }
		Disks    []struct {
			AutoDelete       bool
			DeviceName       string
			Source           string
			InitializeParams struct{ SourceImage, DiskName string }
		}
		NetworkInterfaces      []struct{ Network, Subnetwork string }
		ShieldedInstanceConfig struct{ EnableSecureBoot bool }
	}{}
	if err := json.Unmarshal([]byte(stdout), &machine); code != exitOk || err != nil {
		t.Fatalf("machine: %d %s %v", code, stderr, err)
	}
	if len(machine.Disks) != 3 || len(machine.Metadata.Items) != 3 || len(machine.NetworkInterfaces) != 1 || !machine.ShieldedInstanceConfig.EnableSecureBoot {
		t.Fatalf("%+v", machine)
	}
	for i, want := range []string{"", "ur-boot-1-data", "ur-boot-1-scratch"} {
		if disk := machine.Disks[i]; !disk.AutoDelete || disk.Source != "" || disk.InitializeParams.DiskName != want {
			t.Errorf("disk %d: %+v", i, disk)
		}
	}
	if machine.Disks[0].InitializeParams.SourceImage != "projects/images-synthetic/global/images/ur-enclave-2026-12-27-1" ||
		machine.NetworkInterfaces[0].Network != "projects/images-synthetic/global/networks/default" || machine.NetworkInterfaces[0].Subnetwork != "" {
		t.Errorf("%+v", machine)
	}
	for _, item := range machine.Metadata.Items {
		if item.Value != metadata[item.Key] {
			t.Errorf("%s is another launch's", item.Key)
		}
	}
	if code, stdout, _ := ur("machine", "gcp", "images-synthetic", "us-synthetic1-a", "n2d-standard-2", "ur boot", "image", "default", folder); code != exitRefused || stdout != "" {
		t.Errorf("a name that is none: %d %s", code, stdout)
	}
	console := filepath.Join(folder, "console")
	if err := os.WriteFile(console, []byte("[    0.000000] Linux version synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := ur("read", "gcp", folder, console); code != exitRefused || stdout != "" || !strings.Contains(stderr, "no whole answer") {
		t.Errorf("a console without an answer: %d %q %q", code, stdout, stderr)
	}
	for _, arguments := range [][]string{{}, {"launch"}, {"read", "gcp", folder}, {"write", "gcp", "1", root, folder}} {
		if code, _, _ := ur(arguments...); code != exitUsage {
			t.Errorf("%q: %d", arguments, code)
		}
	}
}
