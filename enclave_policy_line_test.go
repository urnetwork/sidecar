//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A whole enclaves line of synthetic pins.
const testEnclavePolicyLine = `{"cathedral":{"dedicated_host":"hotel-synthetic-1","amd_chip_id":"00c41b0000000001",` +
	`"room_images":[{"version":"2026.12.2-test","sha256":"4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"}]}}`

// QD-1698: the enclaves line reads strictly, one unknown, missing, repeated or malformed member refusing the line and
// never the rest of the policy, and an image version the policy does not pin has no digest.
func TestEnclavePolicyLineReadsStrictly(t *testing.T) {
	line, err := ParseEnclavePolicyLine([]byte(testEnclavePolicyLine), nil)
	if err != nil {
		t.Fatal(err)
	}
	if pins := line.Cathedral; pins.DedicatedHost != "hotel-synthetic-1" || pins.AmdChipId != "00c41b0000000001" ||
		pins.ImageSha256("2026.12.2-test") != strings.Repeat("4a", 32) || pins.ImageSha256("2026.12.3-test") != "" {
		t.Errorf("the pins: %+v", pins)
	}
	image := testEnclavePolicyLine[strings.Index(testEnclavePolicyLine, `{"version"`) : len(testEnclavePolicyLine)-3]
	for name, raw := range map[string]string{
		"nothing":         "",
		"null":            "null",
		"a list":          "[]",
		"no provider":     "{}",
		"another":         strings.Replace(testEnclavePolicyLine, `"cathedral"`, `"hippius"`, 1),
		"an extra member": strings.Replace(testEnclavePolicyLine, `{"cathedral":{`, `{"cathedral":{"region":"r",`, 1),
		"a member twice":  strings.Replace(testEnclavePolicyLine, `{"cathedral":{`, `{"cathedral":{"dedicated_host":"h",`, 1),
		"no host":         strings.Replace(testEnclavePolicyLine, `"hotel-synthetic-1"`, `""`, 1),
		"a host's form":   strings.Replace(testEnclavePolicyLine, `"hotel-synthetic-1"`, `"hotel one"`, 1),
		"no chip":         strings.Replace(testEnclavePolicyLine, `"00c41b0000000001"`, `""`, 1),
		"a chip's case":   strings.Replace(testEnclavePolicyLine, `"00c41b0000000001"`, `"00C41B0000000001"`, 1),
		"no image":        strings.Replace(testEnclavePolicyLine, image, "", 1),
		"a short digest":  strings.Replace(testEnclavePolicyLine, strings.Repeat("4a", 32), strings.Repeat("4a", 31), 1),
		"a version twice": strings.Replace(testEnclavePolicyLine, image, image+","+image, 1),
		"bytes after":     testEnclavePolicyLine + "{}",
	} {
		if line, err := ParseEnclavePolicyLine([]byte(raw), nil); line != nil || !errors.Is(err, ErrEnclavePolicyPins) {
			t.Errorf("%s: %+v, %v", name, line, err)
		}
	}
	if _, err := (*ComputePolicy)(nil).CathedralPins(nil); !errors.Is(err, ErrEnclavePolicyPins) {
		t.Errorf("no policy: %v", err)
	}
}

// The pipeline signs an enclaves line only once EnclavesSignable is on, at a build, a reissue that keeps the line and
// bytes built elsewhere alike, and never one the enclave component refuses. A reissue keeps the line's bytes, and its
// removal leaves the policy without pins.
func TestEnclavePolicyLineBuilder(t *testing.T) {
	for _, staging := range []bool{false, true} {
		world := newTestAttestStoreWorld(t)
		args := &ComputePolicyBuilderArgs{Staging: staging, ReleaseKeys: []ssh.PublicKey{world.keys.release.PublicKey()}, Clock: world.clock}
		guarded := NewComputePolicyBuilder(args)
		args.Settings = DefaultComputePolicyBuildSettings()
		args.Settings.EnclavesSignable = true
		compatible := NewComputePolicyBuilder(args)
		changes := testAttestFirstChanges()
		request := &ComputePolicyBuildArgs{Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)}
		changes.Enclaves = json.RawMessage(strings.Replace(testEnclavePolicyLine, "dedicated_host", "host", 1))
		if _, err := compatible.Build(request); !errors.Is(err, errComputePolicyBuildFormat) {
			t.Fatalf("a line the enclave component refuses: %v", err)
		}
		changes.Enclaves = json.RawMessage(testEnclavePolicyLine)
		if _, err := guarded.Build(request); !errors.Is(err, errComputePolicyBuildEnclaves) {
			t.Fatalf("the signing hold: %v", err)
		}
		first, err := compatible.Build(request)
		if err != nil {
			t.Fatal(err)
		}
		if pins, err := first.Policy.CathedralPins(nil); err != nil || pins.DedicatedHost != "hotel-synthetic-1" {
			t.Fatalf("the built policy's pins: %+v, %v", pins, err)
		}
		if _, err := guarded.CheckSignable(first.Document); !errors.Is(err, errComputePolicyBuildEnclaves) {
			t.Fatalf("bytes built elsewhere met no hold: %v", err)
		}
		reissue := &ComputePolicyBuildArgs{Previous: first.Policy, NotAfter: request.NotAfter}
		if _, err := guarded.Build(reissue); !errors.Is(err, errComputePolicyBuildEnclaves) {
			t.Fatalf("a kept line met no hold: %v", err)
		}
		next, err := compatible.Build(reissue)
		if err != nil || !bytes.Equal(next.Policy.Enclaves, first.Policy.Enclaves) {
			t.Fatalf("the reissue's line: %v", err)
		}
		reissue.Changes = &ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Enclaves: true}, Enclaves: changes.Enclaves}
		if _, err := compatible.Build(reissue); err == nil {
			t.Fatal("the line was both put and removed")
		}
		reissue.Changes.Enclaves = nil
		removed, err := guarded.Build(reissue)
		if err != nil || removed.Policy.Enclaves != nil {
			t.Fatalf("the removal: %v", err)
		}
	}
}
