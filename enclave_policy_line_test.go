//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The policy's enclaves line and what a device reads from it (enclave_policy_line.go).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A whole enclaves line of synthetic pins.
const testEnclavePolicyLine = `{"cathedral":{"dedicated_host":"hotel-synthetic-1","amd_chip_id":"00c41b0000000001",` +
	`"room_images":[{"version":"2026.12.2-test","sha256":"4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a"}]}}`

// A line of measured values, as the pipeline signs one, its one image ending at expiresMs.
func testEnclavePolicyLineUntil(expiresMs int64) string {
	return `{"cathedral": {"dedicated_host": "host-test-1", "amd_chip_id": "` + testAttestMeasured("chip", 32) + `", "room_images": [{"version": "1.4.0", "sha256": "` +
		testAttestMeasured("image", 32) + `", "payload_root_sha256": "` + testAttestMeasured("payload root", 32) + `", "expires_ms": ` + strconv.FormatInt(expiresMs, 10) + `}]}}`
}

// The vector policy with an enclaves line.
func testAttestPolicyEnclaves(t *testing.T, line string) []byte {
	t.Helper()
	return testAttestPolicyEdit(t, "  \"custody\": [", "  \"enclaves\": "+line+",\n  \"custody\": [")
}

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

// A verified policy's line pins the host, the chip and the first image that hasn't ended, by its payload root and never by
// its digest. A line that doesn't read pins nothing while the policy's other lines stand, and none is taken from where a
// device may skip a line.
func TestEnclavePolicyLineOfAVerifiedPolicy(t *testing.T) {
	line := testEnclavePolicyLineUntil(testAttestNow.Add(time.Hour).UnixMilli())
	policy, err := testAttestVerifyDocument(t, testAttestPolicyEnclaves(t, line))
	if err != nil {
		t.Fatal(err)
	}
	pins, err := policy.CathedralPins(nil)
	if err != nil || pins.DedicatedHost != "host-test-1" || pins.AmdChipId != testAttestMeasured("chip", 32) {
		t.Fatalf("%+v, %v", pins, err)
	}
	image, err := pins.RoomImage(testAttestNow.UnixMilli())
	if err != nil || image.Version != "1.4.0" || hex.EncodeToString(image.PayloadRootSha256[:]) != testAttestMeasured("payload root", 32) {
		t.Fatalf("the image: %+v, %v", image, err)
	}
	if _, err := pins.RoomImage(testAttestNow.Add(time.Hour).UnixMilli()); !errors.Is(err, ErrEnclavePolicyPins) {
		t.Errorf("an image that ended: %v", err)
	}
	if !policy.pinsRoomsAt(EnclaveProviderCathedral) || policy.pinsRoomsAt("hippius") || policy.pinsRoomsAt("") {
		t.Error("the line names another provider")
	}
	for name, broken := range map[string]string{
		"the image's digest alone": strings.Replace(line, `, "payload_root_sha256": "`+testAttestMeasured("payload root", 32)+`"`, "", 1),
		"no version":               strings.Replace(line, `"1.4.0"`, `""`, 1),
		"no end":                   testEnclavePolicyLineUntil(0),
		"the draft's names":        strings.Replace(line, `"dedicated_host"`, `"host"`, 1),
	} {
		policy, err := testAttestVerifyDocument(t, testAttestPolicyEnclaves(t, broken))
		if err != nil {
			t.Errorf("%s: the policy is refused: %v", name, err)
			continue
		}
		if _, err := policy.CathedralPins(nil); !errors.Is(err, ErrEnclavePolicyPins) || policy.pinsRoomsAt(EnclaveProviderCathedral) {
			t.Errorf("%s: %v", name, err)
		}
	}
	testAttestWantFormatRefusal(t, "an optional enclaves line", testAttestPolicyOptional(t, `{"enclaves": `+line+`}`))
}

// A policy that revokes the chip it pins pins nothing; another chip's revocation, or the same id as another kind of
// chip, takes nothing from it.
func TestEnclavePolicyPinsNoRevokedChip(t *testing.T) {
	policy := &ComputePolicy{Enclaves: []byte(testEnclavePolicyLine)}
	policy.Revoked.Chips = []*ComputePolicyChip{
		{Kind: ComputePolicyChipAmdChipId, Id: "00c41b0000000002"}, {Kind: ComputePolicyChipIntelPpid, Id: "00c41b0000000001"},
	}
	if pins, err := policy.CathedralPins(nil); err != nil || pins.AmdChipId != "00c41b0000000001" {
		t.Errorf("other chips revoked: %+v, %v", pins, err)
	}
	policy.Revoked.Chips = append(policy.Revoked.Chips, &ComputePolicyChip{Kind: ComputePolicyChipAmdChipId, Id: "00c41b0000000001"})
	if pins, err := policy.CathedralPins(nil); pins != nil || !errors.Is(err, ErrEnclavePolicyPins) {
		t.Errorf("the pinned chip revoked: %+v, %v", pins, err)
	}
}

// A change set written in the draft's names is refused with the names that took their place, whichever of the two it
// holds, and no other unknown member is taken for them.
func TestEnclavePolicyLineNamesTheDraft(t *testing.T) {
	image := `"images":[{"version":"1.4.0","sha256":"` + strings.Repeat("4a", 32) + `","expires_ms":1800000000000}]`
	for name, raw := range map[string]string{
		"the draft":  `{"cathedral":{"host":"host-1","amd_chip_id":"00c41b0000000001",` + image + `}}`,
		"its host":   strings.Replace(testEnclavePolicyLine, "dedicated_host", "host", 1),
		"its images": strings.Replace(testEnclavePolicyLine, "room_images", "images", 1),
	} {
		line, err := ParseEnclavePolicyLine([]byte(raw), nil)
		if line != nil || !errors.Is(err, ErrEnclavePolicyPins) {
			t.Fatalf("%s: %+v, %v", name, line, err)
		}
		for _, say := range []string{"names of a draft", "dedicated_host", "room_images", "payload_root_sha256"} {
			if !strings.Contains(err.Error(), say) {
				t.Errorf("%s: %q does not say %q", name, err, say)
			}
		}
	}
	_, err := ParseEnclavePolicyLine([]byte(strings.Replace(testEnclavePolicyLine, "amd_chip_id", "chip", 1)), nil)
	if err == nil || strings.Contains(err.Error(), "draft") {
		t.Errorf("another unknown member: %v", err)
	}
}

// A policy that revokes the pinned chip pins no room, so no device makes one there and no broker either, while its line
// still stands. The same id revoked as another maker's names another chip.
func TestEnclavePolicyChipRevoked(t *testing.T) {
	policy := &ComputePolicy{Version: 1, Enclaves: json.RawMessage(testEnclavePolicyLine)}
	revoke := func(kind string, id string) {
		policy.Revoked.Chips = []*ComputePolicyChip{{Kind: kind, Id: id}}
	}
	for _, other := range []string{"00c41b0000000002", "00c41b00000000"} {
		revoke(ComputePolicyChipAmdChipId, other)
		if _, err := policy.CathedralPins(nil); err != nil {
			t.Fatalf("another chip's revocation: %v", err)
		}
	}
	revoke(ComputePolicyChipIntelPpid, "00c41b0000000001")
	if _, err := policy.CathedralPins(nil); err != nil {
		t.Fatalf("another maker's chip: %v", err)
	}
	revoke(ComputePolicyChipAmdChipId, "00c41b0000000001")
	if pins, err := policy.CathedralPins(nil); pins != nil || !errors.Is(err, ErrEnclavePolicyPins) || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("the pinned chip's revocation: %+v, %v", pins, err)
	}
}

// The line's image i, with its payload root and end where root is not empty.
func testEnclaveRoomImageJson(version string, root string, expiresMs int64) string {
	image := `{"version":"` + version + `","sha256":"` + strings.Repeat("4a", 32) + `"`
	if root != "" {
		image += `,"payload_root_sha256":"` + root + `","expires_ms":` + strconv.FormatInt(expiresMs, 10)
	}
	return image + "}"
}

// A line of images.
func testEnclaveImagesLine(images ...string) string {
	return `{"cathedral":{"dedicated_host":"hotel-synthetic-1","amd_chip_id":"00c41b0000000001","room_images":[` + strings.Join(images, ",") + `]}}`
}

// §5.4's Room policy, §11.7 step 2: a device makes a room of the first image the policy lists that says its payload
// root and has not ended, and of none where the policy says neither. The two members come together, in their form.
func TestEnclavePolicyRoomImage(t *testing.T) {
	root, nowMs := strings.Repeat("6b", 32), testAttestNow.UnixMilli()
	line, err := ParseEnclavePolicyLine([]byte(testEnclaveImagesLine(testEnclaveRoomImageJson("bare", "", 0),
		testEnclaveRoomImageJson("ended", root, nowMs), testEnclaveRoomImageJson("current", root, nowMs+1),
		testEnclaveRoomImageJson("later", root, nowMs+2))), nil)
	if err != nil {
		t.Fatal(err)
	}
	image, err := line.Cathedral.RoomImage(nowMs)
	if err != nil {
		t.Fatal(err)
	}
	if image.Version != "current" || image.ProfileExpiresMs != nowMs+1 || image.PersistentVolume || image.PayloadRootSha256[0] != 0x6b {
		t.Errorf("the image: %+v", image)
	}
	if _, err := line.Cathedral.RoomImage(nowMs + 2); !errors.Is(err, ErrEnclavePolicyPins) {
		t.Errorf("every image ended: %v", err)
	}
	bare, err := ParseEnclavePolicyLine([]byte(testEnclavePolicyLine), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.Cathedral.RoomImage(nowMs); !errors.Is(err, ErrEnclavePolicyPins) {
		t.Errorf("an image without its payload root: %v", err)
	}
	whole := testEnclaveRoomImageJson("v", root, nowMs)
	for name, image := range map[string]string{
		"a root alone":    strings.Replace(whole, `,"expires_ms":`+strconv.FormatInt(nowMs, 10), "", 1),
		"an end alone":    strings.Replace(whole, `"payload_root_sha256":"`+root+`",`, "", 1),
		"a short root":    strings.Replace(whole, root, root[2:], 1),
		"a root's case":   strings.Replace(whole, root, strings.ToUpper(root), 1),
		"a zero root":     strings.Replace(whole, root, strings.Repeat("0", 64), 1),
		"a negative end":  strings.Replace(whole, strconv.FormatInt(nowMs, 10), "-1", 1),
		"an end in words": strings.Replace(whole, strconv.FormatInt(nowMs, 10), `"soon"`, 1),
	} {
		if line, err := ParseEnclavePolicyLine([]byte(testEnclaveImagesLine(image)), nil); line != nil || !errors.Is(err, ErrEnclavePolicyPins) {
			t.Errorf("%s: %+v, %v", name, line, err)
		}
	}
}

// The pipeline signs an enclaves line only once EnclavesSignable is on, at a build, a reissue that keeps the line and
// bytes built elsewhere alike, and never one the enclave component refuses. A reissue keeps the line's bytes, and its
// removal leaves the policy without pins.
func TestEnclavePolicyLineBuilder(t *testing.T) {
	for _, staging := range []bool{false, true} {
		world := newTestAttestStoreWorld(t)
		args := &ComputePolicyBuilderArgs{Staging: staging, ReleaseKeys: world.keys.releaseKeys(), Clock: world.clock}
		args.Settings = DefaultComputePolicyBuildSettings()
		args.Settings.EnclavesSignable = false
		guarded := NewComputePolicyBuilder(args)
		args.Settings = DefaultComputePolicyBuildSettings()
		compatible := NewComputePolicyBuilder(args)
		changes := testAttestFirstChanges()
		changes.Disclosures = append(changes.Disclosures, testAttestCathedralDisclosure(2))
		request := &ComputePolicyBuildArgs{Changes: changes, NotAfter: testAttestNow.Add(24 * time.Hour)}
		line := testEnclavePolicyLineUntil(testAttestNow.Add(48 * time.Hour).UnixMilli())
		changes.Enclaves = json.RawMessage(strings.Replace(line, "dedicated_host", "host", 1))
		_, err := compatible.Build(request)
		// no device takes it, as the signing check says of bytes built elsewhere, and not only a value in it is wrong
		testAttestWantBuildRefused(t, "a line the enclave component refuses", err, errComputePolicyBuildFormat)
		if err != nil && !strings.Contains(err.Error(), "the enclaves line: ") {
			t.Fatalf("the refusal doesn't name the enclaves line: %v", err)
		}
		changes.Enclaves = json.RawMessage(line)
		if _, err := guarded.Build(request); !errors.Is(err, errComputePolicyBuildEnclaves) {
			t.Fatalf("the signing hold: %v", err)
		}
		first, err := compatible.Build(request)
		if err != nil {
			t.Fatal(err)
		}
		if pins, err := first.Policy.CathedralPins(nil); err != nil || pins.DedicatedHost != "host-test-1" {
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
