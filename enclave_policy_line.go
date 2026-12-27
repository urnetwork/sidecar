//go:build !ios_extension && !sidecar_http

// The signed compute policy's enclaves line (DESIGN-COMPUTE §5.4's Room policy, §11.3; QD-1698): where Cathedral's
// rooms run and what they boot, which only the policy's authors say. A device keeps the line as raw JSON when it
// takes a policy, as it keeps search's and services', and this file decodes it strictly for whoever reads it:
//
//	{"cathedral": {
//	  "dedicated_host": "<Cathedral's id of URnetwork's dedicated host>",
//	  "amd_chip_id": "<that host's chip, lowercase hex>",
//	  "room_images": [{"version": "<B's image_version>", "sha256": "<the room image's digest, lowercase hex>",
//	    "payload_root_sha256": "<the image's payload root hash, lowercase hex>", "expires_ms": <ms since the epoch>}]}}
//
// payload_root_sha256 and expires_ms come together or not at all. B carries the first (§11.7 step 2) and the guest
// checks it, and the second is the incarnation's admission's not_after (§11.11). An image pinned without them reads,
// but no device makes a room of it (RoomImage below), since nothing but the signed policy may say either.
//
// The broker makes no room but on these pins (computeservice's Cathedral adapter): what its own settings name only has
// to agree with them. The pins say where a room is placed and which image it was asked to boot. They are no evidence
// of what runs in it, and give a room no label (QD-1632).

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// What a policy that pins no usable room for a provider wraps: no line, one this build cannot read, or one without the
// provider.
var ErrEnclavePolicyPins = errors.New("the compute policy pins no such room")

// The enclaves line, a member per provider that has pins.
type EnclavePolicyLine struct {
	// Cathedral's rooms as offered.
	Cathedral *EnclaveCathedralPins `json:"cathedral"`
}

// Where Cathedral's rooms run and the images they may boot.
type EnclaveCathedralPins struct {
	// URnetwork's dedicated host, by Cathedral's own id of it.
	DedicatedHost string `json:"dedicated_host"`
	// The chip of that host, which every create requires.
	AmdChipId string `json:"amd_chip_id"`
	// The room images a create may name, each version once.
	RoomImages []*EnclaveRoomImagePin `json:"room_images"`
}

// One room image.
type EnclaveRoomImagePin struct {
	// The image_version a B names it by.
	Version string `json:"version"`
	// The image's digest.
	Sha256 string `json:"sha256"`
	// The image's payload root hash, which a device puts in B and the guest checks. Empty for an image no device may
	// make a room of.
	PayloadRootSha256 string `json:"payload_root_sha256,omitempty"`
	// When the image's profile ends, ms since the epoch: an incarnation's admission ends with it. Zero with an empty
	// payload root.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// What the image has for imports (§43.7). Nil for an image no import may start from.
	Imports *EnclaveRoomImportsPin `json:"imports,omitempty"`
}

// What a room image that hosts imports holds itself.
type EnclaveRoomImportsPin struct {
	// The names of its own skills, which no pack may take, in order. Never null: an image with none says so.
	Skills []string `json:"skills"`
}

// The image a device makes a new room of at nowMs: the first the policy lists, in its authors' order, that says its
// payload root and has not ended. ErrEnclavePolicyPins where it lists none.
func (self *EnclaveCathedralPins) RoomImage(nowMs int64) (*EnclaveRoomImage, error) {
	if self == nil {
		return nil, fmt.Errorf("%w: it names no provider", ErrEnclavePolicyPins)
	}
	for _, image := range self.RoomImages {
		if image == nil || image.PayloadRootSha256 == "" || image.ExpiresMs <= nowMs {
			continue
		}
		payloadRoot, err := hex.DecodeString(image.PayloadRootSha256)
		if err != nil || len(payloadRoot) != sha256.Size {
			continue
		}
		return &EnclaveRoomImage{
			Version:           image.Version,
			PayloadRootSha256: [sha256.Size]byte(payloadRoot),
			ProfileExpiresMs:  image.ExpiresMs,
		}, nil
	}
	return nil, fmt.Errorf("%w: it pins no current room image with its payload root", ErrEnclavePolicyPins)
}

// Checks what a B names against its version's pin at nowMs. A pin that says its payload root holds B to that root until
// the image's end; one without it holds nothing here, since no shipped device makes a room of it.
func (self *EnclaveCathedralPins) CheckRoom(version string, payloadRootSha256 []byte, nowMs int64) error {
	if self == nil {
		return fmt.Errorf("%w: it names no provider", ErrEnclavePolicyPins)
	}
	for _, image := range self.RoomImages {
		if image == nil || image.Version != version {
			continue
		}
		switch {
		case image.PayloadRootSha256 == "":
			return nil
		case image.PayloadRootSha256 != hex.EncodeToString(payloadRootSha256):
			return fmt.Errorf("%w: room image %q has another payload root", ErrEnclavePolicyPins, version)
		case image.ExpiresMs <= nowMs:
			return fmt.Errorf("%w: room image %q has ended", ErrEnclavePolicyPins, version)
		}
		return nil
	}
	return fmt.Errorf("%w: it pins no room image %q", ErrEnclavePolicyPins, version)
}

// The digest pinned for version, empty for a version the policy does not pin.
func (self *EnclaveCathedralPins) ImageSha256(version string) string {
	for _, image := range self.RoomImages {
		if image.Version == version {
			return image.Sha256
		}
	}
	return ""
}

// The enclaves line raw holds, by the policy's own strict rules (attest_policy.go): each member once and known, no null,
// every value in its form, each image version once. Nil settings take DefaultAttestSettings.
func ParseEnclavePolicyLine(raw []byte, settings *AttestSettings) (*EnclavePolicyLine, error) {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: it carries no enclaves line", ErrEnclavePolicyPins)
	}
	if err := enclavePolicyDraftNames(raw); err != nil {
		return nil, fmt.Errorf("%w: the enclaves line: %w", ErrEnclavePolicyPins, err)
	}
	if err := computePolicyJsonStrict(raw, reflect.TypeFor[EnclavePolicyLine](), settings); err != nil {
		return nil, fmt.Errorf("%w: the enclaves line: %w", ErrEnclavePolicyPins, err)
	}
	line := &EnclavePolicyLine{}
	if err := json.Unmarshal(raw, line); err != nil {
		return nil, fmt.Errorf("%w: the enclaves line does not decode", ErrEnclavePolicyPins)
	}
	if line.Cathedral == nil {
		return nil, fmt.Errorf("%w: the enclaves line names no provider", ErrEnclavePolicyPins)
	}
	if err := line.Cathedral.check(settings); err != nil {
		return nil, fmt.Errorf("%w: the enclaves line: %w", ErrEnclavePolicyPins, err)
	}
	return line, nil
}

// Refuses a line written in the names of the format's draft, and says which names took their place. Such a line was
// never signed, but change sets were written in it, and "unknown member" sends nobody to the image's payload root.
func enclavePolicyDraftNames(raw []byte) error {
	line := struct {
		Cathedral map[string]json.RawMessage `json:"cathedral"`
	}{}
	if json.Unmarshal(raw, &line) != nil {
		// the strict walk says what is wrong with it
		return nil
	}
	_, host := line.Cathedral["host"]
	_, images := line.Cathedral["images"]
	if host || images {
		return errors.New("cathedral is written in the names of a draft, host and images: the host's id is dedicated_host now, and the images are room_images, each with its version, sha256, payload_root_sha256 and expires_ms")
	}
	return nil
}

// The pins' forms.
func (self *EnclaveCathedralPins) check(settings *AttestSettings) error {
	word := func(text string) bool {
		return text != "" && len(text) <= settings.PolicyMaxIdByteCount && computePolicyWordPattern.MatchString(text)
	}
	if !word(self.DedicatedHost) {
		return errors.New("cathedral names no dedicated_host")
	}
	// the sizes a revoked chip takes (computePolicyCheckChips), so one id names a chip in both places
	if !computePolicyHexRange(self.AmdChipId, 8, 64) {
		return errors.New("cathedral's amd_chip_id is not lowercase hex of a chip id's size")
	}
	if len(self.RoomImages) == 0 {
		return errors.New("cathedral pins no room image")
	}
	for i, image := range self.RoomImages {
		if image == nil || !word(image.Version) || !computePolicyHex(image.Sha256, 32) {
			return errors.New("cathedral has a room image without a version or a SHA-256 in lowercase hex")
		}
		// a zero root is no root: B would name nothing
		if image.ExpiresMs < 0 || (image.PayloadRootSha256 == "") != (image.ExpiresMs == 0) || image.PayloadRootSha256 != "" &&
			(!computePolicyHex(image.PayloadRootSha256, sha256.Size) || strings.Trim(image.PayloadRootSha256, "0") == "") {
			return errors.New("cathedral has a room image whose payload_root_sha256 and expires_ms are not both there in their form")
		}
		if image.Imports != nil {
			// a device offers no import of an image it can make no room of
			if image.PayloadRootSha256 == "" || image.Imports.Skills == nil {
				return errors.New("cathedral has a room image whose imports lack its payload root or its skills")
			}
			for j, name := range image.Imports.Skills {
				if !word(name) || 0 < j && name <= image.Imports.Skills[j-1] {
					return errors.New("cathedral has a room image whose skills are not names in order, each once")
				}
			}
		}
		if slices.ContainsFunc(self.RoomImages[:i], func(earlier *EnclaveRoomImagePin) bool { return earlier.Version == image.Version }) {
			return errors.New("cathedral pins one room image version twice")
		}
	}
	return nil
}

// Cathedral's pins in this policy, ErrEnclavePolicyPins for a nil policy, one that pins none this build can read, and one
// that revokes the chip it pins: no room is made or started on that host any more.
func (self *ComputePolicy) CathedralPins(settings *AttestSettings) (*EnclaveCathedralPins, error) {
	if self == nil {
		return nil, fmt.Errorf("%w: there is no verified policy", ErrEnclavePolicyPins)
	}
	line, err := ParseEnclavePolicyLine(self.Enclaves, settings)
	if err != nil {
		return nil, err
	}
	if self.ChipRevoked(ComputePolicyChipAmdChipId, line.Cathedral.AmdChipId) {
		return nil, fmt.Errorf("%w: cathedral's chip is revoked", ErrEnclavePolicyPins)
	}
	return line.Cathedral, nil
}

// Whether this policy's enclaves line names provider, whatever became of its chip and images since.
func (self *ComputePolicy) pinsRoomsAt(provider string) bool {
	if self == nil || provider != EnclaveProviderCathedral || len(self.Enclaves) == 0 {
		return false
	}
	line, err := ParseEnclavePolicyLine(self.Enclaves, nil)
	return err == nil && line.Cathedral != nil
}
