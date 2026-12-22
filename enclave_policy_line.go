//go:build !ios_extension && !sidecar_http

// The signed compute policy's enclaves line (DESIGN-COMPUTE §5.4's Room policy, §11.3; QD-1698): where Cathedral's
// rooms run and what they boot, which only the policy's authors say. A device keeps the line as raw JSON when it
// takes a policy, as it keeps search's and services', and this file decodes it strictly for whoever reads it:
//
//	{"cathedral": {
//	  "dedicated_host": "<Cathedral's id of URnetwork's dedicated host>",
//	  "amd_chip_id": "<that host's chip, lowercase hex>",
//	  "room_images": [{"version": "<B's image_version>", "sha256": "<the room image's digest, lowercase hex>"}]}}
//
// The broker makes no room but on these pins (computeservice's Cathedral adapter): what its own settings name only has
// to agree with them. The pins say where a room is placed and which image it was asked to boot. They are no evidence
// of what runs in it, and give a room no label (QD-1632).

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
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
		if slices.ContainsFunc(self.RoomImages[:i], func(earlier *EnclaveRoomImagePin) bool { return earlier.Version == image.Version }) {
			return errors.New("cathedral pins one room image version twice")
		}
	}
	return nil
}

// Cathedral's pins in this policy, ErrEnclavePolicyPins for a nil policy and one that pins none this build can read.
func (self *ComputePolicy) CathedralPins(settings *AttestSettings) (*EnclaveCathedralPins, error) {
	if self == nil {
		return nil, fmt.Errorf("%w: there is no verified policy", ErrEnclavePolicyPins)
	}
	line, err := ParseEnclavePolicyLine(self.Enclaves, settings)
	if err != nil {
		return nil, err
	}
	return line.Cathedral, nil
}
