//go:build !ios_extension && !sidecar_http

// The compute policy's enclaves line (DESIGN-COMPUTE §5.4's Room policy, QD-1698), an optional line
// (attest_policy_optional.go): where an enclave may run at a provider that shows no evidence of its own, and from which
// image. Cathedral as offered is the one such provider: its rooms carry no attestation, so the pins are the policy's
// word for which host and image URnetwork reviewed, never evidence of what runs, and no label follows from them.
//
//	"enclaves": {"cathedral": {
//	  "host": "<the dedicated host's id>",
//	  "amd_chip_id": "<lowercase hex>",
//	  "images": [{"version": "1.4.0", "sha256": "<the image manifest's digest>", "expires_ms": 1800000000000}]
//	}}
//
// The first image that hasn't expired is the one a new incarnation runs. A provider this build doesn't know is left
// out, as an optional line it doesn't know is, and refused as one with no pins; a provider it knows is read strictly.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"
)

// The enclaves line's name among the policy's optional lines.
const EnclavePolicyLineName = "enclaves"

// The newest verified policy pins no host and image for a provider: it holds no such line, the line doesn't read, the
// chip is revoked, or every image has expired. Nothing is created or started there.
var ErrEnclavePinsAbsent = errors.New("the current compute policy pins no enclave host and image for this provider")

// One provider's pins.
type EnclavePolicyProvider struct {
	// The dedicated host's id at the provider.
	Host string `json:"host"`
	// The host's SEV-SNP chip, in lowercase hex.
	AmdChipId string `json:"amd_chip_id"`
	// The reviewed images, the one to run first.
	Images []*EnclavePolicyImage `json:"images"`
}

// One reviewed room image.
type EnclavePolicyImage struct {
	// The version B names (EnclaveBootstrap.image_version).
	Version string `json:"version"`
	// The SHA-256 of the image's manifest, by which the provider pulls it, and B's payload root.
	Sha256 string `json:"sha256"`
	// When no device starts it any more.
	ExpiresMs int64 `json:"expires_ms"`
}

// The manifest's SHA-256 as B's payload root.
func (self *EnclavePolicyImage) PayloadRoot() ([sha256.Size]byte, error) {
	root := [sha256.Size]byte{}
	decoded, err := hex.DecodeString(self.Sha256)
	if err != nil || len(decoded) != len(root) {
		return root, ErrEnclavePinsAbsent
	}
	copy(root[:], decoded)
	return root, nil
}

// Where a new incarnation runs at a provider, and from which image.
type EnclavePins struct {
	Provider  string
	Host      string
	AmdChipId string
	Image     EnclavePolicyImage
}

// Reads the line strictly: each provider this build knows whole, any other left out.
func readEnclavePolicyLine(policy *ComputePolicy, raw json.RawMessage, settings *AttestSettings) error {
	providerRaws := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &providerRaws); err != nil || providerRaws == nil {
		return computePolicyFormatError("%s is not an object", EnclavePolicyLineName)
	}
	providers := map[string]*EnclavePolicyProvider{}
	if providerRaw, ok := providerRaws[EnclaveProviderCathedral]; ok {
		if err := computePolicyJsonStrict(providerRaw, reflect.TypeFor[EnclavePolicyProvider](), settings); err != nil {
			return err
		}
		provider := &EnclavePolicyProvider{}
		if err := json.Unmarshal(providerRaw, provider); err != nil {
			return computePolicyFormatError("%s.%s does not decode", EnclavePolicyLineName, EnclaveProviderCathedral)
		}
		if err := provider.check(policy, settings); err != nil {
			return err
		}
		providers[EnclaveProviderCathedral] = provider
	}
	policy.enclaves = providers
	return nil
}

// A host and a chip, and each image once with a version, a manifest's digest and an expiry.
func (self *EnclavePolicyProvider) check(policy *ComputePolicy, settings *AttestSettings) error {
	path := EnclavePolicyLineName + "." + EnclaveProviderCathedral
	if !policy.word(self.Host, settings) {
		return computePolicyFormatError("%s.host is not an id", path)
	}
	if !computePolicyHexRange(self.AmdChipId, 8, 64) {
		return computePolicyFormatError("%s.amd_chip_id is not a chip's id in lowercase hex", path)
	}
	versions := []string{}
	for _, image := range self.Images {
		if !policy.word(image.Version, settings) || DefaultEnclaveFormatSettings().ImageVersionMaxByteCount < len(image.Version) ||
			!computePolicyHex(image.Sha256, sha256.Size) || image.ExpiresMs <= 0 {
			return computePolicyFormatError("%s.images holds an image without a version, a sha-256 or an expiry", path)
		}
		versions = append(versions, image.Version)
	}
	if computePolicyDuplicate(versions) {
		return computePolicyFormatError("%s.images names a version twice", path)
	}
	return nil
}

// Every image of provider's that a device may still start now, the one to run first first; none where the policy pins no
// host. What the server makes rooms from, since two devices may read the first one's expiry on two clocks.
func (self *ComputePolicy) EnclaveImages(provider string, now time.Time) []EnclavePolicyImage {
	pinned := self.enclaves[provider]
	if pinned == nil {
		return nil
	}
	images := []EnclavePolicyImage{}
	for _, image := range pinned.Images {
		if now.UnixMilli() < image.ExpiresMs {
			images = append(images, *image)
		}
	}
	return images
}

// Where a new incarnation runs at provider now, and from which image; ErrEnclavePinsAbsent where the policy pins none,
// so nothing is created or started there.
func (self *ComputePolicy) EnclavePins(provider string, now time.Time) (*EnclavePins, error) {
	pinned := self.enclaves[provider]
	if pinned == nil {
		return nil, fmt.Errorf("%w: %s", ErrEnclavePinsAbsent, provider)
	}
	if slices.ContainsFunc(self.Revoked.Chips, func(chip *ComputePolicyChip) bool {
		return chip.Kind == ComputePolicyChipAmdChipId && chip.Id == pinned.AmdChipId
	}) {
		return nil, fmt.Errorf("%w: %s's chip is revoked", ErrEnclavePinsAbsent, provider)
	}
	index := slices.IndexFunc(pinned.Images, func(image *EnclavePolicyImage) bool { return now.UnixMilli() < image.ExpiresMs })
	if index < 0 {
		return nil, fmt.Errorf("%w: every image for %s has expired", ErrEnclavePinsAbsent, provider)
	}
	return &EnclavePins{Provider: provider, Host: pinned.Host, AmdChipId: pinned.AmdChipId, Image: *pinned.Images[index]}, nil
}
