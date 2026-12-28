// This deployment's own Cathedral room settings and the check of a launch against them (DESIGN-COMPUTE.md §11.6, §11.7,
// §14.2; QD-1698, QD-2122). compute_enclaves.yml holds what no release can name: Cathedral's API, URnetwork's dedicated
// host and its chip, and the published room build of each ur-enclave version. None is a secret; the account's key stays
// in the vault's compute-providers.yml. The file is absent or blank by default, which installs no enclave at all, and a
// whole file still starts nothing alone: the release's provider settings, the provider's status and the newest verified
// policy's own pins each refuse on their own.

package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The versions a device can make a room of now under policy: pinned with their payload root, without which no device makes
// one, and not ended. None out of the policy's force, or without the disclosure every sponsor acknowledges first (§11.7).
func cathedralRoomVersions(policy *sidecar.ComputePolicy, now time.Time) ([]string, error) {
	if policy == nil || !policy.Current(now) || policy.Disclosure(McpEnclaveCathedralDisclosureId) == nil {
		return nil, enclaveUnauthorized("no policy in force carries the provider's pins and disclosure")
	}
	pins, err := policy.CathedralPins(nil)
	if err != nil {
		return nil, err
	}
	versions := []string{}
	for _, image := range pins.RoomImages {
		if image != nil && image.PayloadRootSha256 != "" && now.UnixMilli() < image.ExpiresMs {
			versions = append(versions, image.Version)
		}
	}
	if len(versions) == 0 {
		return nil, enclaveUnauthorized("the policy pins no current room image")
	}
	return versions, nil
}

// Where the policy in force says Cathedral's rooms are made now, for a block that has the policy alone and no
// compute_enclaves.yml (ComputeEnclaveInstallation.Policy).
func cathedralPolicyPlacement(policy func() *sidecar.ComputePolicy, clock sidecar.Clock) func() (*CathedralPlacement, error) {
	return func() (*CathedralPlacement, error) {
		current := policy()
		versions, err := cathedralRoomVersions(current, clock.Now())
		if err != nil {
			return nil, err
		}
		pins, err := current.CathedralPins(nil)
		if err != nil {
			return nil, err
		}
		placement := &CathedralPlacement{DedicatedHotel: pins.DedicatedHost, ChipId: pins.AmdChipId, ImageSha256s: map[string]string{}}
		for _, version := range versions {
			placement.ImageSha256s[version] = pins.ImageSha256(version)
		}
		return placement, nil
	}
}

// The file's name in config/<env>/.
const ComputeEnclaveConfigFileName = "compute_enclaves.yml"

// What a file that does not check refuses with.
var ErrComputeEnclaveConfig = errors.New("compute_enclaves.yml refused")

// The file's bounds.
type ComputeEnclaveConfigSettings struct {
	// The most bytes read of it: 64 KiB, several hundred room images.
	MaxByteCount int
	// The most room images it lists: 64, a year of weekly builds.
	RoomImageMaxCount int
}

// The defaults, the only place one is set.
func DefaultComputeEnclaveConfigSettings() *ComputeEnclaveConfigSettings {
	return &ComputeEnclaveConfigSettings{MaxByteCount: 64 * 1024, RoomImageMaxCount: 64}
}

type computeEnclaveConfigFile struct {
	Cathedral *computeEnclaveConfigCathedral `yaml:"cathedral"`
}

type computeEnclaveConfigCathedral struct {
	ApiBaseUrl    string `yaml:"api_base_url"`
	DedicatedHost string `yaml:"dedicated_host"`
	ChipId        string `yaml:"chip_id"`
	// The room build, repository@sha256:digest, by the ur-enclave version B names.
	RoomImages map[string]string `yaml:"room_images"`
}

// Reads the file. Nil where it is empty or every value in it is blank, which installs no enclave. A file that names some
// values and not the others is refused, as is one of another form, with a field it does not know or a second document,
// an API that is no plain https URL, or an image that names no digest.
func ParseComputeEnclaveConfig(data []byte, settings *ComputeEnclaveConfigSettings) (*CathedralEnclaveProviderSettings, error) {
	if settings == nil {
		settings = DefaultComputeEnclaveConfigSettings()
	}
	if settings.MaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: the file is past %d bytes", ErrComputeEnclaveConfig, settings.MaxByteCount)
	}
	file := &computeEnclaveConfigFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrComputeEnclaveConfig, err)
	}
	if err := decoder.Decode(&computeEnclaveConfigFile{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: the file holds a second document", ErrComputeEnclaveConfig)
	}
	named := file.Cathedral
	if named == nil || named.ApiBaseUrl == "" && named.DedicatedHost == "" && named.ChipId == "" && len(named.RoomImages) == 0 {
		return nil, nil
	}
	if named.ApiBaseUrl == "" || named.DedicatedHost == "" || named.ChipId == "" || len(named.RoomImages) == 0 {
		return nil, fmt.Errorf("%w: cathedral names its api_base_url, dedicated_host, chip_id and room_images together or none of them", ErrComputeEnclaveConfig)
	}
	endpoint, err := url.Parse(named.ApiBaseUrl)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, fmt.Errorf("%w: cathedral's api_base_url is no plain https URL", ErrComputeEnclaveConfig)
	}
	if settings.RoomImageMaxCount < len(named.RoomImages) {
		return nil, fmt.Errorf("%w: more than %d room images", ErrComputeEnclaveConfig, settings.RoomImageMaxCount)
	}
	cathedral := DefaultCathedralEnclaveProviderSettings()
	cathedral.ApiBaseUrl, cathedral.DedicatedHotel, cathedral.ChipId = named.ApiBaseUrl, named.DedicatedHost, named.ChipId
	for version, image := range named.RoomImages {
		repository, digest, ok := strings.Cut(image, "@sha256:")
		sum, err := hex.DecodeString(digest)
		if version == "" || !ok || repository == "" || err != nil || len(sum) != 32 || digest != strings.ToLower(digest) {
			return nil, fmt.Errorf("%w: a room image names its version and repository@sha256:digest", ErrComputeEnclaveConfig)
		}
		cathedral.RoomImages[version] = image
	}
	if err := cathedral.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrComputeEnclaveConfig, err)
	}
	return cathedral, nil
}

// The EnclaveDeploymentCheck of a deployment whose settings came from its own configuration: the newest verified policy,
// read at each check, is in force, pins the host, chip and room build this deployment would use for B's version, with
// B's payload root and an end still to come where its pin says them (§5.4), and carries the disclosure of Cathedral's command access that every sponsor acknowledges first (§11.7). The caller is no
// Community network's, whose own policy proof has no form here. Cathedral as offered gives no evidence a server could
// check further, so what the room runs is the device's to verify.
func NewCathedralDeploymentCheck(policy func() *sidecar.ComputePolicy, clock sidecar.Clock) (EnclaveDeploymentCheck, error) {
	if policy == nil {
		return nil, ErrEnclaveInvalid
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	return func(ctx context.Context, caller *ComputeCaller, check EnclaveBrokerCheck, settings *CathedralEnclaveProviderSettings) error {
		if caller == nil || caller.Community || check.Launch == nil || settings == nil {
			return enclaveUnauthorized("no launch this deployment checks")
		}
		if role := check.Launch.GetRole(); role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
			return enclaveUnauthorized("an unknown role")
		}
		formats := settings.Formats
		if formats == nil {
			formats = sidecar.DefaultEnclaveFormatSettings()
		}
		bootstrap, err := sidecar.ParseEnclaveBootstrap(check.Launch.GetBootstrap(), formats)
		if err != nil {
			return enclaveUnauthorized("an unreadable bootstrap")
		}
		current := policy()
		now := clock.Now()
		if _, err := cathedralPinnedRoom(current, settings, bootstrap.GetImageVersion(), now); err != nil {
			return err
		}
		pins, err := current.CathedralPins(nil)
		if err != nil {
			return err
		}
		if err := pins.CheckRoom(bootstrap.GetImageVersion(), bootstrap.GetPayloadRootSha256(), now.UnixMilli()); err != nil {
			return err
		}
		if current.Disclosure(McpEnclaveCathedralDisclosureId) == nil {
			return enclaveUnauthorized("the policy carries no disclosure of the provider's command access")
		}
		return ctx.Err()
	}, nil
}
