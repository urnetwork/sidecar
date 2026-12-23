//go:build !ios_extension && !sidecar_http

// The device's half of an enclave provider (DESIGN-COMPUTE §4.6's device-side half, §11.3's EPC-1, §11.5, §11.7's
// steps 2 and 6; R-ENC-6, R-ENC-10, D-ENC-2; ENC-M14-07): what the newest verified compute policy (§5.4) says of the
// provider an enclave runs on, and nothing a broker or a catalog says. EnclaveProviderRules reads one provider's entry:
//
//	form        EPC-1's form each of its measurement profiles names. §5.4's format gives a profile no word for its
//	            form, so it is read from the profile itself: one that pins a payload root hash and replays no register
//	            is URnetwork's ur-enclave image measured at launch, the first form; one that replays a register (RTMR3,
//	            or an SVSM vTPM's PCR) is the third; one that pins no payload root hash is no enclave image's at all.
//	            The second form (launch data) and the fourth (setup over SSH) look like the first in a profile; they
//	            differ in what the evidence binds beside it, MRCONFIGID or HOST_DATA = SHA-256(B), or the setup
//	            session's secret s, which a first-form check holds to zeros and to nothing, so their evidence fails
//	            there
//	shielded    the first form on Google Cloud's SEV-SNP machines in the person's own project (§11.3, §11.7; QD-1667,
//	            QD-2043): Google's firmware taken by its launch endorsement, and the image measured into the VM's vTPM,
//	            whose PCRs the profile replays, PCR 15 last with H. It is taken for gcp alone; the CPU's evidence passes
//	            only beside the vTPM's quote and the signed release (cloud_enclave_release.go)
//	first form  the owner's simplification of 2026-12-02 (QD-1634, S-TRUST-1; QD-1665): the core verifier alone, so a
//	            profile naming any other form is held (ErrEnclaveFormHeld) until a provider needs one, and the provider
//	            sets no launch data
//	images      the ur-enclave versions its current first-form profiles pin, each with the one payload root hash B
//	            carries for it (step 2) and the CPU types it is measured for; a version two profiles pin different
//	            roots for is ambiguous and refused, so B never names a root the policy does not settle
//	unattested  Cathedral as offered (QD-1632): a room in one shared SEV-SNP VM with no per-enclave evidence, so its
//	            incarnations answer ErrEnclaveUnattested, which only ENC-M14-08's Cathedral path accepts
//
// The reference provider (§11.3) serves development, CI and staging alone: the production policy lists none of its
// profiles (CO-21, D-ENC-2), so a production device finds no entry for it and refuses its evidence; nothing here names
// it beyond its slug.
//
// Everything here is a value read from an immutable policy, so safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The reference provider's slug as the device names it (computeservice's ComputeProviderIdReference): Google Cloud's
// TDX Confidential VMs and URnetwork's own SEV-SNP host, for development, CI and staging alone (§11.3). An identifier.
const EnclaveProviderReference = "reference"

// EPC-1's forms (§11.3), as a profile names them: identifiers.
type EnclaveForm string

const (
	// No enclave image's: a profile that pins no payload root hash.
	EnclaveFormNone EnclaveForm = ""
	// The first: URnetwork's ur-enclave image, measured at launch, B bound through the report data alone.
	EnclaveFormImage EnclaveForm = "image"
	// The first on a Google Cloud SEV-SNP Shielded VM: a profile that takes Google's launch endorsement and replays vTPM
	// PCRs, PCR 15 and at least one other, and nothing else.
	EnclaveFormShieldedVm EnclaveForm = "shielded_vm"
	// The second: the provider's image checks B against the launch data, MRCONFIGID or HOST_DATA. A profile cannot
	// say it; the evidence's launch registers do.
	EnclaveFormLaunchData EnclaveForm = "launch_data"
	// The third: the provider's image extends a register with SHA-256(B), RTMR3 or an SVSM vTPM's PCR.
	EnclaveFormRegister EnclaveForm = "register"
	// The fourth: setup over SSH. A profile cannot say it; the setup session's secret in the report data does.
	EnclaveFormSetupSsh EnclaveForm = "setup_ssh"
)

var (
	// The provider gives no per-enclave evidence to verify: Cathedral as offered (QD-1632), whose rooms only
	// ENC-M14-08's Cathedral path admits, on its disclosure and badge alone.
	ErrEnclaveUnattested = errors.New("enclave: the provider gives no per-enclave evidence")
	// A profile names an EPC-1 form held until a provider needs one (QD-1634): launch data, a replayed register, an SVSM
	// vTPM or setup over SSH.
	ErrEnclaveFormHeld = errors.New("enclave: the profile names an EPC-1 form this build holds")
	// The newest verified policy does not let an enclave run here: no entry for the provider, no ur-enclave-v1 scheme
	// for it, no current first-form profile of the image version B names, or a payload root hash that is not the
	// policy's.
	ErrEnclaveProviderRefused = errors.New("enclave: the compute policy does not allow it")
)

// One ur-enclave version a provider's current first-form profiles pin.
type EnclaveImage struct {
	// The ur-enclave release, as B's image_version and the profiles' guest version name it.
	Version string
	// The payload root hash B carries for it (step 2), which step 6 holds the profile matched to.
	PayloadRootSha256 []byte
	// The CPU types it is measured for, in the provider's order, and the profiles that pin it.
	Cpus       []string
	ProfileIds []string
	// Whether every profile that pins it is EnclaveFormShieldedVm's, so no evidence of it passes without the release's
	// signed measurements.
	ShieldedVm bool
}

// One provider's rules, read from the newest verified policy at one instant. Read-only once made.
type EnclaveProviderRules struct {
	// The provider's slug.
	ProviderId string
	// Cathedral as offered: no per-enclave evidence (ErrEnclaveUnattested).
	Unattested bool
	// The provider's entry in the policy; nil for an unattested provider.
	Entry *ComputePolicyProvider
	// Whether the provider sets launch data (MRCONFIGID, HOST_DATA = SHA-256(B)): never under the first form alone.
	LaunchData bool
	// Its current first-form images, by version in the order the policy first lists them.
	Images []*EnclaveImage
	// The versions refused for two payload root hashes, and the ids of current profiles naming a held form with the
	// versions they pin, each for a refusal to name.
	AmbiguousVersions []string
	HeldProfileIds    []string
	HeldVersions      []string
}

// The form profile names (see the file header): none where it pins no payload root hash, shielded_vm for an endorsed
// SEV-SNP profile replaying vTPM PCRs with the binding one, register for any other replayed register, else image. Launch
// data and setup over SSH are never read from a profile.
func EnclaveProfileForm(profile *ComputePolicyProfile) EnclaveForm {
	switch {
	case profile == nil || profile.PayloadRootSha256 == "":
		return EnclaveFormNone
	case enclaveProfileShieldedVm(profile):
		return EnclaveFormShieldedVm
	case 0 < len(profile.Replayed):
		return EnclaveFormRegister
	}
	return EnclaveFormImage
}

// Whether profile is a Google Cloud SEV-SNP Shielded VM's: Google's endorsement in place of its MEASUREMENT, and vTPM
// PCRs alone replayed, the one the guest binds H in and at least one other. The running system extends the binding PCR, so
// a profile that replays it alone would take any image that writes the same events there.
func enclaveProfileShieldedVm(profile *ComputePolicyProfile) bool {
	if profile.Cpu != ComputePolicyCpuSnp || profile.Endorsement != ComputePolicyEndorsementGce {
		return false
	}
	bound, measured := false, false
	for _, replayed := range profile.Replayed {
		if replayed == nil || !strings.HasPrefix(replayed.Register, "pcr") {
			return false
		}
		if replayed.Register == "pcr"+strconv.Itoa(attestGceVtpmBindingPcr) {
			bound = true
		} else {
			measured = true
		}
	}
	return bound && measured
}

// Whether this build verifies an enclave of form on providerId: the first form everywhere, and its Shielded VM kind on
// Google Cloud alone; every other form is held.
func enclaveFormTaken(providerId string, form EnclaveForm) bool {
	return form == EnclaveFormImage || form == EnclaveFormShieldedVm && providerId == EnclaveProviderGcp
}

// The rules of providerId under policy at now: an unattested provider's whatever the policy says, else its entry's,
// which must take ur-enclave-v1. Profiles expired or revoked at now pin no image.
func NewEnclaveProviderRules(policy *ComputePolicy, providerId string, now time.Time) (*EnclaveProviderRules, error) {
	if providerId == "" {
		return nil, fmt.Errorf("%w: no provider", ErrEnclaveProviderRefused)
	}
	if providerId == EnclaveProviderCathedral {
		return &EnclaveProviderRules{ProviderId: providerId, Unattested: true}, nil
	}
	return enclaveEntryRules(policy, providerId, now)
}

// The rules of providerId's own entry under policy at now, Cathedral's too once the policy lists its rooms' reports: what a
// session's evidence is held to (verifySshSession).
func enclaveEntryRules(policy *ComputePolicy, providerId string, now time.Time) (*EnclaveProviderRules, error) {
	if policy == nil {
		return nil, fmt.Errorf("%w: no verified compute policy", ErrEnclaveProviderRefused)
	}
	entry := policy.Provider(providerId)
	if entry == nil {
		return nil, fmt.Errorf("%w: the policy lists no provider %q", ErrEnclaveProviderRefused, providerId)
	}
	if !slices.Contains(entry.Schemes, ComputePolicySchemeEnclave) {
		return nil, fmt.Errorf("%w: the policy gives provider %s no %s", ErrEnclaveProviderRefused, providerId, ComputePolicySchemeEnclave)
	}
	rules := &EnclaveProviderRules{ProviderId: providerId, Entry: entry}
	images := map[string]*EnclaveImage{}
	for _, profile := range entry.Profiles {
		if profile == nil || policy.ProfileRevoked(profile.Id) || !now.Before(time.UnixMilli(profile.ExpiresMs)) {
			continue
		}
		form := EnclaveProfileForm(profile)
		if form == EnclaveFormNone {
			continue
		}
		if !enclaveFormTaken(providerId, form) {
			rules.HeldProfileIds = append(rules.HeldProfileIds, profile.Id)
			if !slices.Contains(rules.HeldVersions, profile.GuestVersion) {
				rules.HeldVersions = append(rules.HeldVersions, profile.GuestVersion)
			}
			continue
		}
		root, err := hex.DecodeString(profile.PayloadRootSha256)
		if err != nil {
			// the policy's own parse holds the root to 32 bytes of lowercase hex
			continue
		}
		image := images[profile.GuestVersion]
		if image == nil {
			image = &EnclaveImage{Version: profile.GuestVersion, PayloadRootSha256: root, ShieldedVm: true}
			images[profile.GuestVersion] = image
			rules.Images = append(rules.Images, image)
		} else if !bytes.Equal(image.PayloadRootSha256, root) && !slices.Contains(rules.AmbiguousVersions, image.Version) {
			rules.AmbiguousVersions = append(rules.AmbiguousVersions, image.Version)
		}
		if !slices.Contains(image.Cpus, profile.Cpu) {
			image.Cpus = append(image.Cpus, profile.Cpu)
		}
		image.ProfileIds = append(image.ProfileIds, profile.Id)
		image.ShieldedVm = image.ShieldedVm && form == EnclaveFormShieldedVm
	}
	// an image of two roots is none: B could name either and the policy settles neither
	rules.Images = slices.DeleteFunc(rules.Images, func(image *EnclaveImage) bool {
		return slices.Contains(rules.AmbiguousVersions, image.Version)
	})
	// the CPU types in the provider's own order
	for _, image := range rules.Images {
		image.Cpus = slices.DeleteFunc(slices.Clone(entry.Cpus), func(cpu string) bool { return !slices.Contains(image.Cpus, cpu) })
	}
	return rules, nil
}

// The current first-form images measured for cpu, the policy's newest first; any for an empty cpu.
func (self *EnclaveProviderRules) ImagesFor(cpu string) []*EnclaveImage {
	return slices.DeleteFunc(slices.Clone(self.Images), func(image *EnclaveImage) bool {
		return cpu != "" && !slices.Contains(image.Cpus, cpu)
	})
}

// The current first-form image of version, which B names (step 2): refused for an unattested provider, a version no
// current first-form profile pins and a version pinned with two roots.
func (self *EnclaveProviderRules) Image(version string) (*EnclaveImage, error) {
	if self.Unattested {
		return nil, fmt.Errorf("%w: %s", ErrEnclaveUnattested, self.ProviderId)
	}
	if slices.Contains(self.AmbiguousVersions, version) {
		return nil, fmt.Errorf("%w: provider %s's profiles pin two payload root hashes for ur-enclave %s", ErrEnclaveProviderRefused, self.ProviderId, version)
	}
	for _, image := range self.Images {
		if image.Version == version {
			return image, nil
		}
	}
	if slices.Contains(self.HeldVersions, version) {
		return nil, fmt.Errorf("%w: %w: provider %s pins ur-enclave %s only in profiles of a held form", ErrEnclaveProviderRefused, ErrEnclaveFormHeld, self.ProviderId, version)
	}
	return nil, fmt.Errorf("%w: provider %s pins ur-enclave %s in no current first-form profile", ErrEnclaveProviderRefused, self.ProviderId, version)
}

// Whether profile, the one the CPU's evidence matched, is ur-enclave's for bootstrap's image version on this provider,
// in the first form, pinning the payload root hash bootstrap carries (step 6). The profile must be one of these rules'
// entry, the very object: ATTEST's verifier matched it in the policy it read, so a policy that changed between that read
// and these rules' fails here rather than mixing two versions in one verification, and the device verifies again.
func (self *EnclaveProviderRules) CheckProfile(profile *ComputePolicyProfile, bootstrap *protocol.EnclaveBootstrap) error {
	if self.Unattested {
		return fmt.Errorf("%w: %s", ErrEnclaveUnattested, self.ProviderId)
	}
	if profile == nil || bootstrap == nil {
		return fmt.Errorf("%w: no profile or no B", ErrEnclaveProviderRefused)
	}
	if self.Entry == nil || !slices.Contains(self.Entry.Profiles, profile) {
		return fmt.Errorf("%w: profile %s is not provider %s's", ErrEnclaveProviderRefused, profile.Id, self.ProviderId)
	}
	switch form := EnclaveProfileForm(profile); {
	case enclaveFormTaken(self.ProviderId, form):
	case form == EnclaveFormNone:
		return fmt.Errorf("%w: profile %s pins no payload root hash, so it is no enclave image's", ErrEnclaveProviderRefused, profile.Id)
	default:
		return fmt.Errorf("%w: %w: profile %s names EPC-1's %s form", ErrEnclaveProviderRefused, ErrEnclaveFormHeld, profile.Id, form)
	}
	if profile.GuestVersion != bootstrap.GetImageVersion() {
		return fmt.Errorf("%w: profile %s is ur-enclave %s's, and B names another version", ErrEnclaveProviderRefused, profile.Id, profile.GuestVersion)
	}
	if profile.PayloadRootSha256 != hex.EncodeToString(bootstrap.GetPayloadRootSha256()) {
		return fmt.Errorf("%w: B's payload root hash is not the one profile %s pins", ErrEnclaveProviderRefused, profile.Id)
	}
	return nil
}
