//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The person's own cloud as an enclave provider kind (DESIGN-COMPUTE §11.3, §11.7's steps in the person's own cloud,
// §11.10; D-ENC-19, D-ENC-20, D-TEAM-40, FS-142's cloud case; owner decisions 816 and 817; STORAGE-814's T71): the
// device's steps 5 and 6 for a confidential VM the cloud wizard made in the person's Google Cloud project or AWS
// account, where no broker takes part. The wizard's engine (cloud-engine's CloudAdapter and Create) makes the VM with B,
// the nonce and the invite in its metadata, reads its boot line, and then hands the VM here:
//
//	approval   B names one of the person's clouds and no broker (enclave_formats.go), and the person's kind 19 approval
//	           named that cloud as its provider; the verifier's policy is PolicyCurrent, the newest verified policy
//	           while current, in place of a freshness ticket (QD-1666), and attaches skip per-attach evidence
//	           (QD-1668); the enclaves feature is on from a network's creation (QD-1672), which the admission checks
//	evidence   the VM's serial console, which the kept credential reads (CloudEnclaveVm), carries the incarnation's
//	           evidence answer framed as ur-cloud-v1 evidence lines (QD-1537; enclave_cloud_evidence.go): each read is
//	           one fresh snapshot, never joined to another, read every EvidencePollInterval until EvidenceWaitTimeout
//	           after the wait began; the answer is one deterministic EnclaveEvidenceAnswer, unknown fields refused
//	release    the signed files of the release B's image is from, read by this device through its own egress and checked
//	           once before the VM is made (CheckRelease, cloud_enclave_release.go); without them nothing is admitted
//	verify     ENC-M14-07's EnclaveVerifier under the provider B names, so the report data binds the nonce the device
//	           wrote to the VM's metadata, SHA-256(B) and H, and the policy's profile for that cloud pins the image; the
//	           measurement must be in the signed release too, AWS's report signed by its VLEK, and Google's firmware
//	           endorsed by Google (cloud_release.go's VerifyCloudEnclaveEvidence, D-ENC-20, D-ENC-22)
//	enrolled   the sidecar the VM enrolled as, from its boot line (D-CORE-26, the engine's console match): its identity
//	           record active and of the double key, its binding verified and naming B's network and that sidecar, its
//	           safety number the boot line's, and its identity key's hash and ClientKey exactly the ones the evidence
//	           binds, so a VM that enrolled and another that attested are never taken for one
//	delete     any refusal above deletes the VM, and its data disk only where it is the empty one that the same start made
//	           (cloud_enclave_refused.go), so a disk the store lives on and the network's store choice stand for the next
//	           incarnation (D-ENC-19); a cancelled wait deletes nothing, the engine's rerun resuming from the stack's
//	           record, and neither does a check that got no answer: a console, an identity record, a hardware maker's
//	           record, the release's files or a current policy this device could not read by the deadline says nothing of
//	           the VM, which stands unadmitted for the rerun to check
//	admit      ENC-M14-09's admission of the enrolled sidecar with bit 4, persistent_disk, on every cloud enclave
//	           (D-ENC-19), beside bit 3 for an agents' enclave; not_after the matched profile's expires
//	settings   once admitted, the settings sealed to the P the evidence bound under B's binding, with the genesis anchor
//	           and verified head this device admits at and no auth key, since the VM enrolled with its invite before
//	           admission (SealSettings); sent to the incarnation over the overlay as ENCLAVE_SETTINGS (0x1408,
//	           storage-plan-cloud-settings-rpc's peer RPC pair, QD-1543), whose ENCLAVE_SETTINGS_RESULT must name
//	           SHA-256 of exactly the bytes sent (SendSettings); sealed once, so a retry sends the same bytes, the only
//	           ones the incarnation takes (enclave_guest_cloud.go's EnclaveSettingsServer)
//	designate  the indexer enclave at network scope by its enclave_id for its services, and on Community the network's
//	           store by its IndexerSet with store (DesignateIndexer, DesignateStore); an agents' enclave never is,
//	           refused before anything is signed
//
// The wizard's create (cloud_enclave_create.go) runs these in order: B and the nonce made from the policy's image for the
// cloud before the VM (NewBootstrap), then Verify, Admit and, once the newest verified state admits the incarnation
// (Admitted), SealSettings and SendSettings over the Sidecar's dispatcher, then DesignateIndexer. The guest's half is
// enclave_guest_cloud.go, and the data disk's mount enclave_datadisk.go.
//
// The signed files of a release hold the measurement beside the policy, on every machine (cloud_enclave_release.go).
// Google Cloud's SEV-SNP machines pass by them alone, since their report covers Google's firmware and the Shielded VM's
// vTPM quotes the image.
//
// Held, each failing closed: every machine until a release publishes its enclave measurements; AWS's, whose AMD chip no
// custodian vouches for yet (cloud_enclave_offer.go); and cmd_enclave.go's resize and remove through the kept credential.
// The restart, the next incarnation on the same VM and data disk, is cloud_enclave_restart.go, and the move to a newer
// image cloud_enclave_update.go.
//
// Every limit is a CloudEnclaveSettings field (QD-702), which CloudSettings.Enclave carries. Safe for concurrent use:
// everything is read per call.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// B or the approval is not of the person's own cloud: B names a broker or no cloud, or the approval another
	// provider. Nothing was read; the VM stands.
	ErrCloudEnclaveInvalid = errors.New("cloud enclave: not an enclave in the person's own cloud")
	// The console carried no evidence in time, or evidence that is malformed or of another VM: the VM was deleted, its
	// data disk with it only where this start made it empty.
	ErrCloudEnclaveEvidence = errors.New("cloud enclave: the VM's evidence was refused and the VM deleted")
	// The sidecar the VM enrolled as is not the one its evidence binds, or does not verify: the VM was deleted, its data
	// disk as above.
	ErrCloudEnclaveEnrolled = errors.New("cloud enclave: the enrolled sidecar is not the attested VM's")
	// An agents' enclave named as the network's store indexer: only the indexer enclave holds the store. Nothing was
	// signed.
	ErrCloudEnclaveStoreRole = errors.New("cloud enclave: only the indexer enclave may hold the network's store")
	// The incarnation did not take the settings sent: the call failed, or its answer is malformed or names other bytes.
	// A retry sends the same sealed bytes.
	ErrCloudEnclaveSettings = errors.New("cloud enclave: the incarnation did not take its settings")
	// The image on the VM's boot disk is no longer one the verified policy pins: it starts no more, and only the newest
	// image's VM takes the enclave on.
	ErrCloudEnclaveImage = errors.New("cloud enclave: the policy no longer pins the VM's image")
	// The check got no answer by its deadline, from the cloud, api, a hardware maker, Google's endorsements, the release's
	// source or the policy's follower: nothing was refused. The VM stands, admitted by no one, its nonce unspent, and is
	// checked again.
	ErrCloudEnclaveUnanswered = errors.New("cloud enclave: the VM's check got no answer, and the VM stands")
	// Beside a refusal: the refused VM's deletion failed, so it still runs, admitted by no one.
	ErrCloudEnclaveVmStands = errors.New("cloud enclave: the refused VM could not be deleted")
)

// The provider's limits (QD-702).
type CloudEnclaveSettings struct {
	// The console framing's bounds on Google Cloud, whose serial port keeps about 1 MB of output (QD-1537): a 1 MiB
	// snapshot, an answer of at most 32 KiB, 768 bytes a line.
	GcpEvidence CloudEnclaveEvidenceSettings
	// On AWS, whose GetConsoleOutput answers the latest 64 KiB (QD-1537): a 64 KiB snapshot, the same answer and
	// lines, so a VLEK-signed report and its certificate table fit with room for the boot's own lines.
	AwsEvidence CloudEnclaveEvidenceSettings
	// How often the console is read while no complete answer is on it. 5 s.
	EvidencePollInterval time.Duration
	// How long the device waits for the answer before it deletes the VM. 15 minutes, the invite's own life, past
	// which the VM could not have enrolled either.
	EvidenceWaitTimeout time.Duration
	// How often the sealed settings go again to an admitted incarnation that has not taken them. 2 s.
	SettingsSendInterval time.Duration
	// How long they go again before the create fails. 5 minutes, half the wizard's own time for the step.
	SettingsSendTimeout time.Duration
	// The country of each Google Cloud region the wizard offers enclaves in, as Google's list of its regions gives it: a
	// region not here names no custodian, so its Milan machines hold no enclave.
	GcpRegionPlaces map[string]CloudRegionPlace
	// The same of AWS's regions, each of whose SEV-SNP machines is a Milan.
	AwsRegionPlaces map[string]CloudRegionPlace
	// B's and the answer's limits. Nil takes DefaultEnclaveFormatSettings.
	Formats *EnclaveFormatSettings
	// The release files' limits. Nil takes DefaultAttestSettings.
	Attest *AttestSettings
}

// The provider's defaults, the only place one is set.
func DefaultCloudEnclaveSettings() *CloudEnclaveSettings {
	return &CloudEnclaveSettings{
		GcpEvidence:          defaultGcpCloudEnclaveEvidenceSettings(),
		AwsEvidence:          defaultAwsCloudEnclaveEvidenceSettings(),
		EvidencePollInterval: 5 * time.Second,
		EvidenceWaitTimeout:  15 * time.Minute,
		SettingsSendInterval: 2 * time.Second,
		SettingsSendTimeout:  5 * time.Minute,
		GcpRegionPlaces: map[string]CloudRegionPlace{
			"us-central1": {Country: "US"}, "europe-west3": {Country: "DE", Eea: true},
			"europe-west4": {Country: "NL", Eea: true}, "asia-southeast1": {Country: "SG"},
		},
		AwsRegionPlaces: map[string]CloudRegionPlace{"us-east-2": {Country: "US"}, "eu-west-1": {Country: "IE", Eea: true}},
		Formats:         DefaultEnclaveFormatSettings(),
		Attest:          DefaultAttestSettings(),
	}
}

// The console bounds for cloud, false for a cloud B may not name.
func (self *CloudEnclaveSettings) evidenceSettings(cloud string) (CloudEnclaveEvidenceSettings, bool) {
	switch cloud {
	case EnclaveProviderGcp:
		return self.GcpEvidence, true
	case EnclaveProviderAws:
		return self.AwsEvidence, true
	}
	return CloudEnclaveEvidenceSettings{}, false
}

// One VM the wizard made, as this device's kept credential reaches it (the cloud adapter's ReadConsole and Delete for
// that VM). Safe for concurrent use.
type CloudEnclaveVm interface {
	// The VM's serial console output from its start, one fresh snapshot each call.
	ReadConsole(ctx context.Context) ([]byte, error)
	// Deletes the refused VM. Its data disk, which outlives a VM, stays unless it is the empty one the same start made
	// (cloud_enclave_refused.go). An error means the VM stands.
	DeleteVm(ctx context.Context) error
}

// What the VM's boot line named (D-CORE-26): the sidecar it enrolled as and that sidecar's safety number, as the
// engine's console match read them.
type CloudEnclaveEnrolled struct {
	SidecarId    Id
	SafetyNumber string
}

// One incarnation the device verifies.
type CloudEnclaveVerifyArgs struct {
	// The person's kind 19 approval's enclave fields (CanonicalAction field 42): its provider must be B's cloud.
	Approved *protocol.EnclaveFields
	// The VM's actual region, as the provider returned it for this stack.
	Region string
	// The VM's machine type, as the stack's record holds it: the release's measurements are listed by it.
	MachineType string
	// B as this device made it (step 2), naming the cloud and no broker url.
	Bootstrap []byte
	// The nonce this device drew and wrote to the VM's metadata beside B.
	Nonce []byte
	// The sidecar the VM's boot line named.
	Enrolled CloudEnclaveEnrolled
	// The VM, through the kept credential.
	Vm CloudEnclaveVm
}

// What steps 5 and 6 passed for a cloud incarnation. Read-only once returned.
type CloudEnclaveVerified struct {
	// ENC-M14-07's pass: the result, the keys and H, the chip, B, and the one-use pass for the provisioning.
	Enclave *EnclaveVerified
	// B's bytes as this device made them, which the pass hashed.
	Bootstrap []byte
	// The enrolled sidecar the evidence binds, and its identity key, the whole double key.
	SidecarId         Id
	IdentityPublicKey []byte
	// The client its verified binding names, which the settings' overlay call reaches.
	ClientId Id
	// The matched profile's expires, ms since the epoch: the admission's not_after.
	ProfileExpiresMs int64
	// SHA-256 of the answer's one encoding, as the incarnation wrote it on its console.
	EvidenceSha256 [sha256.Size]byte
}

// What NewCloudEnclaveProvider builds on.
type CloudEnclaveProviderArgs struct {
	// The device: its anchor gives the safety number's genesis, and DesignateIndexerSidecar files the store choice.
	// Required.
	Sidecar *Sidecar
	// ENC-M14-07's verifier, the Sidecar's own (Sidecar.EnclaveVerifier). Required.
	Verifier *EnclaveVerifier
	// ENC-M14-09's admitter on this device. Required.
	Admitter *EnclaveAdmitter
	// The newest verified policy while current, the one Verifier reads (QD-1666). Required.
	Policy func() (*ComputePolicy, error)
	// Where a release's signed files are read. Nil refuses every incarnation.
	Release CloudEnclaveReleaseSource
	// The keys a release is checked under. Nil: releasesig.ReleaseKeys, the ones built in.
	ReleaseKeys *releasesig.Keys
	// The vendors' collateral, past the broker's cache (QD-1536): NewCloudAttestCollateralClient's. Nil refuses every
	// incarnation.
	Collateral cloudAttestCollateralGetter
	// Certificates this device holds for Google's roots, DER, beside those an endorsement carries; the policy pins which
	// one counts.
	GoogleRoots [][]byte
	// What is still missing before the evidence of an enclave in cloud is judged against the release's signed image
	// (VerifyCloudEnclaveEvidence) and can pass, "" where nothing is: releaseMissing on a device. Nil is a provider for
	// which no enclave is offered or made (missingToMake).
	ReleaseMissing func(cloud string) string
	// An enrolled sidecar's identity record. Nil reads api's GET /sidecar/identity.
	Identity func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error)
	// The network's genesis anchor, whose genesis_sha256 a safety number takes. Nil reads Sidecar.Anchor.
	Anchor func() (*SidecarAnchor, error)
	// Nil takes DefaultCloudEnclaveSettings.
	Settings *CloudEnclaveSettings
	// Nil reads real time.
	Clock Clock
}

// See the file header.
type CloudEnclaveProvider struct {
	args     *CloudEnclaveProviderArgs
	settings *CloudEnclaveSettings
	clock    Clock

	stateLock sync.Mutex
	// the last release that verified, which the evidence of the VM made for it is held to
	keptReleaseVersion  string
	keptRelease         *CloudReleaseFiles
	keptReleaseManifest *CloudReleaseManifest
	// whether releaseMissing reads a release now, and when it last began to
	readsRelease  bool
	readReleaseAt time.Time
}

// A provider over args.
func NewCloudEnclaveProvider(args *CloudEnclaveProviderArgs) (*CloudEnclaveProvider, error) {
	if args == nil || args.Sidecar == nil || args.Verifier == nil || args.Admitter == nil || args.Policy == nil {
		return nil, fmt.Errorf("%w: a provider needs its sidecar, verifier, admitter and policy", ErrCloudEnclaveInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCloudEnclaveSettings()
	}
	if settings.Formats == nil {
		settings.Formats = DefaultEnclaveFormatSettings()
	}
	return &CloudEnclaveProvider{args: args, settings: settings, clock: clockOrReal(args.Clock)}, nil
}

// Steps 5 and 6 on the device (the file header): the evidence read off the VM's console, verified, and matched to the
// sidecar the VM enrolled as; any refusal deletes the VM and wraps ErrCloudEnclaveEvidence or ErrCloudEnclaveEnrolled.
// An error wrapping ErrCloudEnclaveInvalid, ErrCloudEnclaveUnanswered or the context's leaves the VM standing.
func (self *CloudEnclaveProvider) Verify(ctx context.Context, args *CloudEnclaveVerifyArgs) (*CloudEnclaveVerified, error) {
	if args == nil || args.Vm == nil || args.Approved == nil {
		return nil, fmt.Errorf("%w: no VM or approval", ErrCloudEnclaveInvalid)
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, self.settings.Formats)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCloudEnclaveInvalid, err)
	}
	evidenceSettings, ok := self.settings.evidenceSettings(bootstrap.GetCloud())
	if !ok || args.Approved.GetProvider() != bootstrap.GetCloud() ||
		!approvalCloudRegion(args.Region) || args.Region != args.Approved.GetRegion() {
		return nil, fmt.Errorf("%w: the approval does not match the cloud and region", ErrCloudEnclaveInvalid)
	}
	verified, err := self.verify(ctx, args, bootstrap, evidenceSettings)
	if err == nil {
		return verified, nil
	}
	if errors.Is(err, ErrCloudEnclaveUnanswered) || ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil, err
	}
	testHookBarrier("cloud.enclave.delete.before", bootstrap.GetCloud())
	deleteErr := args.Vm.DeleteVm(context.WithoutCancel(ctx))
	testHookBarrier("cloud.enclave.delete.after", bootstrap.GetCloud())
	if deleteErr != nil {
		return nil, errors.Join(err, fmt.Errorf("%w: %w", ErrCloudEnclaveVmStands, deleteErr))
	}
	return nil, err
}

// Verify's steps before the deletion: an error wrapping the context's where the wait was cancelled, else one wrapping
// ErrCloudEnclaveEvidence, ErrCloudEnclaveEnrolled or ErrCloudEnclaveUnanswered. What gets no answer is asked again,
// each time after twice the wait, until EvidenceWaitTimeout.
func (self *CloudEnclaveProvider) verify(ctx context.Context, args *CloudEnclaveVerifyArgs, bootstrap *protocol.EnclaveBootstrap, evidenceSettings CloudEnclaveEvidenceSettings) (*CloudEnclaveVerified, error) {
	deadline := self.clock.Now().Add(self.settings.EvidenceWaitTimeout)
	answer, err := self.awaitAnswer(ctx, args.Vm, evidenceSettings, deadline)
	if err != nil {
		return nil, err
	}
	for delay := self.settings.EvidencePollInterval; ; delay *= 2 {
		verified, err := self.check(ctx, args, bootstrap, answer)
		now := self.clock.Now()
		if !errors.Is(err, ErrCloudEnclaveUnanswered) || !now.Before(deadline) {
			return verified, err
		}
		if err := self.wait(ctx, min(delay, deadline.Sub(now))); err != nil {
			return nil, err
		}
	}
}

// Waits delay, or until ctx ends, which its error wraps.
func (self *CloudEnclaveProvider) wait(ctx context.Context, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w", ctx.Err())
	case <-self.clock.After(delay):
		return nil
	}
}

// One check of answer, the VM's evidence. What the enrolled sidecar's match and the profile's end read comes first, so a
// check that got no answer has not spent the nonce, whose evidence passes once.
func (self *CloudEnclaveProvider) check(ctx context.Context, args *CloudEnclaveVerifyArgs, bootstrap *protocol.EnclaveBootstrap, answer *protocol.EnclaveEvidenceAnswer) (*CloudEnclaveVerified, error) {
	record, anchor, err := self.identityOf(ctx, args.Enrolled)
	if err != nil {
		return nil, err
	}
	policy, err := self.args.Policy()
	if err != nil {
		return nil, fmt.Errorf("%w: the policy: %w", ErrCloudEnclaveUnanswered, err)
	}
	enclave, err := self.args.Verifier.Verify(ctx, &EnclaveVerifyArgs{
		Approved:  args.Approved,
		Provider:  bootstrap.GetCloud(),
		Bootstrap: args.Bootstrap,
		Nonce:     args.Nonce,
		Answer:    answer,
		cloud:     self.releaseOf(args, bootstrap, answer),
	})
	if err != nil {
		if cloudEvidenceUnanswered(err) {
			return nil, fmt.Errorf("%w: %w", ErrCloudEnclaveUnanswered, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrCloudEnclaveEvidence, err)
	}
	clientId, err := self.enrolled(bootstrap, args.Enrolled, enclave.Keys, record, anchor)
	if err != nil {
		return nil, err
	}
	expiresMs, err := self.profileExpiresMs(policy, bootstrap.GetCloud(), enclave.Result.GetProfileId())
	if err != nil {
		return nil, err
	}
	answerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil {
		return nil, err
	}
	return &CloudEnclaveVerified{
		EvidenceSha256:    sha256.Sum256(answerBytes),
		Enclave:           enclave,
		Bootstrap:         bytes.Clone(args.Bootstrap),
		SidecarId:         args.Enrolled.SidecarId,
		IdentityPublicKey: bytes.Clone(record.IdentityPublicKey),
		ClientId:          clientId,
		ProfileExpiresMs:  expiresMs,
	}, nil
}

// Whether err, a verification's, came of what this device could not read rather than of the evidence: no current policy,
// a release whose files did not read, or a hardware maker's record or Google's endorsement that neither the cache nor the
// device's own fetch gave, with no other check failed.
func cloudEvidenceUnanswered(err error) bool {
	if errors.Is(err, ErrComputePolicyNotCurrent) || errors.Is(err, errCloudReleaseUnread) {
		return true
	}
	checks := AttestChecksOf(err)
	return AttestCollateralCheckOf(err) == AttestCollateralCheckUnavailable &&
		!slices.ContainsFunc(checks, func(check string) bool { return check != AttestTeeCheckCollateral })
}

// The answer once one fresh console snapshot carries it whole: read every EvidencePollInterval until deadline, a
// malformed record or answer refused at once. A read that fails is made again, and one the cloud refuses this device, or
// that still fails at the deadline, is no answer: it says nothing of what the VM wrote.
func (self *CloudEnclaveProvider) awaitAnswer(ctx context.Context, vm CloudEnclaveVm, evidenceSettings CloudEnclaveEvidenceSettings, deadline time.Time) (*protocol.EnclaveEvidenceAnswer, error) {
	for {
		console, err := vm.ReadConsole(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w", ctx.Err())
			}
			if errors.Is(err, ErrCloud) || !self.clock.Now().Before(deadline) {
				return nil, fmt.Errorf("%w: the console did not read: %w", ErrCloudEnclaveUnanswered, err)
			}
			if err := self.wait(ctx, self.settings.EvidencePollInterval); err != nil {
				return nil, err
			}
			continue
		}
		// a console longer than its bound keeps its newest bytes, where a sequence written last lies
		if overflow := len(console) - evidenceSettings.ConsoleMaxByteCount; 0 < overflow {
			console = console[overflow:]
		}
		encoded, found, err := ParseCloudEnclaveEvidenceConsole(console, evidenceSettings)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCloudEnclaveEvidence, err)
		}
		if found {
			return self.answer(encoded)
		}
		if !self.clock.Now().Before(deadline) {
			return nil, fmt.Errorf("%w: no evidence on the console within %s", ErrCloudEnclaveEvidence, self.settings.EvidenceWaitTimeout)
		}
		if err := self.wait(ctx, self.settings.EvidencePollInterval); err != nil {
			return nil, err
		}
	}
}

// The answer as its one deterministic encoding, unknown fields refused, so one answer has one byte string.
func (self *CloudEnclaveProvider) answer(encoded []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(encoded, answer); err != nil {
		return nil, fmt.Errorf("%w: the answer: %w", ErrCloudEnclaveEvidence, err)
	}
	if 0 < len(answer.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: the answer carries an unknown field", ErrCloudEnclaveEvidence)
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(answer)
	if err != nil || !bytes.Equal(canonical, encoded) {
		return nil, fmt.Errorf("%w: the answer is not the one encoding of its fields", ErrCloudEnclaveEvidence)
	}
	return answer, nil
}

// What the enrolled sidecar's match reads: its identity record as the network holds it, and this network's anchor. Only
// api's word that it holds no such sidecar refuses the VM here; any other failure is no answer.
func (self *CloudEnclaveProvider) identityOf(ctx context.Context, enrolled CloudEnclaveEnrolled) (*SidecarIdentityRecord, *SidecarAnchor, error) {
	if enrolled.SidecarId == (Id{}) || len(enrolled.SafetyNumber) != sidecarSafetyNumberDigitCount {
		return nil, nil, fmt.Errorf("%w: the boot line named no sidecar", ErrCloudEnclaveEnrolled)
	}
	identity := self.args.Identity
	if identity == nil {
		identity = func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			return self.args.Sidecar.sidecarApi.GetIdentity(ctx, sidecarId, 0)
		}
	}
	record, err := identity(ctx, enrolled.SidecarId)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, fmt.Errorf("%w", ctx.Err())
		}
		if refusal := (*SidecarApiError)(nil); errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
			return nil, nil, fmt.Errorf("%w: the identity record: %w", ErrCloudEnclaveEnrolled, err)
		}
		return nil, nil, fmt.Errorf("%w: the identity record: %w", ErrCloudEnclaveUnanswered, err)
	}
	anchorOf := self.args.Anchor
	if anchorOf == nil {
		anchorOf = self.args.Sidecar.Anchor
	}
	anchor, err := anchorOf()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: this network's anchor: %w", ErrCloudEnclaveUnanswered, err)
	}
	return record, anchor, nil
}

// The client the enrolled sidecar's binding names, once record, its identity record, is the one the evidence binds (the
// file header's enrolled row).
func (self *CloudEnclaveProvider) enrolled(bootstrap *protocol.EnclaveBootstrap, enrolled CloudEnclaveEnrolled, keys *protocol.EnclavePublicKeys, record *SidecarIdentityRecord, anchor *SidecarAnchor) (Id, error) {
	if record == nil || record.Status != "active" || record.IdentityAlg != configIdentityAlgDouble {
		return Id{}, fmt.Errorf("%w: no active identity of the double key", ErrCloudEnclaveEnrolled)
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrCloudEnclaveEnrolled, err)
	}
	networkId, err := IdFromBytes(bootstrap.GetNetworkId())
	if err != nil || binding.NetworkId != networkId || binding.SidecarId != enrolled.SidecarId ||
		!bytes.Equal(record.IdentityPublicKey, binding.IdentityPublicKey) {
		return Id{}, fmt.Errorf("%w: the binding names another network, sidecar or key", ErrCloudEnclaveEnrolled)
	}
	identityKeySha256 := binding.IdentityKeySha256()
	if !bytes.Equal(identityKeySha256[:], keys.GetIdentityPublicKey()) || !bytes.Equal(binding.ClientPublicKey, keys.GetClientPublicKey()) {
		return Id{}, fmt.Errorf("%w: the enrolled keys are not the ones the evidence binds", ErrCloudEnclaveEnrolled)
	}
	number, err := SafetyNumber(anchor.GenesisSha256, identityKeySha256)
	if err != nil || number != enrolled.SafetyNumber {
		return Id{}, fmt.Errorf("%w: the boot line's safety number", ErrCloudEnclaveEnrolled)
	}
	return binding.ClientId, nil
}

// The expires of the profile the evidence matched, in the newest policy, or in policy, current as the check began, where
// that one has lapsed since: the evidence passed under it, and its nonce passes no second time.
func (self *CloudEnclaveProvider) profileExpiresMs(policy *ComputePolicy, cloud string, profileId string) (int64, error) {
	if newest, err := self.args.Policy(); err == nil {
		policy = newest
	}
	if provider := policy.Provider(cloud); provider != nil {
		for _, profile := range provider.Profiles {
			if profile.Id == profileId && 0 < profile.ExpiresMs {
				return profile.ExpiresMs, nil
			}
		}
	}
	return 0, fmt.Errorf("%w: the policy no longer lists profile %q of %s", ErrCloudEnclaveEvidence, profileId, cloud)
}

// Step 6's admission of a verified cloud incarnation (ENC-M14-09's Admit): the enrolled sidecar under its two tags,
// bit 4 on every cloud enclave, bit 3 beside it for an agents' enclave, not_after the profile's expires, as the effect of
// the person's approved kind 19 (origin and check).
func (self *CloudEnclaveProvider) Admit(ctx context.Context, verified *CloudEnclaveVerified, origin SidecarActOrigin, check SidecarPresenceCheck) (*EnclaveAdmission, error) {
	if verified == nil || verified.Enclave == nil {
		return nil, fmt.Errorf("%w: nothing verified", ErrCloudEnclaveInvalid)
	}
	// B as the pass hashed it, and of the person's own cloud
	if EnclaveBootstrapSha256(verified.Bootstrap) != verified.Enclave.BootstrapSha256 || verified.Enclave.Bootstrap.GetCloud() == "" {
		return nil, fmt.Errorf("%w: the verified B", ErrCloudEnclaveInvalid)
	}
	testHookBarrier("cloud.enclave.admit.before", verified.SidecarId.String())
	admission, err := self.args.Admitter.Admit(ctx, &EnclaveAdmitArgs{
		Bootstrap:         verified.Bootstrap,
		SidecarId:         verified.SidecarId,
		IdentityPublicKey: verified.IdentityPublicKey,
		ProfileExpiresMs:  verified.ProfileExpiresMs,
		Origin:            origin,
		Check:             check,
		PersistentDisk:    true,
	})
	testHookBarrier("cloud.enclave.admit.after", verified.SidecarId.String())
	return admission, err
}

// What SealSettings seals besides the anchor and head: the enclave's settings, enclaves/<id>.json as the vault holds it,
// and for an agents' enclave the sponsor's harness config, as EnclaveSealArgs names them.
type CloudEnclaveSettingsArgs struct {
	EnclaveSettings []byte
	HarnessConfig   []byte
}

// The settings for a verified cloud incarnation sealed to the P its evidence bound, under B's binding (the file
// header's settings row): the genesis anchor and verified head this device admits at, the settings, the enrolled
// sidecar, and no auth key. Refused before sealing where the admitter's place refuses (another network, the feature off,
// a device that may not admit) or where an indexer enclave would take a harness config.
func (self *CloudEnclaveProvider) SealSettings(verified *CloudEnclaveVerified, args *CloudEnclaveSettingsArgs) ([]byte, error) {
	if verified == nil || verified.Enclave == nil || verified.Enclave.Bootstrap == nil || args == nil {
		return nil, fmt.Errorf("%w: nothing verified", ErrCloudEnclaveInvalid)
	}
	if EnclaveBootstrapSha256(verified.Bootstrap) != verified.Enclave.BootstrapSha256 || verified.Enclave.Bootstrap.GetCloud() == "" ||
		verified.SidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: the verified B", ErrCloudEnclaveInvalid)
	}
	place, err := self.args.Admitter.place(verified.Bootstrap)
	if err != nil {
		return nil, err
	}
	if place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && len(args.HarnessConfig) != 0 {
		return nil, fmt.Errorf("%w: the indexer enclave runs no agents and takes no harness config", ErrCloudEnclaveInvalid)
	}
	binding, err := NewEnclaveBundleBinding(place.bootstrap, verified.Bootstrap)
	if err != nil {
		return nil, err
	}
	genesisChain := place.state.genesisChain
	bundle := &protocol.EnclaveProvisionBundle{
		GenesisSha256:   bytes.Clone(genesisChain[:]),
		Head:            place.state.Pin(),
		EnclaveSettings: bytes.Clone(args.EnclaveSettings),
		HarnessConfig:   bytes.Clone(args.HarnessConfig),
		SidecarId:       verified.SidecarId.Bytes(),
	}
	return SealEnclaveProvisionBundle(verified.Enclave.Keys.GetProvisioningPublicKey(), bundle, binding, self.settings.Formats)
}

// One overlay call to the admitted incarnation: a request of messageType carrying body to the client the enrolled
// sidecar runs as, answering the response's body (Subprotocol.Call under a Required session).
type CloudEnclaveCall func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error)

// Sends sealed, SealSettings' bytes, to the incarnation as ENCLAVE_SETTINGS over call, and takes its answer only where it
// is ENCLAVE_SETTINGS_RESULT's one encoding naming SHA-256 of exactly those bytes. Anything else wraps
// ErrCloudEnclaveSettings, or the context's error; a retry sends the same sealed bytes.
func (self *CloudEnclaveProvider) SendSettings(ctx context.Context, sealed []byte, call CloudEnclaveCall) error {
	if len(sealed) == 0 || self.settings.Formats.BundleMaxByteCount < len(sealed) || call == nil {
		return fmt.Errorf("%w: no sealed settings or no call", ErrCloudEnclaveInvalid)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveSettingsRequest{SealedBundle: sealed})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCloudEnclaveSettings, err)
	}
	answer, err := call(ctx, protocol.MessageType_ENCLAVE_SETTINGS, body)
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("%w", ctx.Err())
		}
		return fmt.Errorf("%w: %w", ErrCloudEnclaveSettings, err)
	}
	result := &protocol.EnclaveSettingsResult{}
	if err := proto.Unmarshal(answer, result); err != nil || 0 < len(result.ProtoReflect().GetUnknown()) {
		return fmt.Errorf("%w: the answer does not read", ErrCloudEnclaveSettings)
	}
	if canonical, err := (proto.MarshalOptions{Deterministic: true}).Marshal(result); err != nil || !bytes.Equal(canonical, answer) {
		return fmt.Errorf("%w: the answer is not the one encoding of its fields", ErrCloudEnclaveSettings)
	}
	sealedSha256 := sha256.Sum256(sealed)
	if !bytes.Equal(result.GetSealedBundleSha256(), sealedSha256[:]) {
		return fmt.Errorf("%w: the answer names other bytes", ErrCloudEnclaveSettings)
	}
	return nil
}

// Names the admitted cloud enclave the Community network's store indexer, as the person chose in the wizard: its
// IndexerSet with store at network scope (DesignateIndexerSidecar), the store then living on its data disk. Only the
// indexer enclave may: an agents' enclave answers ErrCloudEnclaveStoreRole before anything is signed, and the
// designation's own refusals (Pro or Team, a signer that is no Owner's device, an enclave without bit 4) are its.
func (self *CloudEnclaveProvider) DesignateStore(ctx context.Context, verified *CloudEnclaveVerified, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if verified == nil || verified.Enclave == nil || verified.Enclave.Bootstrap == nil {
		return fmt.Errorf("%w: nothing verified", ErrCloudEnclaveInvalid)
	}
	return self.DesignateIndexer(ctx, &CloudEnclaveDesignateArgs{Bootstrap: verified.Bootstrap, Store: true, Origin: origin, Check: check})
}

// What DesignateIndexer files.
type CloudEnclaveDesignateArgs struct {
	// B of the admitted incarnation, as this device made it.
	Bootstrap []byte
	// The services the indexer enclave runs; a store designation may name none (IndexerDesignation's rule).
	Services []protocol.IndexerService
	// Whether it holds the Community network's store.
	Store bool
	// The person's confirmation of the wizard's create, never MCP or a hook.
	Origin SidecarActOrigin
	Check  SidecarPresenceCheck
}

// Designates the network's indexer enclave B names at network scope (§11.7's step 6 in the person's own cloud): its
// IndexerSet naming the enclave_id for its services, or with store its standing incarnation (DesignateIndexerSidecar).
// Only the indexer enclave is designated: an agents' enclave answers ErrCloudEnclaveStoreRole before anything is signed.
func (self *CloudEnclaveProvider) DesignateIndexer(ctx context.Context, args *CloudEnclaveDesignateArgs) error {
	if args == nil {
		return fmt.Errorf("%w: no designation", ErrCloudEnclaveInvalid)
	}
	bootstrap, err := ParseEnclaveBootstrap(args.Bootstrap, self.settings.Formats)
	if err != nil || bootstrap.GetCloud() == "" {
		return fmt.Errorf("%w: B", ErrCloudEnclaveInvalid)
	}
	if bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return ErrCloudEnclaveStoreRole
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		return fmt.Errorf("%w: enclave_id", ErrCloudEnclaveInvalid)
	}
	if err := self.retireEndedIndexer(ctx, enclaveId, args.Origin, args.Check); err != nil {
		return err
	}
	designation := &IndexerDesignation{
		Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Services: slices.Clone(args.Services), Store: args.Store, EnclaveId: &enclaveId,
	}
	if follower := self.args.Sidecar.ConfigFollower(); follower != nil {
		designation.ConfigKey = follower.CurrentConfigKey
	}
	return self.args.Sidecar.DesignateIndexerSidecar(ctx, designation, args.Origin, args.Check)
}

// missingToMake's word for a policy that ended or that this device never held, which the next fetch may mend: canMake
// refuses it as the evidence's, and as no lack of this version's.
const cloudEnclaveNoPolicy = "no current policy names the enclaves' images"

// What a policy that couldn't be had is missing as.
func cloudEnclavePolicyMissing(err error) string {
	if errors.Is(err, ErrComputePolicyNotCurrent) {
		return cloudEnclaveNoPolicy
	}
	return "the policy that names the enclaves' images can't be read"
}

// What is missing before an enclave in cloud can be made and its evidence checked, "" for nothing: the check against the
// release's signed image, and an image that the current policy pins there. The wizard's one rule asks it
// (CloudWizard.canMake), so that nobody pays for a machine that is always refused at its evidence.
func (self *CloudEnclaveProvider) missingToMake(cloud string) string {
	if self.args.ReleaseMissing == nil {
		return "nothing here checks an enclave against the release's image"
	}
	if missing := self.args.ReleaseMissing(cloud); missing != "" {
		return missing
	}
	policy, err := self.args.Policy()
	if err != nil {
		return cloudEnclavePolicyMissing(err)
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil || len(rules.Images) == 0 {
		return "the policy pins no enclave image there"
	}
	return ""
}

// Retires the designation of another indexer enclave that has ended, so enclaveId's may take its place: the network has
// one at a time, a revocation or a deleted VM ends no designation, and a replacement retires the first (§11.4's One per
// network row). An enclave with an incarnation still standing keeps its own, and the readers refuse the new one.
func (self *CloudEnclaveProvider) retireEndedIndexer(ctx context.Context, enclaveId Id, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	state, err := self.args.Sidecar.verifiedConfigState()
	if err != nil {
		return err
	}
	standing, ok := state.EnclaveIndexer(self.clock.Now().UnixMilli(), 0, nil)
	if !ok || standing.EnclaveId == enclaveId || 0 < len(standing.Incarnations) {
		return nil
	}
	act, err := self.args.Sidecar.newAct(origin)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		EnclaveId: standing.EnclaveId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	}); err != nil {
		return err
	}
	_, err = act.Run(ctx, check)
	return err
}

// What NewBootstrap makes B for.
type CloudEnclaveBootstrapArgs struct {
	// EnclaveProviderGcp or EnclaveProviderAws.
	Cloud string
	// The CPU type of the VM's machine, tdx or snp (cloudEnclaveCpu); empty, for a machine type this build does not know,
	// takes an image of any.
	Cpu  string
	Role protocol.EnclaveRole
	// The enclave's id (NewEnclaveId), drawn once per enclave.
	EnclaveId Id
	// The incarnation's number; 0 is the first.
	Incarnation uint64
	// For a VM that starts again from its own boot disk, the B it last booted with, whose image B names again; nil names
	// the newest.
	Current []byte
	// The start of an indexer enclave whose disk holds the network's storage already (enclave_store_reopen.go).
	ReopensStore bool
}

// B for an incarnation in the person's own cloud and the nonce its evidence binds (§11.7's step 2 there): B names
// this device's network and sidecar, the cloud and no broker url, and the image's ur-enclave release with its one
// payload root hash; the nonce is the verifier's own draw.
func (self *CloudEnclaveProvider) NewBootstrap(args *CloudEnclaveBootstrapArgs) ([]byte, []byte, error) {
	if args == nil || !EnclaveCloudKnown(args.Cloud) || args.EnclaveId == (Id{}) {
		return nil, nil, fmt.Errorf("%w: no cloud or enclave id", ErrCloudEnclaveInvalid)
	}
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	image, err := self.image(args.Cloud, args.Cpu, args.Current)
	if err != nil {
		return nil, nil, err
	}
	bootstrap, err := NewEnclaveBootstrap(&EnclaveBootstrapArgs{
		EnclaveId: args.EnclaveId, Incarnation: max(args.Incarnation, 1), NetworkId: identity.NetworkId, Role: args.Role, ImageVersion: image.Version,
		PayloadRootSha256: image.PayloadRootSha256, SidecarId: identity.SidecarId, Cloud: args.Cloud, ReopensStore: args.ReopensStore,
	}, self.settings.Formats)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrCloudEnclaveInvalid, err)
	}
	nonce, err := self.args.Verifier.Nonce()
	if err != nil {
		return nil, nil, err
	}
	return bootstrap, nonce, nil
}

// The image an incarnation boots on a machine of cpu in cloud: the first the newest verified policy's current
// first-form profiles for that cloud list for that CPU type, or the one current names while they still pin it there
// (ErrCloudEnclaveImage once they do not). It refuses before any VM is made what the VM's evidence could not pass by: a
// policy that pins nothing for that machine, as the production one does until cloud-attest's profiles are in it, and
// Google Cloud's SEV-SNP machines on a device that reads no release.
func (self *CloudEnclaveProvider) image(cloud string, cpu string, current []byte) (*EnclaveImage, error) {
	policy, err := self.args.Policy()
	if err != nil {
		return nil, fmt.Errorf("%w: the policy: %w", ErrCloudEnclaveEvidence, err)
	}
	rules, err := NewEnclaveProviderRules(policy, cloud, self.clock.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCloudEnclaveEvidence, err)
	}
	images := rules.ImagesFor(cpu)
	if current != nil {
		booted, err := ParseEnclaveBootstrap(current, self.settings.Formats)
		if err != nil {
			return nil, fmt.Errorf("%w: the VM's B: %w", ErrCloudEnclaveInvalid, err)
		}
		images = slices.DeleteFunc(images, func(image *EnclaveImage) bool { return !image.namedBy(booted) })
		if len(images) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrCloudEnclaveImage, booted.GetImageVersion())
		}
	}
	if len(images) == 0 {
		return nil, fmt.Errorf("%w: the policy pins no ur-enclave image for %s's %s machines", ErrCloudEnclaveEvidence, cloud, cpu)
	}
	if self.args.Release == nil && (images[0].ShieldedVm || cloud == EnclaveProviderGcp && cpu == ComputePolicyCpuSnp) {
		return nil, cloudReleaseSourceRefusal()
	}
	return images[0], nil
}

// Whether bootstrap names this image: its version and its payload root hash.
func (self *EnclaveImage) namedBy(bootstrap *protocol.EnclaveBootstrap) bool {
	return self.Version == bootstrap.GetImageVersion() && bytes.Equal(self.PayloadRootSha256, bootstrap.GetPayloadRootSha256())
}

// Whether the newest verified state the admitter reads admits sidecarId: the admission of a verified incarnation has
// taken effect, so its overlay Hello passes and its settings can go.
func (self *CloudEnclaveProvider) Admitted(sidecarId Id) (bool, error) {
	state, err := self.args.Admitter.args.State()
	if err != nil {
		return false, err
	}
	return state != nil && state.Sidecar(sidecarId) != nil, nil
}
