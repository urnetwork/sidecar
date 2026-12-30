//go:build !ios_extension && !sidecar_http

// Attestation's settings, DESIGN-COMPUTE §5's, which ATTEST's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultAttestSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultAttestSettings.
//
// The policy's parse limits are format limits: the pipeline that builds a policy (ATTEST-M12-02) reads the same
// fields, so a policy it signs is one every device parses. Changing one is a format change, never made on one side.
//
// NewSidecar refuses a number here that is not positive, FetchInterval's zero alone excepted (settings_validate.go), so
// no Sidecar runs with one. The types that read these settings can also be given them with no Sidecar between, as the
// pipeline that builds a policy, the compute services and the tests do: what a field below says a type does with a
// non-positive value holds only there.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"testing"
	"time"
)

// DESIGN-COMPUTE §5, attestation and the signed compute policy.
type AttestSettings struct {
	// §5.4's compute-policy.json. The largest document a parse reads, in bytes: 1 MiB, a reading, since §5.4 sets
	// none: some thirty times what the launch's providers, profiles and §2.8's disclosure texts in a few locales take.
	// A larger one is refused before it is decoded. NewSidecar refuses a non-positive one, with which a
	// ComputePolicyVerifier refuses every policy.
	PolicyMaxByteCount int
	// The largest detached signature, <version>.json.sig, a parse reads, in bytes: 16 KiB, a reading: an
	// ML-DSA-87 signature in base64 is 6 KiB, and a sitting's statement lists some fifteen documents in 1 KiB more.
	// NewSidecar refuses a non-positive one, with which a ComputePolicyVerifier refuses every signature.
	SignatureMaxByteCount int
	// The deepest the policy's JSON nests, objects and arrays counted alike: 32, a reading, three times the deepest
	// line §5.4 gives, so the search and services lines, which their owners decode, have room. Deeper is refused.
	PolicyMaxDepth int
	// The most members one object or entries one array of the policy holds: 4096, a reading, room for a revocation
	// list of chip identities and GPU serials a year of incidents could fill. More is refused, never cut.
	PolicyMaxListCount int
	// The longest string the policy holds, in bytes: 8 KiB, a reading: a disclosure's list item is a few plain
	// sentences (§2.8), well under 1 KiB in version 1's texts. Longer is refused, never cut.
	PolicyMaxStringByteCount int
	// The longest identifier the policy holds, in bytes: 256, a reading, room for a Hugging Face model id with its
	// revision: provider, profile and disclosure ids, model parts and provider model ids, locales, hosts, registers
	// and advisories. Longer is refused, never cut.
	PolicyMaxIdByteCount int
	// The longest grace a disclosure entry may carry, in days: 14, §2.8's grace, which the policy's signers may set
	// to 0 and no higher. A longer grace is refused, so no policy carries an old acknowledgment further than §2.8
	// lets it.
	DisclosureGraceMaxDays int
	// How long a signature is good from its signing: a year, 366 days so a leap year's fits, which D-ATTEST-9 sets so
	// that none is good forever. An older one is refused, whatever it signs. NewSidecar refuses a non-positive one,
	// with which a ComputePolicyVerifier refuses every certificate.
	SignatureMaxAge time.Duration
	// How far a signature's time may be ahead of the device's clock: a day, a reading, for a device whose clock is
	// behind. Past it the clock is wrong, and a policy's dates mean nothing under it.
	SignatureClockAllowance time.Duration
	// The longest a policy may run from its signing to its not_after: 90 days, §5.4's, which the pipeline holds every
	// policy to and a device checks again. Non-positive refuses every policy.
	PolicyMaxLifetime time.Duration
	// The largest state file the store reads back, in bytes: 4 MiB, room for a policy of PolicyMaxByteCount and its
	// signature as base64 with what the store keeps beside them. A larger one is dropped as unreadable.
	StateMaxByteCount int

	// §5.4's freshness tickets (ATTEST-M12-01). The largest ticket file, <day>.bin, a parse reads, in bytes: 16 KiB,
	// a reading: a ticket is under 100 bytes beside its signature, some 7 KiB, which SignatureMaxByteCount bounds.
	// NewSidecar refuses a non-positive one, with which a ComputePolicyVerifier refuses every ticket.
	TicketMaxByteCount int
	// The longest window a ticket may carry, not_before to not_after: 72 hours, §5.4's, which a device enforces
	// whatever a signed ticket claims. Shorter refuses more. NewSidecar refuses a non-positive one, with which a
	// ComputePolicyVerifier refuses every ticket.
	TicketMaxWindow time.Duration
	// The longest a batch the owner signed may run from its sitting to its expiry: 35 days, so they sign about once a
	// month (owner decision 1216), which bounds how long a withheld revocation lasts if whoever withholds it also holds
	// the release Mac's unreleased tickets (IC-9). NewSidecar refuses a non-positive one, with which a
	// ComputePolicyVerifier refuses every ticket of theirs.
	TicketBatchMaxLifetime time.Duration
	// The same for a batch the build machine signed: 72 hours, one ticket's window, so none it signed is held in
	// advance (owner decision 1217). Non-positive refuses every ticket of its.
	BuilderTicketBatchMaxLifetime time.Duration
	// The highest version a policy or a ticket of the build machine's may name: a million, a reading, far past what it
	// ever counts to. A device never goes back below the highest version it has seen, also once that machine's keys
	// are gone, so without an end to its numbers one signature of its could leave the owner none to go on with. The
	// owner's have no end. Zero refuses every policy and ticket of its.
	BuilderPolicyMaxVersion uint64
	// How far ahead of its not_before a ticket may arrive before the gate raises an alarm: an hour, §5.4's, past which
	// only a leak from the ticket host or a wrong clock explains it. An early ticket is refused whatever this is.
	TicketEarlyAlarm time.Duration
	// How long a staging build's policy stays current after the device first took it, whatever its not_after says: 7
	// days, §5.4's (D-ATTEST-8). Production builds do not read it.
	StagingPolicyLifetime time.Duration
	// The serving paths policies and tickets are fetched from, each <base>/<version>.json, its .sig and
	// <base>/tickets/<day>.bin (QD-1379): https://apt.ur.io/compute/policy/v1 (§5.4's Distribution), the bucket that
	// factury/release's compute-policy publishes to beside the package repository, or staging's path there in a staging
	// build, and any mirror after it. ur.io's page Worker takes the key origin's copy instead (sdk's leg_page_js.go). The
	// signature is what is trusted, so a mirror widens nothing. Empty fetches nothing, and is the default in a program
	// that go test built, which reaches no real host.
	FetchBaseUrls []string
	// The longest one fetch of one file takes: 30 s, a reading, room for a policy of PolicyMaxByteCount on a slow link.
	// NewSidecar refuses a non-positive one, with which a source leaves a fetch to its caller's context alone.
	FetchTimeout time.Duration
	// The least time between two fetches a lapse asks for: a minute, a reading, so a burst of refused calls costs one
	// fetch (connect/CODESTYLE.md's retry budget). It is also the schedule's first pause while a request to approve lacks
	// a disclosure, doubled up to FetchUndisclosedMaxPause. NewSidecar refuses a non-positive one, with which a
	// ComputePolicyGate lets each lapse ask one.
	FetchMinInterval time.Duration
	// How often the fetcher's own schedule runs once remote work or support has been asked for: 6 hours, a reading, four a
	// ticket's day, so a released ticket or a revocation's reaches a running device within hours, well inside the 72
	// hours §5.4 bounds. Zero runs no schedule, leaving fetches to the gate's refreshes. NewSidecar refuses a negative
	// interval, which reads as zero wherever no Sidecar's settings hold it.
	FetchInterval time.Duration `settings:"zero"`
	// The longest the schedule pauses between two passes while a request to approve lacks a disclosure, which a newer
	// policy may have: 15 minutes, so a line published while a card waits is on it soon, and one that no policy has costs a
	// device about 100 passes in FetchUndisclosedWindow. NewSidecar refuses a non-positive one, with which the schedule
	// keeps to FetchInterval.
	FetchUndisclosedMaxPause time.Duration
	// How long after such a request was last shown the schedule goes on so: a day, a reading, so a card left open is served
	// and one that was given up isn't. NewSidecar refuses a non-positive one, with which the schedule keeps to
	// FetchInterval.
	FetchUndisclosedWindow time.Duration
	// How long after a pass of the schedule that failed began a person's look at Connected services, Calendars or
	// `ur connect` has another one made at once: a minute, so a person who opens the page again once they are online gets
	// the newer list, and one who opens it over and over costs a fetch a minute. NewSidecar refuses a non-positive one.
	FetchLookMinInterval time.Duration
	// The same after a pass that succeeded: an hour, so a list signed yesterday reaches somebody who opens the page, and
	// not only at the end of FetchInterval. NewSidecar refuses a non-positive one.
	FetchLookMaxAge time.Duration
	// The most policy versions one fetch takes, one after another: 16, a reading, about four months of weekly
	// versions, so a device back from a long absence catches up in one pass and a hostile source cannot hold it in
	// one forever. NewSidecar refuses a non-positive one, with which a ComputePolicyFetcher fetches no policy.
	FetchMaxPolicySteps int

	// The longest host name a provider's signed TEE transport may name for an endpoint, in bytes: 253, DNS's
	// limit, a name of at most 255 wire octets written without its root's dot. Longer is refused, never cut, and the
	// identifier bound PolicyMaxIdByteCount applies as well.
	PolicyMaxHostByteCount int
	// The longest label of such a host name, in bytes: 63, DNS's limit. A longer label is refused.
	PolicyMaxHostLabelByteCount int

	// §5.7's evidence tunnel (ATTEST-M14-03, attest_tunnel.go). The largest WebSocket message either end of a tunnel
	// sends, in bytes: 64 KiB, a reading, a TLS record of 16 KiB with room four times over. It is a limit of the
	// tunnel's wire, which the broker reads at this same default (computeservice's ComputeTunnelSettings carries these
	// settings), so the broker refuses a longer message and the device writes none. NewSidecar refuses a non-positive
	// one, with which an AttestTunnel opens no tunnel.
	TunnelMessageMaxByteCount int
	// How long opening a tunnel may take, the broker's WebSocket upgrade and, for DialTls, the device's own TLS
	// handshake inside it: 30 s, a reading. NewSidecar refuses a non-positive one, with which an AttestTunnel leaves
	// only the caller's context.
	TunnelOpenTimeout time.Duration

	// §5.7's collateral (ATTEST-M14-04, attest_collateral.go). The vendors' services, each a base url with no path
	// but its own: Intel PCS, the host of Intel's SGX root CA CRL, AMD's KDS, NVIDIA's RIM service and its OCSP
	// responder. Vendor hosts are settings, not code; the broker's cache and a device's own fetch read these same
	// fields (computeservice's ComputeCollateralSettings carries these settings), so both ask the vendor one url.
	CollateralIntelPcsUrl          string
	CollateralIntelCertificatesUrl string
	CollateralAmdKdsUrl            string
	CollateralNvidiaRimUrl         string
	CollateralNvidiaOcspUrl        string
	// The largest item either end takes, in bytes: 4 MiB, a reading, past the largest RIM and CRL the vendors serve.
	// A larger one is refused whole, never cut, by the cache and by the device. A format limit both ends read.
	CollateralItemMaxByteCount int
	// The longest vendor header an item keeps, an issuer chain, in bytes: 32 KiB, a reading: Intel's chains are two
	// certificates, about 3 KiB escaped. A format limit both ends read.
	CollateralHeaderMaxByteCount int
	// The longest OCSP request an item names, its DER, in bytes: 1 KiB, a reading: one certificate's id with no
	// extension is under 100. A format limit both ends read.
	CollateralOcspRequestMaxByteCount int
	// The longest RIM id an item names, in bytes: 128, a reading, past NVIDIA's driver and VBIOS ids. A format limit
	// both ends read.
	CollateralRimIdMaxByteCount int
	// The age past which the cache's copy of an item its vendor re-signs, TCB info, a QE identity, a CRL or an OCSP
	// answer, sends the device to fetch the item itself through its egress, the vendor seeing an exit's address, and
	// keep the newer: a day, §5.7's. The age is the item's own signed issue time against this device's clock, never
	// the cache's word. NewSidecar refuses a non-positive one, with which an AttestCollateralClient fetches every such
	// item itself.
	CollateralOwnFetchAge time.Duration
	// How far past this device's clock an item's signed issue time may be and still count as issued: 5 minutes, a
	// reading, for a clock a little slow against a vendor's; it widens neither an item's next update nor its age.
	CollateralClockSkew time.Duration
	// How long one fetch of one item may take, from the cache or through the egress: 30 s, a reading. NewSidecar refuses
	// a non-positive one, in whose place an AttestCollateralClient takes DefaultAttestSettings'.
	CollateralFetchTimeout time.Duration
	// The most verified items the device keeps in memory, the newest copy of each: 64, a reading, a few MiB at most;
	// past it the one verified longest ago goes. NewSidecar refuses a non-positive one, with which an
	// AttestCollateralClient keeps none, so every item is asked for again.
	CollateralKeptMaxCount int

	// §5.3's TDX quotes (ATTEST-M14-01, attest_tdx.go). The largest quote the verifier parses, in bytes: 64 KiB, a
	// reading: a version 5 quote with its PCK chain in its certification data takes under 8 KiB. A larger one is
	// refused before it is parsed. A format limit.
	TdxQuoteMaxByteCount int
	// §5.3's SEV-SNP reports (ATTEST-M14-02, attest_snp.go). The largest certificate table, the extended report's
	// that carries a VLEK, the verifier parses, in bytes: 64 KiB, a reading: a table of a VLEK, an ASVK and an ARK
	// takes under 8 KiB. A larger one is refused before it is parsed. A format limit.
	SnpCertificateTableMaxByteCount int

	// §5.6's nonces and pass cache (ATTEST-M14-05, attest_verifier.go, attest_pass_cache.go). The random bytes a device
	// draws for each evidence request, and the size every nonce a scheme binds must have: 32, §5.6's default, as
	// Chutes' 64 hex characters carry it. A format limit of the schemes' report data. NewSidecar refuses a non-positive
	// one, with which an AttestVerifier draws none and refuses every nonce.
	NonceByteCount int
	// How long an inference pass is kept per provider, instance and key: 10 minutes, §5.6's (Q-ATTEST-3), or until the
	// instance's key changes, whichever is first. NewSidecar refuses a non-positive one, with which an AttestPassCache
	// keeps none of an AttestVerifier's inference passes and no TEE inference is admitted.
	PassLifetime time.Duration
	// The longest an enclave's pass waits for its one use, the provisioning it was verified for: 30 minutes, a reading,
	// the attesting, provisioned and joining states' 10 minutes each (§11.6). NewSidecar refuses a non-positive one,
	// with which an AttestPassCache keeps none of an AttestVerifier's enclave passes.
	EnclavePassLifetime time.Duration
	// The most passes kept: 4096, a reading, every instance of a large catalog's models with room. Past it the pass
	// verified longest ago goes. NewSidecar refuses a non-positive one, with which an AttestPassCache keeps none.
	PassMaxCount int

	// §5.3's Chutes wrapper (ATTEST-M15-01, attest_chutes.go). The evidence host's base url, which the device reads
	// /chutes/<chute_id>/evidence?nonce= from over its own TLS inside the tunnel: https://api.chutes.ai, the host §5.3
	// and the tunnel's allowlist name (computeservice's ComputeTunnelSettings.EvidenceHosts). Hosts are settings.
	ChutesEvidenceUrl string
	// How long one read of a chute's evidence may take: 30 s, a reading. NewSidecar refuses a non-positive one, and so
	// does the broker's Chutes service; with it ReadChutesEvidence leaves the caller's context, and a TEE inference's
	// admission has no time for the read.
	ChutesEvidenceTimeout time.Duration
	// The largest answer read, in bytes: 16 MiB, a reading, a quote and eight GPUs' SPDM evidence and certificates for
	// each of a hundred instances. Larger is refused whole.
	ChutesEvidenceMaxByteCount int
	// The most instances one answer may list: 512, a reading, past the busiest chute's instances. More is refused.
	ChutesEvidenceInstanceMaxCount int
	// The longest instance id an entry may carry, in bytes: 256, a reading, room for a UUID many times over. Longer is
	// refused.
	ChutesInstanceIdMaxByteCount int
	// The largest PEM certificate chain one entry carries, in bytes: 16 KiB, a reading, a leaf and its root with room.
	ChutesCertificateMaxByteCount int
	// The fewest bits the per-VM certificate's RSA key may have: 2048, a reading, the 256-byte signatures Chutes' VMs
	// make (research_notes' chutes_sn64.md). Smaller is refused.
	ChutesRsaMinBitCount int

	// §5.3's GPU evidence (ATTEST-M15-01, attest_nras.go). The most GPUs one machine's evidence may hold: 16, a
	// reading, twice the eight a machine holds. More is refused.
	GpuMaxCount int
	// The architecture NRAS is asked to check each profile GPU model as, by the model's word in the policy: Hopper's
	// h100, h200 and h800 and Blackwell's b100, b200, b300 and rtx-pro-6000, NVIDIA's HOPPER and BLACKWELL. A profile
	// whose model this does not name is refused, so the architecture is always the policy's, never the provider's.
	GpuArchitectures map[string]string
	// NRAS's base url, which the device posts evidence to and reads NRAS's keys from, over its own TLS inside the
	// tunnel: https://nras.attestation.nvidia.com. Hosts are settings.
	NrasUrl string
	// The issuer every NRAS token must name: https://nras.attestation.nvidia.com.
	NrasIssuer string
	// How long one NRAS request may take: 30 s, a reading. NewSidecar refuses a non-positive one, with which an
	// AttestNrasClient leaves the caller's context.
	NrasTimeout time.Duration
	// The largest NRAS answer read, in bytes: 1 MiB, a reading, a platform token and sixteen GPU tokens with room.
	NrasAnswerMaxByteCount int
	// The largest NRAS key set read, in bytes: 256 KiB, a reading, a few keys with their certificate chains.
	NrasKeysMaxByteCount int
	// How long a fetched NRAS key set is used before it is fetched again: an hour, a reading. A token under a key the
	// set does not hold fetches it again at once. Every key's chain is checked against the policy at each use.
	NrasKeysMaxAge time.Duration
	// How far a token's issue, not-before and expiry times may be from this device's clock: 5 minutes, a reading.
	NrasClockSkew time.Duration

	// Google Cloud's Confidential VM evidence (§11.3, attest_gce.go, attest_gce_vtpm.go; STORAGE-814 T70). Where
	// Google publishes its launch endorsements, each under its measurement's object name (QD-1538): its gce_tcb_integrity
	// bucket, the plan's reading of gce-tcb-verifier's layout.
	GceEndorsementUrl string
	// The largest endorsement read: 64 KiB, a reading, some ten times a golden measurement with its certificate and CA
	// bundle.
	GceEndorsementMaxByteCount int
	// The most certificates read beside a leaf, in an endorsement's CA bundle or a vTPM AK's chain with the roots the
	// device holds: 8, a reading.
	GceCertificateMaxCount int
	// The least RSA modulus Google's endorsement signer and a vTPM AK may have: 2048 bits, a reading, the size of the
	// AK template Google's Shielded VMs use; Google's own roots are pinned by hash whatever their size.
	GceRsaMinBitCount int
	// The largest piece of vTPM evidence read, a certificate, TPMS_ATTEST or TPMT_SIGNATURE: 16 KiB, a reading.
	GceVtpmMaxByteCount int
	// The PCRs a vTPM has, so the most a quote may cover and one past the highest index: 24, TPM 2.0's PC client bank.
	GceVtpmPcrMaxCount int
	// A cloud enclave's release (cloud_release.go): the largest SHA256SUMS read, 1 MiB as ur release verify's; the
	// largest signature file, 64 KiB, as its; and the largest ur-cloud-images.json, 1 MiB, as cloud-images' manifest
	// tool reads.
	CloudReleaseSumsMaxByteCount      int
	CloudReleaseSignatureMaxByteCount int
	CloudReleaseManifestMaxByteCount  int
	// Where a cloud enclave's release is read (cloud_enclave_release.go): ur's releases, each under v<version>, the page
	// ur update reads them at; the longest one read of its files or of an endorsement may take, a minute, a reading; and
	// the redirects followed for one file, 3, a reading: the page answers with one, to its object store.
	CloudReleaseUrl              string
	CloudReleaseFetchTimeout     time.Duration
	CloudReleaseRedirectMaxCount int
	// The largest enclave-measurements.json read, 1 MiB as the other manifest's, and the most machine types it lists for
	// a cloud: 64, a reading, past every shape the wizard offers.
	CloudReleaseMeasurementsMaxByteCount int
	CloudReleaseMachineMaxCount          int

	// §5.6's beacon nonces (ATTEST-M15-03, attest_beacon.go): drand's quicknet, pinned from its published chain info.
	// Its BLS12-381 public key on G2, compressed, in hex; its genesis, in unix seconds, round 1's time; its period; and
	// the chain hash that info hashes to, which names the chain at drand's relays (the broker's BeaconDrandUrls). The
	// values are quicknet's, whose chain hash 52db9ba7… was recomputed from the key, the genesis, the period, its group
	// hash and its beacon id when they were set here. An empty key refuses every round.
	BeaconPublicKey          string
	BeaconGenesisUnixSeconds int64
	BeaconPeriod             time.Duration
	BeaconChainHash          string
	// The oldest round a device takes: 5 minutes, §5.6's. Older is refused.
	BeaconMaxAge time.Duration
	// How far ahead of this device's clock a round's time may be: 10 s, a reading, for a clock a little slow; a round
	// further ahead is from the future and refused (no relay holds one before it exists).
	BeaconFutureSkew time.Duration
}

// FetchBaseUrls' default: where this build's policies are published. None in a program that go test built (isTest), whose
// Sidecars fetch from the places alone that the test names: one that renders a request to approve, runs a plan or asks for
// support would ask the real host otherwise. A released build has nothing that could turn this on: the linker marks a test's
// program (testing.Testing).
func computePolicyDefaultBaseUrls(isTest bool) []string {
	if isTest {
		return nil
	}
	return []string{computePolicyBuildServingUrl}
}

// The component's defaults, the only place one is set.
func DefaultAttestSettings() *AttestSettings {
	return &AttestSettings{
		PolicyMaxByteCount:       1024 * 1024,
		SignatureMaxByteCount:    16 * 1024,
		PolicyMaxDepth:           32,
		PolicyMaxListCount:       4096,
		PolicyMaxStringByteCount: 8 * 1024,
		PolicyMaxIdByteCount:     256,
		DisclosureGraceMaxDays:   14,
		SignatureMaxAge:          366 * 24 * time.Hour,
		SignatureClockAllowance:  24 * time.Hour,
		PolicyMaxLifetime:        90 * 24 * time.Hour,
		StateMaxByteCount:        4 * 1024 * 1024,
		TicketMaxByteCount:       16 * 1024,
		TicketMaxWindow:          72 * time.Hour,
		TicketBatchMaxLifetime:   35 * 24 * time.Hour,
		TicketEarlyAlarm:         time.Hour,
		StagingPolicyLifetime:    7 * 24 * time.Hour,
		FetchBaseUrls:            computePolicyDefaultBaseUrls(testing.Testing()),
		FetchTimeout:             30 * time.Second,
		FetchMinInterval:         time.Minute,
		FetchInterval:            6 * time.Hour,
		FetchUndisclosedMaxPause: 15 * time.Minute,
		FetchUndisclosedWindow:   24 * time.Hour,
		FetchLookMinInterval:     time.Minute,
		FetchLookMaxAge:          time.Hour,
		FetchMaxPolicySteps:      16,

		BuilderTicketBatchMaxLifetime: 72 * time.Hour,
		BuilderPolicyMaxVersion:       1000 * 1000,

		PolicyMaxHostByteCount:      253,
		PolicyMaxHostLabelByteCount: 63,

		TunnelMessageMaxByteCount: 64 * 1024,
		TunnelOpenTimeout:         30 * time.Second,

		CollateralIntelPcsUrl:             "https://api.trustedservices.intel.com",
		CollateralIntelCertificatesUrl:    "https://certificates.trustedservices.intel.com",
		CollateralAmdKdsUrl:               "https://kdsintf.amd.com",
		CollateralNvidiaRimUrl:            "https://rim.attestation.nvidia.com",
		CollateralNvidiaOcspUrl:           "https://ocsp.ndis.nvidia.com",
		CollateralItemMaxByteCount:        4 * 1024 * 1024,
		CollateralHeaderMaxByteCount:      32 * 1024,
		CollateralOcspRequestMaxByteCount: 1024,
		CollateralRimIdMaxByteCount:       128,
		CollateralOwnFetchAge:             24 * time.Hour,
		CollateralClockSkew:               5 * time.Minute,
		CollateralFetchTimeout:            30 * time.Second,
		CollateralKeptMaxCount:            64,

		TdxQuoteMaxByteCount:            64 * 1024,
		SnpCertificateTableMaxByteCount: 64 * 1024,

		NonceByteCount:      32,
		PassLifetime:        10 * time.Minute,
		EnclavePassLifetime: 30 * time.Minute,
		PassMaxCount:        4096,

		ChutesEvidenceUrl:              "https://api.chutes.ai",
		ChutesEvidenceTimeout:          30 * time.Second,
		ChutesEvidenceMaxByteCount:     16 * 1024 * 1024,
		ChutesEvidenceInstanceMaxCount: 512,
		ChutesInstanceIdMaxByteCount:   256,
		ChutesCertificateMaxByteCount:  16 * 1024,
		ChutesRsaMinBitCount:           2048,

		GpuMaxCount: 16,
		GpuArchitectures: map[string]string{
			"h100":         "HOPPER",
			"h200":         "HOPPER",
			"h800":         "HOPPER",
			"b100":         "BLACKWELL",
			"b200":         "BLACKWELL",
			"b300":         "BLACKWELL",
			"rtx-pro-6000": "BLACKWELL",
		},
		NrasUrl:                "https://nras.attestation.nvidia.com",
		NrasIssuer:             "https://nras.attestation.nvidia.com",
		NrasTimeout:            30 * time.Second,
		NrasAnswerMaxByteCount: 1024 * 1024,
		NrasKeysMaxByteCount:   256 * 1024,
		NrasKeysMaxAge:         time.Hour,
		NrasClockSkew:          5 * time.Minute,

		GceEndorsementUrl:          "https://storage.googleapis.com/gce_tcb_integrity",
		GceEndorsementMaxByteCount: 64 * 1024,
		GceCertificateMaxCount:     8,
		GceRsaMinBitCount:          2048,
		GceVtpmMaxByteCount:        16 * 1024,
		GceVtpmPcrMaxCount:         24,

		CloudReleaseSumsMaxByteCount:      1024 * 1024,
		CloudReleaseSignatureMaxByteCount: 64 * 1024,
		CloudReleaseManifestMaxByteCount:  1024 * 1024,
		CloudReleaseUrl:                   "https://github.com/urnetwork/sidecar/releases/download",
		CloudReleaseFetchTimeout:          time.Minute,
		CloudReleaseRedirectMaxCount:      3,

		CloudReleaseMeasurementsMaxByteCount: 1024 * 1024,
		CloudReleaseMachineMaxCount:          64,

		BeaconPublicKey:          "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
		BeaconGenesisUnixSeconds: 1692803367,
		BeaconPeriod:             3 * time.Second,
		BeaconChainHash:          "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
		BeaconMaxAge:             5 * time.Minute,
		BeaconFutureSkew:         10 * time.Second,
	}
}
