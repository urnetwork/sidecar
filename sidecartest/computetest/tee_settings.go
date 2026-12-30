// The settings of FakeTeeEvidence (tee.go), in every build: the fake makes no evidence in a page, but a page's fake
// policy names the machines' floors from the same defaults (policy.go).

package computetest

import (
	"time"

	"github.com/urnetwork/sidecar"
)

// The fake's settings (QD-702).
type FakeTeeEvidenceSettings struct {
	// ATTEST's settings, whose format limits the fake's quotes, reports and collateral are read under and whose
	// collateral client a test builds over the fake. Nil takes DefaultAttestSettings. AttestSettings gives a copy with
	// its vendor urls pointed at the fake's hosts.
	Attest *sidecar.AttestSettings
	// The fake's hosts, synthetic .example names its listener serves: the broker's collateral cache, Intel PCS, the
	// host of Intel's root CA CRL, and AMD's KDS.
	CollateralHost        string
	IntelPcsHost          string
	IntelCertificatesHost string
	AmdKdsHost            string
	// NRAS's host (tee_gpu.go). A world whose evidence passes the broker's tunnel, which reaches NRAS at the one
	// authority it knows, names the host of sidecar.DefaultAttestSettings' NrasUrl.
	NrasHost string
	// The driver and VBIOS versions a GPU reports unless its evidence is asked for others: the pair ATTEST's own test
	// tokens carry.
	GpuDriverVersion string
	GpuVbiosVersion  string
	// The BIOS version of the NVSwitches on a whole board.
	GpuSwitchBiosVersion string
	// How long an NRAS token lasts from its issue: an hour, as NRAS's.
	NrasTokenLifetime time.Duration
	// How long before the fake's clock each item of collateral was issued: an hour, under the client's own-fetch age
	// of a day, so a device takes the cache's copy.
	CollateralAge time.Duration
	// From an issue of Intel's TCB info and QE identity to its next update: 30 days, about Intel's (§5.7).
	IntelCollateralLifetime time.Duration
	// From a CRL's this update to its next: 7 days, as a vendor re-signing weekly writes it.
	CrlLifetime time.Duration
	// How long before the fake's clock FakeTeeFaultCollateralAged's item was issued: 8 days, a day past §5.7's 7, and
	// inside the item's own next update.
	AgedCollateralAge time.Duration
	// How far past its own next update FakeTeeFaultCollateralExpired's item is: an hour.
	ExpiredCollateralOverdue time.Duration
	// The TCB evaluation data number Intel's TCB info and QE identity carry: 17, the policy's minimum
	// FakeComputePolicy writes; and the one FakeTeeFaultTcbEvaluationLow's TCB info carries: 16, under it.
	TcbEvaluationDataNumber    uint32
	LowTcbEvaluationDataNumber uint32
	// The TCB each family's chips and VLEK are certified at, by family; a family it does not name makes no chip. Milan's
	// SNP level 0x20 and Genoa's 0x1F, each one over §5.3's minimum for the family (0x1F, 0x1E).
	SnpTcbs map[string]sidecar.AttestSnpTcb
	// The certified SNP firmware level FakeTeeFaultTcbStale gives a chip: 0x07, under every family's minimum §5.3
	// gives (0x1F, 0x1E, 0x08).
	StaleSnpSpl uint8
	// The certified microcode level FakeTeeFaultMicrocodeLow gives a chip: 0x01, under every family's SnpTcbs level,
	// which ApplyPolicy signs as the policy's floor.
	StaleUcodeSpl uint8
	// How long before the fake's start the vendors' certificates' validity begins, and how long it lasts: 30 days, and
	// 10 years, past any test's clock.
	CertificateBackdate time.Duration
	CertificateLifetime time.Duration
	// How long a profile TdxProfile or SnpProfile makes passes from the fake's start: 180 days, two policies' lives.
	ProfileLifetime time.Duration
	// How many PCRs a vTPM's SHA-256 bank holds: 24, the PC Client platform's.
	VtpmPcrCount uint
	// The most quotes and reports the replay record keeps per platform or chip: the newest is all FakeTeeFaultReplayedNonce
	// reads, so 1.
	ReplayKeptCount int
	// The most requests the fake records for a test to read, the oldest dropped past it: 4096.
	RequestKeptMaxCount int
}

// The fake's defaults, the only place one is set.
func DefaultFakeTeeEvidenceSettings() *FakeTeeEvidenceSettings {
	gpuDriver, gpuVbios := fakeTeeGpuVersions()
	return &FakeTeeEvidenceSettings{
		Attest:                     sidecar.DefaultAttestSettings(),
		CollateralHost:             "collateral.tee.example",
		IntelPcsHost:               "pcs.tee.example",
		IntelCertificatesHost:      "certificates.tee.example",
		AmdKdsHost:                 "kds.tee.example",
		NrasHost:                   "nras.tee.example",
		GpuDriverVersion:           gpuDriver,
		GpuVbiosVersion:            gpuVbios,
		GpuSwitchBiosVersion:       "96.10.88.00.01",
		NrasTokenLifetime:          time.Hour,
		CollateralAge:              time.Hour,
		IntelCollateralLifetime:    30 * 24 * time.Hour,
		CrlLifetime:                7 * 24 * time.Hour,
		AgedCollateralAge:          8 * 24 * time.Hour,
		ExpiredCollateralOverdue:   time.Hour,
		TcbEvaluationDataNumber:    17,
		LowTcbEvaluationDataNumber: 16,
		SnpTcbs: map[string]sidecar.AttestSnpTcb{
			sidecar.ComputePolicyAmdMilan: {BlSpl: 3, TeeSpl: 0, SnpSpl: 0x20, UcodeSpl: 0xd5},
			sidecar.ComputePolicyAmdGenoa: {BlSpl: 4, TeeSpl: 0, SnpSpl: 0x1f, UcodeSpl: 0x54},
		},
		StaleSnpSpl:         0x07,
		StaleUcodeSpl:       0x01,
		CertificateBackdate: 30 * 24 * time.Hour,
		CertificateLifetime: 10 * 365 * 24 * time.Hour,
		ProfileLifetime:     180 * 24 * time.Hour,
		VtpmPcrCount:        24,
		ReplayKeptCount:     1,
		RequestKeptMaxCount: 4096,
	}
}
