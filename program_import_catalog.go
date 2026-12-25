//go:build !ios_extension && !sidecar_http

// Only a release's reviewed entries are available under bare names.
// Reading a category never contacts any of the featured repositories.
package sidecar

import (
	"context"
	"slices"
)

const (
	DaemonMethodPackFeatured = "import.featured"
	DaemonMethodPackChanges  = "import.changes"
	DaemonMethodPackUpdate   = "import.update"
	DaemonMethodPackRemoval  = "import.removal"
	DaemonMethodPackRemove   = "import.remove"
	DaemonMethodPackWarning  = "import.warning"
	DaemonMethodPackKeep     = "import.keep"
)

// The caller never chooses the origin, licence or approval-capable device.
type ProgramPackChange struct {
	Path            string        `json:"path,omitempty"`
	Network         string        `json:"network,omitempty"`
	Input           string        `json:"input,omitempty"`
	Category        string        `json:"category,omitempty"`
	Keep            []string      `json:"keep,omitempty"`
	Reviewed        ProgramSha256 `json:"reviewed"`
	LicenceReviewed bool          `json:"licence_reviewed,omitempty"`
	Reason          string        `json:"reason,omitempty"`
}

// Every price is obtained in the same enrolled scope as a subsequent Get. It is
// 0 only while nobody provides an enclave (Sidecar.NoEnclaveProvider): then the
// skills can be read, and there is neither an offer nor a Get.
type ProgramImportCard struct {
	Skill        ProgramFeaturedSkill `json:"skill"`
	PricePerHour uint64               `json:"price_per_hour"`
}

// A host that knows it has no enclave provider. Another host has one.
type programImportNoProvider interface {
	noEnclaveProvider() bool
}

// An empty release has no price request. Never substitute an estimate for
// a missing signed offer or disclose which card the person was inspecting.
func (self *ProgramSettings) FeaturedCards(ctx context.Context, category string) ([]ProgramImportCard, error) {
	if self == nil {
		return nil, ErrProgramImportUnavailable
	}
	host, ok := self.ImportHost.(ProgramFeaturedPolicy)
	if !ok {
		return nil, ErrProgramImportUnavailable
	}
	skills, err := host.FeaturedPolicyGate().FeaturedSkills()
	if err != nil {
		return nil, err
	}
	skills = slices.DeleteFunc(skills, func(pin ProgramFeaturedSkill) bool { return category != "" && pin.Category != category })
	return self.featuredCards(ctx, skills)
}

// The cards for featured skills, with what an enclave offer adds when there is a provider.
func (self *ProgramSettings) featuredCards(ctx context.Context, skills []ProgramFeaturedSkill) ([]ProgramImportCard, error) {
	rows := make([]ProgramImportCard, 0, len(skills))
	if len(skills) == 0 {
		return rows, nil
	}
	if host, ok := self.ImportHost.(programImportNoProvider); ok && host.noEnclaveProvider() {
		for _, skill := range skills {
			rows = append(rows, ProgramImportCard{Skill: skill})
		}
		return rows, nil
	}
	offer, err := self.ImportHost.EnclaveOffer(ctx, "cpu-2")
	if err != nil {
		return nil, err
	}
	if offer == nil || offer.Kind != uint32(SidecarActionEnclaveCreate) || offer.Enclave.GetShape() != "cpu-2" ||
		approvalComputeEnclaveCheck(SidecarActionEnclaveCreate, offer.Enclave) != nil || offer.Enclave.GetPricePerHour() == 0 {
		return nil, ErrProgramImportChanged
	}
	for _, skill := range skills {
		rows = append(rows, ProgramImportCard{Skill: skill, PricePerHour: offer.Enclave.GetPricePerHour()})
	}
	return rows, nil
}

// A bare featured name has no link-style script switches or alternate ref.
func (self *ProgramSettings) previewFeaturedRequest(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	options := request.Options
	if request.Ref != "" || options.Name != "" || options.Harness != "" || options.Model != "" || options.Size != "" ||
		len(options.SetupHosts) != 0 || options.Egress != "" || len(options.RuntimeHosts) != 0 || len(options.Env) != 0 || options.Repo != "" ||
		len(options.Items) != 0 || options.IdleStop != 0 || options.BudgetMonth != 0 {
		return nil, errFeaturedInvalid
	}
	return self.PreviewFeaturedSkill(ctx, request.Input)
}
