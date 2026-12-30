//go:build !ios_extension && !sidecar_http

// Only a release's reviewed entries are available under bare names.
// Reading a category never contacts any of the featured repositories.
package sidecar

import (
	"context"
	"errors"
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
// 0 while nobody provides an enclave (Sidecar.NoEnclaveProvider): then the
// skills can be read, and there is neither an offer nor a Get. It is 0 too where
// no offer could be read now.
type ProgramImportCard struct {
	Skill ProgramFeaturedSkill `json:"skill"`
	// Zero where this device has no enclave provider: the card shows, and nothing can be got from it.
	PricePerHour uint64 `json:"price_per_hour"`
	// No offer could be read, so the price isn't known. The release's own words show all the same (T54), and a Get's review
	// asks again: it shows the price, or says why it can't.
	PriceUnread bool `json:"price_unread,omitempty"`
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
	skills, err := featuredSkillsOf(host.FeaturedPolicyGate(), category)
	if err != nil {
		return nil, err
	}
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
		if ctx.Err() != nil || errors.Is(err, ErrProgramImportChanged) {
			return nil, err
		}
		for _, skill := range skills {
			rows = append(rows, ProgramImportCard{Skill: skill, PriceUnread: !errors.Is(err, ErrEnclaveNoProvider)})
		}
		return rows, nil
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

// The release's skills in category, empty for all, in the release's own order, which every surface keeps.
func featuredSkillsOf(gate *ComputePolicyGate, category string) ([]ProgramFeaturedSkill, error) {
	skills, err := gate.FeaturedSkills()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(skills, func(pin ProgramFeaturedSkill) bool { return category != "" && pin.Category != category }), nil
}

// What a person asked to change on a featured skill that its signed review fixes.
var ErrProgramFeaturedChoice = errors.New("A featured skill keeps the name, harness, commit, repo access, values and items it was reviewed with. You can choose its model, size, network, idle stop, setup time and budget.")

// The signed review fixes what a featured skill runs and what it reads. The rest of its shape is the person's choice, as a
// link import's is (§43.17's flags).
func (self *ProgramSettings) previewFeaturedRequest(ctx context.Context, request *ProgramPackRequest) (*ProgramPackReview, error) {
	options := request.Options
	if request.Ref != "" || options.Name != "" || options.Harness != "" || len(options.SetupHosts) != 0 || len(options.Env) != 0 ||
		options.Repo != "" || len(options.Items) != 0 {
		return nil, ErrProgramFeaturedChoice
	}
	return self.previewFeatured(ctx, request.Input, options)
}
