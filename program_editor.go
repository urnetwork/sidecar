//go:build !ios_extension && !sidecar_http

// A person's goal export (§29.7, QD-1512 and QD-2058). Looking at the model does not call it. The local
// editor can propose a definition, never save it. A separate choice accepts the reviewed version and a
// further review controls which of its cited nodes, if any, go into an archive.
package sidecar

import "time"

// What the person wants the editor to do. The initial model review leaves EditorReview empty.
// A subsequent proposal must present that exact review and the same inputs.
type ProgramEditorArgs struct {
	ProgramId    Id     `json:"program_id"`
	Goal         string `json:"goal"`
	AllowHistory bool   `json:"allow_history"`
	EditorReview string `json:"editor_review,omitempty"`
}

// The model and disclosure before the person requests a proposal. Approval of the editor does not
// acknowledge a provider disclosure. Only the member's normal acknowledgment store can do so.
type ProgramEditorReview struct {
	selection              *InferCatalogResolution
	ReviewId               string    `json:"review_id"`
	ProgramId              Id        `json:"program_id"`
	Goal                   string    `json:"goal"`
	AllowHistory           bool      `json:"allow_history"`
	Model                  string    `json:"model"`
	DisclosureId           string    `json:"disclosure_id"`
	DisclosureVersion      uint32    `json:"disclosure_version"`
	Statement              string    `json:"statement"`
	AcknowledgmentRequired bool      `json:"acknowledgment_required"`
	Expires                time.Time `json:"expires"`
}

// One graph node with the exact instructions this version would save.
type ProgramEditorAgent struct {
	Name         string `json:"name"`
	Model        string `json:"model"`
	PlanModel    bool   `json:"plan_model,omitempty"`
	Profile      string `json:"profile"`
	Role         string `json:"role"`
	Instructions string `json:"instructions"`
}

// The full two sides of one agent's instruction diff, including added and removed agents.
type ProgramDiff struct {
	Agent  string `json:"agent"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// A reference to one checked node offered to this editor. Only its detached projection may be selected.
type ProgramEditorCitation struct {
	Id        string `json:"id"`
	Agent     string `json:"agent"`
	Untrusted bool   `json:"untrusted"`
}

// A versioned proposal, or the result of the person's decision on it. Editing rotates Proposal.
// Only an accepted result can carry its selected citations to a subsequent export or share review.
type ProgramEditorPreview struct {
	Proposal    string                  `json:"proposal"`
	ProgramId   Id                      `json:"program_id"`
	ParentId    Id                      `json:"parent_id"`
	Goal        string                  `json:"goal"`
	Model       string                  `json:"model"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Entry       string                  `json:"entry"`
	Agents      []ProgramEditorAgent    `json:"agents"`
	Edges       []ProgramEdge           `json:"edges"`
	Diff        []ProgramDiff           `json:"diff"`
	Citations   []ProgramEditorCitation `json:"citations"`
	Untrusted   bool                    `json:"untrusted"`
	Accepted    bool                    `json:"accepted"`
	Discarded   bool                    `json:"discarded"`
	Expires     time.Time               `json:"expires"`
}

// A decision on exactly the shown proposal. Only an edit may supply replacement instructions by agent.
type ProgramEditorDecision struct {
	Proposal     string            `json:"proposal"`
	Decision     string            `json:"decision"`
	Instructions map[string]string `json:"instructions,omitempty"`
	PlanModels   map[string]string `json:"plan_models,omitempty"`
}

// A binary part that text scans cannot cover. It remains omitted until individually selected for a fresh review.
type ProgramExportBinary struct {
	Id       string `json:"id"`
	Type     string `json:"type"`
	Size     int64  `json:"size"`
	Included bool   `json:"included"`
}
