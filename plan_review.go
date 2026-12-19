//go:build !ios_extension && !sidecar_http

// Signed family evidence for a personal reviewer (QD-2213). A model
// listing alone never identifies the maker or grants reviewer authority.
package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// A signed maker family for one exact, case-sensitive Responses model id.
type PlanModelFamily struct {
	ModelId string `json:"model_id"`
	Family  string `json:"family"`
}

// Use the same family grammar as the policy's provider models. Apply
// normalization to the entire signed list to detect ambiguous spellings.
func (self *PlanDefinition) validPlanReviewFamilies() bool {
	if len(self.ModelFamilies) == 0 {
		return true
	}
	maxId := DefaultAttestSettings().PolicyMaxIdByteCount
	ids := make([]*InferProviderModel, 0, len(self.ModelFamilies))
	for _, pair := range self.ModelFamilies {
		if !planModelIdPattern.MatchString(pair.ModelId) || len(pair.ModelId) > maxId ||
			inferModelPartFault(pair.Family) != "" || len(pair.Family) > maxId {
			return false
		}
		ids = append(ids, &InferProviderModel{Id: pair.ModelId, Label: ComputeLabelNone})
	}
	names, err := InferNormalizeModelId(self.Id, ids, DefaultInferSettings())
	if err != nil {
		return false
	}
	for _, name := range names {
		if name.Refused != "" || name.Collides {
			return false
		}
	}
	return true
}

// Bind only a row that the current personal login actually lists. A new
// login gets a new repo. An ordinary renewal retains this one.
func (self *planPath) planLoginEntries(selection *planSelection, definition *PlanDefinition, login *ConnectionEntry) []*InferCatalogEntry {
	if login == nil || login.Connection == nil || login.Connection.Plan == nil {
		return nil
	}
	connection := login.Connection
	rows := self.entries(selection, definition, connection.Plan)
	if len(definition.ModelFamilies) == 0 || connection.Kind != ConnectionKindPlan ||
		connection.State != ConnectionStateActive || connection.Plan.Id != definition.Id ||
		connection.Service == nil || connection.Service.Id != definition.Id ||
		connection.Issuer == nil || planOrigin(connection.Issuer.Iss) != planOrigin(definition.Hosts.Issuer) ||
		login.RepoId != selection.repoId || selection.repoId == (Id{}) || selection.path != self {
		return rows
	}
	for _, row := range rows {
		_, row.plan.review = row.planReviewIdentity(definition)
	}
	return rows
}

// The private digest names the approved login and exact signed model
// behind this display name, independent of token rotation and list time.
func (self *InferCatalogEntry) planReviewIdentity(definition *PlanDefinition) (string, string) {
	if definition == nil || definition.On == nil || !*definition.On || definition.Id != self.Provider ||
		!planLoginIdKnown(self.Provider) || self.plan.version == 0 || self.plan.repoId == (Id{}) {
		return "", ""
	}
	for _, pair := range definition.ModelFamilies {
		if pair.ModelId != self.plan.modelId {
			continue
		}
		body := binary.BigEndian.AppendUint64([]byte("urnetwork/plan-review/v1\x00"), self.plan.version)
		body = append(body, self.plan.repoId[:]...)
		for _, text := range []string{self.Provider, definition.Hosts.Issuer, pair.ModelId, self.Model, pair.Family, string(self.Label)} {
			body = binary.BigEndian.AppendUint32(body, uint32(len(text)))
			body = append(body, text...)
		}
		sum := sha256.Sum256(body)
		return pair.Family, hex.EncodeToString(sum[:])
	}
	return "", ""
}

// Compare the private catalog witness with the verified policy at this
// decision. The reviewer resolves a fresh selection at each use. checkPlan
// repeats the comparison with the sealed login before sending any prompt.
func (self *InferCatalogEntry) planReviewFamily(policy *ComputePolicy) (family string, binding string) {
	if self == nil || self.Kind != InferCatalogKindPlan || self.Label != ComputeLabelNone ||
		self.Family != "" || self.Remote != nil || self.Local != nil || self.Search != nil ||
		self.plan == nil || self.plan.review == "" || self.plan.path == nil || self.ModelsAtMs <= 0 ||
		policy == nil || policy.Version != self.plan.version {
		return "", ""
	}
	settings := self.plan.path.settings
	if settings == nil || !settings.SignInOn {
		return "", ""
	}
	definitions, err := ParsePlanDefinitions(policy.Plans, policy.Version, settings)
	if err != nil {
		return "", ""
	}
	family, binding = self.planReviewIdentity(definitions.Get(self.Provider))
	if binding != self.plan.review {
		return "", ""
	}
	return family, binding
}
