//go:build !ios_extension && !sidecar_http

// Format 1 of the standing-approval manifest binds the parts of a program that determine its execution (QD-1514).

package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
)

const programManifestFormat = 1

// The fields of one agent a standing approval covers.
type programManifestAgent struct {
	Name         string         `json:"name"`
	Model        string         `json:"model"`
	Profile      HarnessProfile `json:"profile"`
	Tools        []string       `json:"tools"`
	Budget       *HarnessBudget `json:"budget"`
	Instructions string         `json:"instructions"`
	Role         string         `json:"role"`
}

// The canonical JSON definition covered by a standing approval.
type programManifest struct {
	Format int                    `json:"format"`
	Kind   ProgramKind            `json:"kind"`
	Entry  string                 `json:"entry"`
	Inputs []ProgramInput         `json:"inputs"`
	Agents []programManifestAgent `json:"agents"`
	Edges  []ProgramEdge          `json:"edges"`
}

// Hashes the canonical format 1 manifest a standing approval covers (QD-1514).
func ProgramManifestSha256(program *Program) ([sha256.Size]byte, error) {
	if program == nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: no manifest", ErrProgramInvalid)
	}
	manifest := programManifest{
		Format: programManifestFormat,
		Kind:   program.Kind,
		Entry:  program.Entry,
		Inputs: append([]ProgramInput{}, program.Inputs...),
		Agents: make([]programManifestAgent, 0, len(program.Agents)),
		Edges:  append([]ProgramEdge{}, program.Edges...),
	}
	for _, agent := range program.Agents {
		spec := agent.Spec
		manifest.Agents = append(manifest.Agents, programManifestAgent{
			Name: spec.Name, Model: spec.Model, Profile: spec.Profile, Tools: append([]string{}, spec.Tools...),
			Budget: spec.Budget, Instructions: spec.Instructions, Role: agent.Role,
		})
	}
	slices.SortStableFunc(manifest.Agents, func(a, b programManifestAgent) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for i := 1; i < len(manifest.Agents); i += 1 {
		if manifest.Agents[i-1].Name == manifest.Agents[i].Name {
			return [sha256.Size]byte{}, fmt.Errorf("%w: repeated manifest agent name", ErrProgramInvalid)
		}
	}
	slices.SortFunc(manifest.Edges, func(a, b ProgramEdge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind))
	})
	encoded, err := programCanonicalJson(manifest)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// RFC 8785's number space may round a budget amount. A value that would change on read cannot be approved.
func programCanonicalJson[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode canonical JSON", ErrProgramInvalid)
	}
	encoded, err := CanonicalJson(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode canonical JSON", ErrProgramInvalid)
	}
	var decoded T
	if err := json.Unmarshal(encoded, &decoded); err != nil || !reflect.DeepEqual(value, decoded) {
		return nil, fmt.Errorf("%w: canonical JSON changes the definition", ErrProgramInvalid)
	}
	return encoded, nil
}
