//go:build !ios_extension && !sidecar_http

// Trust (DESIGN-COMPUTE §29.9, §29.13; R-PROG-11, D-PROG-5; PROG-M13-10): an imported program, and a derived one a
// tainted run wrote, is untrusted, and every run of it starts tainted (PROG-M13-05), until the person, having read its
// instructions, trusts it:
//
//	review  TrustReview answers every agent's instructions, verbatim, with the role and model the program's page
//	        shows and the version they were read from, for the app's page and for ur program trust, which prints them
//	        on /dev/tty alone. It writes nothing
//	trust   Trust writes a version of the program with Trusted true, source approver, the person's act. Given the
//	        version the person read, it refuses a program that changed since (ErrProgramTrustChanged), so the person
//	        trusts exactly the instructions they read. Trusting changes later runs only: a run already going stays as
//	        it started, and nothing an import brought into a run's history is cleared by it. A trusted program writes
//	        nothing
//
// Neither is an agent's: no Harness or MCP tool reaches them (D-PROG-2), and the daemon's program.trust.review and
// program.trust (program_import_daemon.go) hold a caller under a harness process to the person's confirmation on
// /dev/tty (ErrProgramPersonAct, §29.6). A tagged sidecar acts for no person and refuses both (§29.12).

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The program changed since its instructions were read for Trust: read them again.
var ErrProgramTrustChanged = errors.New("trust_changed: the program changed since its instructions were shown; read them again")

// One agent's instructions as the person reads them before Trust.
type ProgramTrustAgent struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	Model string `json:"model"`
	// Verbatim, as runs of the program give them to the agent. The program's writer's own text: render it sanitized.
	Instructions string `json:"instructions"`
}

// What the person reads before Trust.
type ProgramTrustReview struct {
	ProgramId Id          `json:"program_id"`
	Kind      ProgramKind `json:"kind"`
	Name      string      `json:"name"`
	// The import's file hash, or a share URL, as the program's Source holds it.
	Source string `json:"source,omitempty"`
	// The version these instructions are read from, which Trust takes to refuse a later one.
	Version Id   `json:"version"`
	Trusted bool `json:"trusted"`
	// The entry agent first, then the others in the program's order.
	Agents []ProgramTrustAgent `json:"agents"`
}

// What Trust did.
type ProgramTrustResult struct {
	ProgramId Id   `json:"program_id"`
	Trusted   bool `json:"trusted"`
	// Whether this call wrote a version; false where the program was trusted already.
	Changed bool `json:"changed"`
}

// The program's instructions to read before Trust (see the file header). ErrProgramNotFound for an id the member has no
// definition of.
func (self *ProgramList) TrustReview(ctx context.Context, id Id) (*ProgramTrustReview, error) {
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	version, err := self.trustVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	program := version.Program
	review := &ProgramTrustReview{ProgramId: program.Id, Kind: program.Kind, Name: program.Name, Source: program.Source,
		Version: version.EntryId, Trusted: program.Trusted, Agents: []ProgramTrustAgent{}}
	add := func(agent ProgramAgent) {
		review.Agents = append(review.Agents, ProgramTrustAgent{Name: agent.Spec.Name, Role: agent.Role, Model: agent.Spec.Model,
			Instructions: agent.Spec.Instructions})
	}
	for _, agent := range program.Agents {
		if agent.Spec.Name == program.Entry {
			add(agent)
		}
	}
	for _, agent := range program.Agents {
		if agent.Spec.Name != program.Entry {
			add(agent)
		}
	}
	return review, nil
}

// Trusts the program: a new version with Trusted true, the person's act (see the file header). confirmed is the
// caller's word that the person acts (the daemon's rule, or an app's UI). read is the version whose instructions the
// person read (TrustReview's), nil for the newest as the app's page showed it.
func (self *ProgramList) Trust(ctx context.Context, id Id, read *Id, confirmed bool) (*ProgramTrustResult, error) {
	if self.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.sources.Put == nil {
		return nil, ErrProgramVaultUnavailable
	}
	version, err := self.trustVersion(ctx, id)
	if err != nil {
		return nil, err
	}
	if read != nil && *read != version.EntryId {
		return nil, ErrProgramTrustChanged
	}
	if version.Program.Trusted {
		return &ProgramTrustResult{ProgramId: id, Trusted: true}, nil
	}
	program := version.Program.clone()
	program.Trusted = true
	replaces := version.EntryId
	ref, err := self.sources.Put(ctx, &ProgramPutArgs{
		Program: program, Replaces: &replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true,
	})
	if err != nil {
		return nil, err
	}
	if self.sources.Land != nil {
		// a run started right after this answer reads published versions alone, and would still start tainted
		if err := self.sources.Land(ctx, []*RecordEntryRef{ref}); err != nil {
			return nil, err
		}
	}
	return &ProgramTrustResult{ProgramId: id, Trusted: true, Changed: true}, nil
}

// The member's newest version of id.
func (self *ProgramList) trustVersion(ctx context.Context, id Id) (*ProgramVersion, error) {
	if id == (Id{}) {
		return nil, fmt.Errorf("%w: no program to trust", ErrProgramInvalid)
	}
	versions, err := self.sources.Definitions(ctx)
	if err != nil {
		return nil, err
	}
	version := programVersionIn(versions, id)
	if version == nil || version.Program == nil {
		return nil, ErrProgramNotFound
	}
	if version.Program.Kind == ProgramKindImport {
		return nil, ErrProgramInvalid
	}
	return version, nil
}
