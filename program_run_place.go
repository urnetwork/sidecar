//go:build !ios_extension && !sidecar_http

// A run's place (DESIGN-COMPUTE §29.12, §43.11): what a start in a named enclave comes to when it does not start, and
// the refusal of a skill's import, which has no ordinary run.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The refusal of an ordinary run of a skill's import, nil for every other program. Nothing of the import is started,
// woken or trusted by it: its own page and ur harness --enclave reach it, under §43's checks.
func programImportRunRefusal(program *Program) error {
	if program.Kind != ProgramKindImport {
		return nil
	}
	name := program.Name
	if program.Import != nil && program.Import.Name != "" {
		name = program.Import.Name
	}
	return &ProgramRunRefusedError{Code: ProgramRunRefusedImport, Import: name,
		Message: "a skill's import runs in an enclave of its own and is talked to there"}
}

// The refusal of a run in enclave on a device that opens no enclave.
func programRunNoPlace(enclave string) error {
	return &ProgramRunRefusedError{Code: ProgramRunRefusedPlace, Place: enclave, Message: "no enclave can be opened from here"}
}

// What a start in enclave that ended with err tells the person, err itself where it says enough. Only what is known to
// have come before the entry was sent says that nothing started.
func programRunPlaceRefusal(enclave string, err error) error {
	refuse := func(code string, message string) error {
		return &ProgramRunRefusedError{Code: code, Place: enclave, Message: message, Err: err}
	}
	var refused *ProgramRunRefusedError
	var disclosure *DisclosureRequiredError
	var rule *ComputeModelRefusedError
	switch {
	case err == nil, errors.As(err, &refused), errors.Is(err, ErrProgramConfirmationRequired), errors.Is(err, context.Canceled):
		return err
	case errors.As(err, &disclosure):
		return &ProgramRunRefusedError{Code: ProgramRunRefusedDisclosure, Place: enclave, DisclosureId: disclosure.Id, DisclosureVersion: disclosure.Version,
			Message: "the disclosure of who can read the work there is not acknowledged", Err: err}
	case errors.As(err, &rule):
		return refuse(ProgramRunRefusedTier, "the enclave's tier is off")
	case errors.Is(err, ErrProgramVersionConflict):
		return refuse(ProgramRunRefusedChanged, "the program changed before it started")
	case errors.Is(err, ErrRemoteHarnessUnavailable), errors.Is(err, ErrEnclaveNameMissing):
		return refuse(ProgramRunRefusedPlace, fmt.Sprintf("enclave %s can't be reached", enclave))
	}
	return refuse(ProgramRunRefusedUnsure, fmt.Sprintf("enclave %s did not confirm the run; the program's runs say whether one started", enclave))
}

// What a person's Run of an installed template tells them where its enclave took the entry and its answer was lost: the
// template's own runs say whether one started. Every other end is err itself.
func programTemplateRunRefusal(err error) error {
	if !errors.Is(err, ErrProgramTemplateRunRefused) {
		return err
	}
	return &ProgramRunRefusedError{Code: ProgramRunRefusedUnsure, Message: "the template's enclave did not confirm the run; its history says whether one started", Err: err}
}

// Refuses a run in the enclave that a skill's import has for itself: its harness runs the skill's own files with a wide
// internet, and a program that ran beside it would work where the skill can read and change it (§43.8).
func (self *Sidecar) programPlaceIsFree(ctx context.Context, enclave string) error {
	settings, err := self.EnclaveSettingsStore()
	if err != nil {
		return err
	}
	id, err := settings.ResolveName(ctx, enclave)
	if err != nil {
		return err
	}
	store, err := self.ProgramStore()
	if err != nil {
		return err
	}
	versions, err := store.List(ctx)
	if err != nil {
		return err
	}
	return programPlaceFree(versions, enclave, id)
}

// The refusal of enclave, which has id, where one of versions is an import installed in it.
func programPlaceFree(versions []*ProgramVersion, enclave string, id Id) error {
	for _, version := range versions {
		if version == nil || version.Program == nil || version.Program.Kind != ProgramKindImport {
			continue
		}
		if installed := version.Program.Import; installed != nil && installed.Enclave == id.String() {
			return &ProgramRunRefusedError{Code: ProgramRunRefusedSkillPlace, Place: enclave, Message: "the enclave is a skill's own"}
		}
	}
	return nil
}

// The name a skill's import is opened and talked to by, "" for every other program.
func programImportName(program *Program) string {
	if refused, ok := programImportRunRefusal(program).(*ProgramRunRefusedError); ok {
		return refused.Import
	}
	return ""
}

// A skill's import on its program page: Run, Stop, Trust and Schedule are none of its acts, since it runs apart, never
// trusted, and its own page starts and stops it (§43.11, §43.16). A tagged sidecar has none of the rest either.
func programImportActions(tagged bool) []string {
	if tagged {
		return []string{}
	}
	return []string{"favorite", "export", "share"}
}
