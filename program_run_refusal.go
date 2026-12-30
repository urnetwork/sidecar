//go:build !ios_extension

// Why a run of a program did not start (DESIGN-COMPUTE §29.4, §29.9, §29.12): a code with what it names, so that every
// surface says it in a sentence of its own and leads to the way out. The message is for a log or a terminal's detail, and
// no surface has to read it. It crosses ur daemon whole (DaemonRpcErrorData.ProgramRun). In every build but the
// iOS extension's, which has no daemon's client, since that client is in builds that run no program.

package sidecar

import (
	"fmt"
)

// The refusal codes of a place, beside those of program_run.go.
const (
	// The program is a skill's import, which runs in an enclave of its own and is talked to there (§43.11): Import names
	// it. It has no ordinary run, on no device and in no other enclave.
	ProgramRunRefusedImport = "import_apart"
	// The named enclave is none of the person's, is stopped or can't be reached from here: nothing started.
	ProgramRunRefusedPlace = "place_unreachable"
	// The person's rules for who may read their work are off for the enclave's tier: nothing started.
	ProgramRunRefusedTier = "place_tier_off"
	// The named enclave is a skill's own (§43.8): no other program runs beside the skill, so nothing started.
	ProgramRunRefusedSkillPlace = "place_of_skill"
	// The enclave refused the entry or its answer was lost. The entry's key is spent there, so nothing starts a second
	// time by itself, and only the program's runs say whether one started.
	ProgramRunRefusedUnsure = "place_unsure"
	// The program changed between the read of it and the start.
	ProgramRunRefusedChanged = "program_changed"
)

// A run refused before any agent started, but for ProgramRunRefusedUnsure: the agent of the manifest, or the input, it
// names, its code and why.
type ProgramRunRefusedError struct {
	// The manifest's agent the refusal names, "" for none.
	Agent string `json:"agent,omitempty"`
	// The input the refusal names, "" for none.
	Input string `json:"input,omitempty"`
	// The model that Agent runs on, where the refusal is of one.
	Model string `json:"model,omitempty"`
	// The enclave the run was for, by the person's own name for it, "" for a run on this device.
	Place string `json:"place,omitempty"`
	// import_apart's: the name the import is opened and talked to by.
	Import  string `json:"import,omitempty"`
	Code    string `json:"code"`
	Message string `json:"message"`
	// disclosure_required's disclosure and version.
	DisclosureId      string `json:"disclosure_id,omitempty"`
	DisclosureVersion uint32 `json:"disclosure_version,omitempty"`
	// The refusal under it, where one is: the router's *InferError, the tool set's error. It stays on this side of a
	// daemon's answer.
	Err error `json:"-"`
}

// The code, what it names and why.
func (self *ProgramRunRefusedError) Error() string {
	switch {
	case self.Agent != "":
		return fmt.Sprintf("%s: agent %s: %s", self.Code, self.Agent, self.Message)
	case self.Input != "":
		return fmt.Sprintf("%s: input %s: %s", self.Code, self.Input, self.Message)
	}
	return fmt.Sprintf("%s: %s", self.Code, self.Message)
}

// The refusal under it.
func (self *ProgramRunRefusedError) Unwrap() error {
	return self.Err
}
