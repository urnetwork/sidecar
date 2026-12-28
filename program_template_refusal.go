//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"cmp"
	"errors"
)

// Why a repository gets no plan of a template, where a person can do something about it. An app has a sentence for each,
// and `ur` shows the core's own.
const (
	// None of the person's connections reads it.
	ProgramTemplateRefusedConnect = "connect"
	// Two do: Name and Other.
	ProgramTemplateRefusedTwoConnections = "two_connections"
	// The connection Name lets only some models read what it answers.
	ProgramTemplateRefusedModels = "models"
	// The connection Name may not write to it, or can't read its files.
	ProgramTemplateRefusedWrite = "write"
	ProgramTemplateRefusedRead  = "read"
	// Its host takes no draft pull request from here.
	ProgramTemplateRefusedHost = "host"
	// Its host calls it Name now.
	ProgramTemplateRefusedRenamed = "renamed"
	// The agents' enclave Name may not write to it.
	ProgramTemplateRefusedEnclave = "enclave"
	// It has no file, or no main branch.
	ProgramTemplateRefusedEmpty = "empty"
	// It is larger than a template reads.
	ProgramTemplateRefusedLarge = "large"
	// What was typed names none.
	ProgramTemplateRefusedName = "name"
	// A browser reads none on a git host.
	ProgramTemplateRefusedBrowser = "browser"
)

// A repository that a template can't be planned for. It crosses the daemon as it is (DaemonRpcErrorData).
type ProgramTemplateRefusedError struct {
	// A ProgramTemplateRefused* value.
	Code string `json:"code"`
	// Of the connection, the enclave or the repository that the code speaks of. A person or a host wrote it.
	Name  string `json:"name,omitempty"`
	Other string `json:"other,omitempty"`
	// The id of the member's own repository on evs where the way out is its access, else "".
	Repository string `json:"repository,omitempty"`
	// The core's own sentence.
	Message string `json:"message,omitempty"`
}

// The core's own sentence, or the code.
func (self *ProgramTemplateRefusedError) Error() string {
	return cmp.Or(self.Message, self.Code)
}

// Every refusal of a repository is the unavailable provider's too.
func (self *ProgramTemplateRefusedError) Unwrap() error {
	return ErrProgramTemplateUnavailable
}

// The agents' enclave name may not write to one of the member's own repositories.
func templateEnclaveRefusal(name string, repoId Id) error {
	refusal := templateRepositoryRefusal(nil, ProgramTemplateRefusedEnclave, []string{name}, "%s can't write to this repository. Give it access as a writer first.", name)
	var refused *ProgramTemplateRefusedError
	if errors.As(refusal, &refused) {
		refused.Repository = repoId.String()
	}
	return refusal
}

// templateRefusal with its code for the apps, and the names that its sentence has.
func templateRepositoryRefusal(cause error, code string, names []string, format string, args ...any) error {
	refusal := templateRefusal(cause, format, args...)
	refused := &ProgramTemplateRefusedError{Code: code, Message: refusal.Error()}
	if 0 < len(names) {
		refused.Name = names[0]
	}
	if 1 < len(names) {
		refused.Other = names[1]
	}
	var held *programTemplateRefusal
	if errors.As(refusal, &held) {
		held.refused = refused
	}
	return refusal
}
