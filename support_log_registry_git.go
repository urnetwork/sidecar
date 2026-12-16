// Code generated from support/registry/git.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionGit = 2

// The git component.
const SupportLogComponentGit SupportLogComponent = 29

const (
	// git.transfer_completed, info: git_operation
	SupportLogCodeGitTransferCompleted SupportLogCode = 29000
	// git.transfer_failed, degraded: git_operation, git_failure
	SupportLogCodeGitTransferFailed SupportLogCode = 29001
)

// The registry's enum git_failure.
type SupportLogGitFailure uint32

const (
	SupportLogGitFailureRejected SupportLogGitFailure = 29202
	SupportLogGitFailureOther    SupportLogGitFailure = 29203
)

// The registry's enum git_operation.
type SupportLogGitOperation uint32

const (
	SupportLogGitOperationFetch SupportLogGitOperation = 29200
	SupportLogGitOperationPush  SupportLogGitOperation = 29201
)

const (
	supportLogFieldNumberGitOperation SupportLogFieldNumber = 29100
	supportLogFieldNumberGitFailure   SupportLogFieldNumber = 29101
)

// git_operation: one of git_operation's values.
func SupportLogFieldGitOperation(value SupportLogGitOperation) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberGitOperation, uint32(value))
}

// git_failure: one of git_failure's values.
func SupportLogFieldGitFailure(value SupportLogGitFailure) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberGitFailure, uint32(value))
}

var supportLogRegistryPartGit = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"git_failure":   {29202: "rejected", 29203: "other"},
		"git_operation": {29200: "fetch", 29201: "push"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberGitOperation: {name: "git_operation", fieldType: supportLogFieldTypeEnum, enum: "git_operation"},
		supportLogFieldNumberGitFailure:   {name: "git_failure", fieldType: supportLogFieldTypeEnum, enum: "git_failure"},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeGitTransferCompleted: {component: SupportLogComponentGit, name: "transfer_completed", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberGitOperation}},
		SupportLogCodeGitTransferFailed:    {component: SupportLogComponentGit, name: "transfer_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberGitOperation, supportLogFieldNumberGitFailure}},
	},
}
