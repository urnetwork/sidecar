// Code generated from support/registry/plans.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionPlans = 2

// The plans component.
const SupportLogComponentPlans SupportLogComponent = 38

const (
	// plans.definitions_read, info: count
	SupportLogCodePlansDefinitionsRead SupportLogCode = 38000
	// plans.definitions_refused, degraded: plan_definitions_refusal
	SupportLogCodePlansDefinitionsRefused SupportLogCode = 38001
	// plans.disclosure_required, info: plan, plan_acknowledged_before
	SupportLogCodePlansDisclosureRequired SupportLogCode = 38010
	// plans.disclosure_in_grace, info: plan
	SupportLogCodePlansDisclosureInGrace SupportLogCode = 38011
	// plans.disclosure_refused, degraded: plan, plan_disclosure_refusal
	SupportLogCodePlansDisclosureRefused SupportLogCode = 38012
	// plans.signed_in, info: plan
	SupportLogCodePlansSignedIn SupportLogCode = 38020
	// plans.sign_in_refused, degraded: plan
	SupportLogCodePlansSignInRefused SupportLogCode = 38021
	// plans.disconnected, info: plan
	SupportLogCodePlansDisconnected SupportLogCode = 38022
	// plans.revoke_failed, degraded: plan
	SupportLogCodePlansRevokeFailed SupportLogCode = 38023
)

// The registry's enum plan.
type SupportLogPlan uint32

const (
	SupportLogPlanChatgpt SupportLogPlan = 38200
	SupportLogPlanGrok    SupportLogPlan = 38201
	SupportLogPlanOther   SupportLogPlan = 38202
)

// The registry's enum plan_definitions_refusal.
type SupportLogPlanDefinitionsRefusal uint32

const (
	SupportLogPlanDefinitionsRefusalTooLong     SupportLogPlanDefinitionsRefusal = 38300
	SupportLogPlanDefinitionsRefusalNotStrict   SupportLogPlanDefinitionsRefusal = 38301
	SupportLogPlanDefinitionsRefusalNotDecoded  SupportLogPlanDefinitionsRefusal = 38302
	SupportLogPlanDefinitionsRefusalDefinition  SupportLogPlanDefinitionsRefusal = 38303
	SupportLogPlanDefinitionsRefusalHosts       SupportLogPlanDefinitionsRefusal = 38304
	SupportLogPlanDefinitionsRefusalApi         SupportLogPlanDefinitionsRefusal = 38305
	SupportLogPlanDefinitionsRefusalRenewal     SupportLogPlanDefinitionsRefusal = 38306
	SupportLogPlanDefinitionsRefusalSignIn      SupportLogPlanDefinitionsRefusal = 38307
	SupportLogPlanDefinitionsRefusalUnknownPlan SupportLogPlanDefinitionsRefusal = 38308
	SupportLogPlanDefinitionsRefusalScopes      SupportLogPlanDefinitionsRefusal = 38309
	SupportLogPlanDefinitionsRefusalErrorCodes  SupportLogPlanDefinitionsRefusal = 38310
	SupportLogPlanDefinitionsRefusalIdRepeated  SupportLogPlanDefinitionsRefusal = 38311
)

// The registry's enum plan_disclosure_refusal.
type SupportLogPlanDisclosureRefusal uint32

const (
	SupportLogPlanDisclosureRefusalIdInvalid         SupportLogPlanDisclosureRefusal = 38400
	SupportLogPlanDisclosureRefusalPolicyUnavailable SupportLogPlanDisclosureRefusal = 38401
	SupportLogPlanDisclosureRefusalNotCarried        SupportLogPlanDisclosureRefusal = 38402
	SupportLogPlanDisclosureRefusalRefused           SupportLogPlanDisclosureRefusal = 38403
	SupportLogPlanDisclosureRefusalAsksNothing       SupportLogPlanDisclosureRefusal = 38404
	SupportLogPlanDisclosureRefusalAcksUnreadable    SupportLogPlanDisclosureRefusal = 38405
	SupportLogPlanDisclosureRefusalNotPersonal       SupportLogPlanDisclosureRefusal = 38406
)

const (
	supportLogFieldNumberPlan                   SupportLogFieldNumber = 38100
	supportLogFieldNumberPlanDefinitionsRefusal SupportLogFieldNumber = 38101
	supportLogFieldNumberPlanDisclosureRefusal  SupportLogFieldNumber = 38102
	supportLogFieldNumberPlanAcknowledgedBefore SupportLogFieldNumber = 38103
)

// plan: one of plan's values.
func SupportLogFieldPlan(value SupportLogPlan) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberPlan, uint32(value))
}

// plan_definitions_refusal: one of plan_definitions_refusal's values.
func SupportLogFieldPlanDefinitionsRefusal(value SupportLogPlanDefinitionsRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberPlanDefinitionsRefusal, uint32(value))
}

// plan_disclosure_refusal: one of plan_disclosure_refusal's values.
func SupportLogFieldPlanDisclosureRefusal(value SupportLogPlanDisclosureRefusal) SupportLogField {
	return supportLogEnumField(supportLogFieldNumberPlanDisclosureRefusal, uint32(value))
}

// plan_acknowledged_before: true or false.
func SupportLogFieldPlanAcknowledgedBefore(value bool) SupportLogField {
	return supportLogBooleanField(supportLogFieldNumberPlanAcknowledgedBefore, value)
}

var supportLogRegistryPartPlans = supportLogRegistryPart{
	enums: map[string]map[uint64]string{
		"plan":                     {38200: "chatgpt", 38201: "grok", 38202: "other"},
		"plan_definitions_refusal": {38300: "too_long", 38301: "not_strict", 38302: "not_decoded", 38303: "definition", 38304: "hosts", 38305: "api", 38306: "renewal", 38307: "sign_in", 38308: "unknown_plan", 38309: "scopes", 38310: "error_codes", 38311: "id_repeated"},
		"plan_disclosure_refusal":  {38400: "id_invalid", 38401: "policy_unavailable", 38402: "not_carried", 38403: "refused", 38404: "asks_nothing", 38405: "acks_unreadable", 38406: "not_personal"},
	},
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberPlan:                   {name: "plan", fieldType: supportLogFieldTypeEnum, enum: "plan"},
		supportLogFieldNumberPlanDefinitionsRefusal: {name: "plan_definitions_refusal", fieldType: supportLogFieldTypeEnum, enum: "plan_definitions_refusal"},
		supportLogFieldNumberPlanDisclosureRefusal:  {name: "plan_disclosure_refusal", fieldType: supportLogFieldTypeEnum, enum: "plan_disclosure_refusal"},
		supportLogFieldNumberPlanAcknowledgedBefore: {name: "plan_acknowledged_before", fieldType: supportLogFieldTypeBoolean},
	},
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodePlansDefinitionsRead:    {component: SupportLogComponentPlans, name: "definitions_read", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberCount}},
		SupportLogCodePlansDefinitionsRefused: {component: SupportLogComponentPlans, name: "definitions_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPlanDefinitionsRefusal}},
		SupportLogCodePlansDisclosureRequired: {component: SupportLogComponentPlans, name: "disclosure_required", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan, supportLogFieldNumberPlanAcknowledgedBefore}},
		SupportLogCodePlansDisclosureInGrace:  {component: SupportLogComponentPlans, name: "disclosure_in_grace", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan}},
		SupportLogCodePlansDisclosureRefused:  {component: SupportLogComponentPlans, name: "disclosure_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan, supportLogFieldNumberPlanDisclosureRefusal}},
		SupportLogCodePlansSignedIn:           {component: SupportLogComponentPlans, name: "signed_in", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan}},
		SupportLogCodePlansSignInRefused:      {component: SupportLogComponentPlans, name: "sign_in_refused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan}},
		SupportLogCodePlansDisconnected:       {component: SupportLogComponentPlans, name: "disconnected", severity: SupportLogSeverityInfo, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan}},
		SupportLogCodePlansRevokeFailed:       {component: SupportLogComponentPlans, name: "revoke_failed", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{supportLogFieldNumberPlan}},
	},
}
