// Code generated from support/registry/compute.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

const supportLogRegistryVersionCompute = 2

// The compute component.
const SupportLogComponentCompute SupportLogComponent = 36

const (
	// compute.payment_paused, degraded: no fields
	SupportLogCodeComputePaymentPaused SupportLogCode = 36000
)

var supportLogRegistryPartCompute = supportLogRegistryPart{
	codes: map[SupportLogCode]*supportLogCodeRow{
		SupportLogCodeComputePaymentPaused: {component: SupportLogComponentCompute, name: "payment_paused", severity: SupportLogSeverityDegraded, fields: []SupportLogFieldNumber{}},
	},
}
