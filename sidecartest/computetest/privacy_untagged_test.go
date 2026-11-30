//go:build !sidecar_testhooks

package computetest

// The untagged leg plants no stand-in, so the admissions read the Env's tables, which T2 holds none of, and refuse 503
// before any store is written (broker_untagged.go).
const testPrivacyPlanted = false
