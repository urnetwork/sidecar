//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

// Only ur.io's full Worker can run the plans host.
package sidecar

// An active host and current enrollment are checked separately.
const planPageLeg = true
