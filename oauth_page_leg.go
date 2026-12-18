//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

// The full ur.io Worker is the sole candidate for page service access.
package sidecar

// The Worker also needs a live enrolled user.
const servicePageLeg = true
