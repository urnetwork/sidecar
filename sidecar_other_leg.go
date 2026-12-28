//go:build (!js || !wasm || !sidecar_page) && !sidecar_http && !ios_extension

// Generic JavaScript builds cannot act as the enrolled member Worker.
package sidecar

// Other platforms retain their own bindings.
const sidecarEnrolledPageLeg = false
