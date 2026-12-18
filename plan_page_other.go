//go:build (!js || !wasm || !sidecar_page) && !ios_extension && !sidecar_http

// Neither an ordinary client nor a generic JavaScript build is the Worker.
package sidecar

// No page eligibility on this leg.
const planPageLeg = false
