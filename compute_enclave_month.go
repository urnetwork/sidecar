//go:build !ios_extension && !sidecar_http

// Choosing the default precedes signing. Every verifier checks the
// signed 30-day quote in approval_compute_kinds.go.
package sidecar

// A person can override either default. A keeper or indexer would
// otherwise reserve its month. A task would pay as it goes.
func ComputeEnclaveReserveOn(choice *bool, indexer bool, keeper bool) bool {
	if choice != nil {
		return *choice
	}
	return indexer || keeper
}
