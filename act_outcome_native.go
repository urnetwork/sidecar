//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What this leg's acts say when they may have been done (actOutcomeUnknown).
func init() {
	actOutcomeUnknownErrs = append(actOutcomeUnknownErrs, ErrMailUnsubscribeUncertain, ErrNetworkDisclosureUnconfirmed)
}
