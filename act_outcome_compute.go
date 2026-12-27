//go:build !ios_extension && !sidecar_http

package sidecar

// What this leg's acts say when they may have been done (actOutcomeUnknown).
func init() {
	actOutcomeUnknownErrs = append(actOutcomeUnknownErrs,
		ErrBridgeFileUncertain, ErrMailSendUncertain, ErrMailConfigUncertain, ErrEvsGitOutcomePending,
		errHarnessEvsUncertain, errServiceEffectUncertain, errCalendarDispatchUncertain, errFileSaveUnconfirmed)
}
