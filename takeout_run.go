//go:build !sidecar_http && !ios_extension

package sidecar

// See takeout.go. Safe for concurrent use.
type Takeout struct {
	sidecar   *Sidecar
	callbacks *CallbackList[func()]
}

func newTakeout(sidecar *Sidecar) *Takeout {
	return &Takeout{sidecar: sidecar, callbacks: NewCallbackList[func()]()}
}
