//go:build sidecar_http && !ios_extension

// The queue of a store that left its device (evs_queue_leave.go) on the page Worker's leg, which joins and leaves no store:
// nothing there is on its way onto an island.

package sidecar

const evsQueueLeftName = "left"

// The note of a store left, which this leg writes none of.
type evsQueueLeft struct{}

// Counts nothing: no change of this leg is on its way.
func (self *evsQueue) countGoingWithLock(store SidecarStore, left *evsQueueLeft) error {
	return nil
}

// Nothing: no change of this leg was on its way.
func (self *evsQueue) goesNoMoreWithLock(queueId Id) {}
