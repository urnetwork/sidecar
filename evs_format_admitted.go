// What a client answers of §19.11's format2 gate, on every leg, since the write planner asks it on every leg
// (evs_plan.go). A leg that sets no source (evs_format_client.go) answers false, so it writes format 1.

package sidecar

// The network's rollout gate. An unknown result cannot establish that a repo has no format-2 history.
// MaxFormat limits this binary's capabilities independently of the network's rollout.
func (self *EvsClient) Format2Gate() (admitted bool, known bool) {
	self.stateLock.Lock()
	source := self.format2Source
	self.stateLock.Unlock()
	if source == nil {
		return false, false
	}
	return source()
}

// Whether this client can write format 2 on its network. Format-1 and unknown-gate writers stay at format 1.
func (self *EvsClient) Format2Admitted() bool {
	if self.settings != nil && self.settings.MaxFormat < 2 {
		return false
	}
	admitted, known := self.Format2Gate()
	return known && admitted
}
