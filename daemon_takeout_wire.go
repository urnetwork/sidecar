//go:build !ios_extension && !sidecar_http && !js

// The wire of a takeout over the daemon (daemon_takeout.go), for `ur takeout` and for the page of a desktop app whose own
// process doesn't run the services.

package sidecar

// The methods, all of them the person's alone. Each answers DaemonTakeoutReply.
const (
	// Takes no confirmation: DaemonTakeoutParams.
	DaemonMethodTakeoutStatus = "takeout.status"
	// Takes none either. Counts, and answers at once: DaemonTakeoutParams.
	DaemonMethodTakeoutMeasure = "takeout.measure"
	// Confirm, from the person's app or terminal alone, all below: DaemonTakeoutPlaceParams. The room of a directory.
	DaemonMethodTakeoutRoom = "takeout.room"
	// DaemonTakeoutStartParams. The computer asks for the person's unlock before the answer.
	DaemonMethodTakeoutStart = "takeout.start"
	DaemonMethodTakeoutGoOn  = "takeout.go_on"
	// DaemonTakeoutParams.
	DaemonMethodTakeoutCancel       = "takeout.cancel"
	DaemonMethodTakeoutClearStopped = "takeout.clear_stopped"
	DaemonMethodTakeoutClearDone    = "takeout.clear_done"
)

// What the methods of a takeout take that need only the network, "" for the only one.
type DaemonTakeoutParams struct {
	Network string `json:"network,omitempty"`
}

// The place that a takeout is asked to write to.
type DaemonTakeoutPlaceParams struct {
	Network string `json:"network,omitempty"`
	// An absolute directory. The copy gets a folder of its own in it.
	Dir    string `json:"dir"`
	Logins bool   `json:"logins,omitempty"`
}

// start's params, and go_on's, whose dir is "" for the stopped copy's own place and whose logins count for nothing.
type DaemonTakeoutStartParams struct {
	Network string `json:"network,omitempty"`
	Dir     string `json:"dir,omitempty"`
	Logins  bool   `json:"logins,omitempty"`
	// What the person typed, where the standing asks for a word.
	Word string `json:"word,omitempty"`
}

// Where the takeout stands after a method, and why the method did nothing.
type DaemonTakeoutReply struct {
	// Its copy has no PlaceId here: go_on finds the place, and PlaceName is the whole path. Nil where the store is locked.
	Takeout *TakeoutStanding `json:"takeout"`
	// room's alone
	Room *TakeoutRoom `json:"room,omitempty"`
	// Why the act was refused, "" for one that was done.
	Refusal TakeoutProblem `json:"refusal,omitempty"`
	// With the refusal unlock: why the computer didn't unlock.
	UnlockReason PersonUnlockReason `json:"unlock_reason,omitempty"`
}
