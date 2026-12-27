//go:build sidecar_http

package sidecar

// What our servers do with the files of a network whose plan ended (owner decision 1504): they stay readable for 90 days,
// 30 where the person ended the plan themselves, and then our copy is deleted. A plan or credit that pays again, or a move
// home, ends it before that day. The network's log and settings are no part of what is deleted.

import "time"

// QuotaPlanEnd.State's values.
const (
	// The files are deleted at DeleteTime.
	QuotaPlanEndStateKept = "kept"
	// A move home is under way, and nothing is deleted while it goes on.
	QuotaPlanEndStateMoving = "moving"
	// The day isn't fixed: no notice could be sent to anyone who may act on it, or someone holds the deletion back.
	QuotaPlanEndStateHeld = "held"
	// Our copy is deleted, or being deleted.
	QuotaPlanEndStateDeleted = "deleted"
)

// GET /sidecar/limits alone says it, to the network's own devices.
type QuotaPlanEnd struct {
	// One of QuotaPlanEndState's values; a value that a device does not know reads as held.
	State string `json:"state"`
	// When the last plan that kept the files ended.
	EndTime time.Time `json:"end_time"`
	// When our copy is deleted, nil while State is not kept.
	DeleteTime *time.Time `json:"delete_time,omitempty"`
	// Whether the person ended the plan, which has 30 days; else a payment failed or the plan ran out, which has 90.
	Chosen bool `json:"chosen"`
	// What of the network's files our servers hold.
	ByteCount int64 `json:"byte_count,omitempty"`
}
