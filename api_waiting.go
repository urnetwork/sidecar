// GET /sidecar/waiting: the devices this sidecar's own member set up in the network that wait to be let in, for `ur
// devices` on a computer that is the person's only other device. api's word authorizes nothing: OpenDeviceAdmission
// reads the device's own binding, and a person compares its safety number.

package sidecar

import (
	"context"
	"fmt"
	"time"
	"unicode/utf8"
)

// The route as errors name it.
const sidecarWaitingRoute = "GET /sidecar/waiting"

// The most devices an answer lists, and the most bytes of one's name.
const (
	sidecarWaitingMaxCount         = 100
	sidecarWaitingMaxNameByteCount = 1024
)

// A device that waits to be let in, as api lists it.
type SidecarWaitingDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// What the device says it is called, which proves nothing. Empty where it says none.
	DeviceName string `json:"device_name,omitempty"`
	// when it was set up
	CreateTime time.Time `json:"create_time"`
}

// GET /sidecar/waiting's body.
type sidecarWaitingReply struct {
	Devices []*SidecarWaitingDevice `json:"devices"`
}

// GET /sidecar/waiting: the token's own member's waiting devices, newest first. An answer with no list, with one past
// the route's bounds, with no id or twice the same is not the route's.
func (self *SidecarApi) Waiting(ctx context.Context) ([]*SidecarWaitingDevice, error) {
	answer := &sidecarWaitingReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarWaitingRoute,
		operation: "waiting",
		method:    "GET",
		url:       self.settings.ApiUrl + "/sidecar/waiting",
		bearer:    true,
	}, nil, answer)
	if err != nil {
		return nil, err
	}
	invalid := fmt.Errorf("sidecar api %s: %w", sidecarWaitingRoute, ErrSidecarApiReply)
	if answer.Devices == nil || sidecarWaitingMaxCount < len(answer.Devices) {
		return nil, invalid
	}
	seen := map[Id]bool{}
	for _, device := range answer.Devices {
		if device == nil || device.SidecarId == (Id{}) || seen[device.SidecarId] ||
			sidecarWaitingMaxNameByteCount < len(device.DeviceName) || !utf8.ValidString(device.DeviceName) {
			return nil, invalid
		}
		seen[device.SidecarId] = true
	}
	return answer.Devices, nil
}
