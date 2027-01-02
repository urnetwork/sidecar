//go:build !ios_extension && !sidecar_http

// A question's run stays open on the device that ran it (DESIGN-COMPUTE §36.6), which alone holds the question's
// options and can go on with the answer. The person's other devices list the same thread, so an answer given on one of
// them is previewed and applied on the device that holds the run, over the person's own management link.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"
)

// One choice on a thread of an open run, as another of the person's devices sends it. With no digest it is a preview.
type HarnessRemoteThread struct {
	Run    Id            `json:"run"`
	Choice *ThreadChoice `json:"choice"`
	Digest string        `json:"digest,omitempty"`
}

// What a thread store knows of the person's other devices. A store that reaches none does not implement it.
type threadDevices interface {
	// This device.
	threadDevice() Id
	// Sends act to device for its open agent and returns that device's reading. An act is never sent twice.
	threadAct(ctx context.Context, device, agent Id, act *HarnessRemoteThread) (json.RawMessage, error)
}

// The other device whose open run a thread's Finish continues.
type threadOwner struct {
	devices threadDevices
	device  Id
	agent   Id
	run     Id
}

// The device that last held t's run: the one its source names, else the one that wrote version.
func threadHolder(version *ThreadVersion) Id {
	if device := version.Thread.Source.SidecarId; device != nil {
		return *device
	}
	return version.WriterSidecarId
}

// Whether t is work in a folder of one machine, which another of the person's devices may hold other work at.
func threadLocalWork(t *Thread) bool {
	return t.Kind == ThreadKindWork && threadFolderPath(t.Where.Repository)
}

// Whether name is a folder's full path on the system it was written on, which may be another than this one: a thread
// reaches a Windows computer from a Mac or a container, and the other way.
func threadFolderPath(name string) bool {
	return path.IsAbs(name) || strings.HasPrefix(name, `\\`) || 2 < len(name) && name[1] == ':' && (name[2] == '\\' || name[2] == '/')
}

// Whether version's work is in a folder of another device than device. What stands at that path here says nothing of it.
func threadElsewhere(version *ThreadVersion, device Id) bool {
	holder := threadHolder(version)
	return device != (Id{}) && holder != (Id{}) && holder != device && threadLocalWork(version.Thread)
}

// The device whose folders store reads, zero where the store knows none.
func threadDeviceOf(store HarnessThreads) Id {
	if reader, ok := store.(interface{ threadDevice() Id }); ok {
		return reader.threadDevice()
	}
	return Id{}
}

// The other device that holds version's run, nil where the run is this device's or no other can be reached.
func (self *Harness) threadOwner(version *ThreadVersion) *threadOwner {
	source := &version.Thread.Source
	if source.Kind != ThreadSourceRun || source.AgentId == nil || source.RunId == nil {
		return nil
	}
	devices, ok := self.threads.store.(threadDevices)
	if !ok {
		return nil
	}
	if _, open := self.Agent(*source.AgentId); open {
		return nil
	}
	device := threadHolder(version)
	if device == (Id{}) || device == devices.threadDevice() {
		return nil
	}
	return &threadOwner{devices: devices, device: device, agent: *source.AgentId, run: *source.RunId}
}

// Whether what decides t is held by the device of its run: the question's options and the run they continue, or the
// action that waits. Work is decided where its folder is, and a problem's report anywhere.
func threadOwnerDecides(t *Thread) bool {
	switch t.What {
	case ThreadWhatAsked, ThreadWhatProse, ThreadWhatAsk, ThreadWhatLaterList, ThreadWhatJobResult, ThreadWhatParkedCall:
		return true
	}
	return false
}

// The owner's own preview, whose digest only the owner can check; nil where that device doesn't answer.
func (self *threadOwner) preview(ctx context.Context, choice *ThreadChoice) (*ThreadPreview, error) {
	raw, err := self.devices.threadAct(ctx, self.device, self.agent, &HarnessRemoteThread{Run: self.run, Choice: choice})
	if err != nil {
		return nil, ctx.Err()
	}
	preview := &ThreadPreview{}
	if json.Unmarshal(raw, preview) != nil || preview.Title == "" {
		return nil, ErrThreadReviewChanged
	}
	return preview, nil
}

// Applies on the owner the choice whose whole answer the person was shown.
func (self *threadOwner) apply(ctx context.Context, choice *ThreadChoice, digest string) error {
	if _, err := self.devices.threadAct(ctx, self.device, self.agent, &HarnessRemoteThread{Run: self.run, Choice: choice, Digest: digest}); err != nil {
		return errors.Join(ErrThreadReviewChanged, err)
	}
	return nil
}
