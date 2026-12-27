//go:build !ios_extension && !sidecar_http

// Intent and work paths accompany a launch as the parent's account of
// the task, with exactly the same trust as its instructions (§34.8).

package sidecar

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Parts a launched child's instructions from the launch's own context in its first prompt, which a program's export
// leaves out (program_launched.go).
const harnessLaunchContextHeading = "\n\nLaunch context\n"

// Only the intent, declared paths and sibling names cross the launch boundary.
type harnessLaunchContext struct {
	Intent   *agentWorkIntent `json:"intent,omitempty"`
	Paths    []string         `json:"paths,omitempty"`
	Siblings []string         `json:"siblings,omitempty"`
}

// Resolve the child's declared intent or inherit a detached copy of the parent's.
func (self *harnessAgent) launchContext(spec *HarnessLaunchSpec) (*harnessLaunchContext, error) {
	settings := self.harness.workSettings()
	info := &harnessLaunchContext{}
	if len(spec.Intent) != 0 {
		var declaration agentWorkIntentArgs
		if jsonv2.Unmarshal(spec.Intent, &declaration, jsonv2.RejectUnknownMembers(true)) != nil || !declaration.present() {
			return nil, fmt.Errorf("%w: invalid launch intent", ErrHarnessSpecInvalid)
		}
		intent, err := declaration.decode("launch", settings)
		if err != nil {
			return nil, err
		}
		info.Intent = intent
	} else {
		work := &self.run.work
		work.stateLock.Lock()
		if work.current != nil {
			info.Intent = work.current.intent.clone()
		}
		work.stateLock.Unlock()
	}
	if settings.StepItemCount < len(spec.Paths) {
		return nil, fmt.Errorf("%w: too many launch paths", ErrHarnessSpecInvalid)
	}
	for _, name := range spec.Paths {
		if err := checkAgentWorkText(name, "a launch path", settings.ToolArgumentByteCount, true); err != nil {
			return nil, err
		}
		info.Paths = append(info.Paths, path.Clean(strings.ReplaceAll(name, "\\", "/")))
	}
	return info, nil
}

// Match a common file, directory ancestor or immediate module.
func harnessPathsOverlap(a, b []string) bool {
	for _, left := range a {
		for _, right := range b {
			if left == right || left == "." || right == "." || strings.HasPrefix(left, right+"/") || strings.HasPrefix(right, left+"/") ||
				path.Dir(left) != "." && path.Dir(left) == path.Dir(right) {
				return true
			}
		}
	}
	return false
}

// Snapshot sibling identities before calling another agent. Notifications
// name the sibling only and do not disclose the other child's instructions.
func (self *harnessAgent) launchSiblings(child *harnessAgent) []*harnessAgent {
	if len(child.paths) == 0 {
		return nil
	}
	self.stateLock.Lock()
	ids := make([]Id, 0, len(self.childIds))
	for id := range self.childIds {
		if id != child.id {
			ids = append(ids, id)
		}
	}
	self.stateLock.Unlock()
	siblings := []*harnessAgent{}
	for _, id := range ids {
		sibling, found := self.harness.agentOf(id)
		if found && !sibling.isClosed() && harnessPathsOverlap(child.paths, sibling.paths) {
			siblings = append(siblings, sibling)
		}
	}
	slices.SortFunc(siblings, func(a, b *harnessAgent) int { return strings.Compare(a.name, b.name) })
	return siblings
}

// Deliver context once and let overlapping siblings coordinate directly.
func (self *harnessAgent) startChildPrompt(ctx context.Context, spec *HarnessLaunchSpec, child *harnessAgent, info *harnessLaunchContext, tainted bool) error {
	siblings := self.launchSiblings(child)
	for _, sibling := range siblings {
		info.Siblings = append(info.Siblings, sibling.name)
	}
	origin := HarnessRunOrigin(self.run.Id(), self.id, tainted).workOf(self)
	if spec.Instructions != "" {
		text := spec.Instructions
		if info.Intent != nil || 0 < len(info.Paths) {
			details, err := json.Marshal(info)
			if err != nil {
				return err
			}
			text += harnessLaunchContextHeading + string(details)
		}
		if err := child.PromptAs(ctx, origin, text, nil); err != nil {
			return err
		}
	}
	for _, sibling := range siblings {
		if err := sibling.SteerAs(ctx, origin, fmt.Sprintf("Sibling %q is working on an overlapping path. Coordinate changes with agent_send.", child.name)); err != nil {
			self.harness.log.Warningf("[harness]sibling notice was not delivered: %v", err)
		}
	}
	return nil
}
