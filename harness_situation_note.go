//go:build !ios_extension && !sidecar_http && !js

// Captures the native fields ready for the trusted situation note (DESIGN-COMPUTE §33.8). The future
// prompt caller must supply the selected model's exact token counter before it can use rendered text.

package sidecar

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	harnessSituationNoteMaxTokens = 400
	harnessSituationNoteMaxBytes  = 400
)

// A copy scoped to one live native run and agent. Only values eligible for the trusted note are held.
type harnessSituationSnapshot struct {
	agentId              Id
	runId                Id
	at                   time.Time
	profile              HarnessProfile
	deviceLabel          string
	work                 *harnessSituationWork
	waitingQuestionCount int
	worktreeLines        []string
}

// Counts from the current committed Work plan. Reported items include named lists and unitless batches.
type harnessSituationWork struct {
	openStepCount int
	openItemCount int64
}

// Reads one agent's current situation. The optional label comes from the native network's cached verified config.
func (self *Harness) situationSnapshot(ctx context.Context, agentId Id, runId Id) *harnessSituationSnapshot {
	if ctx.Err() != nil || agentId == (Id{}) || runId == (Id{}) {
		return nil
	}
	agent, err := self.workAgent(agentId, runId)
	if err != nil || agent.profile != HarnessProfileLocal {
		return nil
	}
	at := self.clock.Now()
	if at.IsZero() {
		return nil
	}

	snapshot := &harnessSituationSnapshot{
		agentId: agentId,
		runId:   runId,
		at:      at,
		profile: agent.profile,
		work:    agent.run.situationWork(),
	}
	if network, ok := self.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil {
		snapshot.deviceLabel = network.sidecar.situationDeviceLabel(at)
	}
	if self.questions != nil {
		// One live Ask card can hold several individual questions.
		if pending := self.PendingQuestions(agentId, runId); len(pending) == 1 {
			snapshot.waitingQuestionCount = len(pending[0].Questions)
		}
	}
	current, err := self.workAgent(agentId, runId)
	if err != nil || current != agent || ctx.Err() != nil {
		return nil
	}
	return snapshot
}

// Resolves just the current identity's label and drops it if the identity or verified config changes.
func (self *Sidecar) situationDeviceLabel(at time.Time) string {
	identity := self.Identity()
	if identity == nil || identity.SidecarId == (Id{}) || identity.NetworkId == (Id{}) {
		return ""
	}
	state, head, ok := self.computeConfigHead()
	if !ok || state.NetworkId() != identity.NetworkId {
		return ""
	}
	if _, ok := state.standingSidecar(identity.SidecarId, at.UnixMilli()); !ok {
		return ""
	}
	table, err := head.Names()
	if err != nil {
		return ""
	}
	sidecarIds := state.SidecarIds()
	rows := make([]*bridge.SidecarRow, 0, len(sidecarIds))
	for _, sidecarId := range sidecarIds {
		rows = append(rows, state.SidecarRow(sidecarId))
	}
	labels, err := ConfigNames(table, rows, state.TeamScopeLabels())
	if err != nil {
		return ""
	}

	currentState, currentHead, ok := self.computeConfigHead()
	if !ok || currentState != state || currentHead != head {
		return ""
	}
	current := self.Identity()
	if current == nil || current.SidecarId != identity.SidecarId || current.NetworkId != identity.NetworkId ||
		current.ClientId != identity.ClientId || current.Generation != identity.Generation {
		return ""
	}
	return labels[identity.SidecarId]
}

// Copies reported open counts from the current committed plan under the Work lock.
func (self *HarnessRun) situationWork() *harnessSituationWork {
	work := &self.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	if work.revision == 0 || work.current == nil {
		return nil
	}
	snapshot := &harnessSituationWork{}
	for _, current := range work.current.steps {
		state := current.step.State
		if state.finished() {
			continue
		}
		if state != AgentWorkTodo && state != AgentWorkDoing && state != AgentWorkBlocked {
			return nil
		}
		snapshot.openStepCount += 1

		var openItemCount int64
		if current.items != nil {
			items := current.items.summaryWithLock(0)
			finished := items.Counts.Done + items.Counts.Failed + items.Counts.Skipped
			if finished < 0 || items.Known < finished {
				return nil
			}
			openItemCount = int64(items.Total - finished)
		} else if count := current.step.Count; count != nil && count.Unit == "" {
			if count.Done < 0 || count.Total < count.Done {
				return nil
			}
			openItemCount = count.Total - count.Done
		}
		if math.MaxInt64-openItemCount < snapshot.openItemCount {
			return nil
		}
		snapshot.openItemCount += openItemCount
	}
	return snapshot
}

// Renders only for the captured run and agent. The byte cap bounds the formatter independently of the
// model. The selected model's local counter must count the whole text. Zero or an error withholds it.
func (self *harnessSituationSnapshot) render(agentId Id, runId Id, countTokens func(string) (int64, error)) string {
	if self == nil || agentId == (Id{}) || runId == (Id{}) || agentId != self.agentId || runId != self.runId ||
		self.profile != HarnessProfileLocal || self.at.IsZero() || countTokens == nil {
		return ""
	}
	at, err := self.at.Truncate(time.Second).MarshalText()
	if err != nil {
		return ""
	}
	lines := []string{"Situation", "Local time " + string(at), "Profile " + string(self.profile)}
	if label := self.deviceLabel; 0 < len(label) && len(label) <= 63 && isDnsLowerBytes(label, "-") &&
		label[0] != '-' && label[len(label)-1] != '-' {
		lines = append(lines, "Device "+label)
	}
	if work := self.work; work != nil && 0 <= work.openStepCount && 0 <= work.openItemCount {
		lines = append(lines, fmt.Sprintf("Open steps %d\nOpen reported items %d", work.openStepCount, work.openItemCount))
	}
	if count := self.waitingQuestionCount; 0 < count {
		lines = append(lines, fmt.Sprintf("Waiting questions %d", count))
	}
	note := strings.Join(lines, "\n")
	if harnessSituationNoteMaxBytes < len(note) {
		return ""
	}
	for _, line := range self.worktreeLines {
		if len(note)+1+len(line) <= harnessSituationNoteMaxBytes {
			note += "\n" + line
		}
	}
	if count, err := countTokens(note); err != nil || count <= 0 || harnessSituationNoteMaxTokens < count {
		return ""
	}
	return note
}
