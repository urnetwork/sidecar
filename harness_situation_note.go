//go:build !ios_extension && !sidecar_http && !js

// Captures the native fields eligible for the trusted situation note (DESIGN-COMPUTE §33.8).

package sidecar

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Copies the caller's tighter bounds (harness_settings.go). Raising a setting cannot relax the design's limits.
func (self *HarnessSituationSettings) limits() HarnessSituationSettings {
	limits := *DefaultHarnessSituationSettings()
	if self != nil {
		limits.TokenCount = min(limits.TokenCount, self.TokenCount)
		limits.ByteCount = min(limits.ByteCount, self.ByteCount)
		limits.ProgramByteCount = min(limits.ProgramByteCount, self.ProgramByteCount)
		limits.DeviceLabelByteCount = min(limits.DeviceLabelByteCount, self.DeviceLabelByteCount)
		limits.CommitCount = min(limits.CommitCount, self.CommitCount)
		limits.RepoCount = min(limits.RepoCount, self.RepoCount)
		limits.RepoByteCount = min(limits.RepoByteCount, self.RepoByteCount)
		limits.RepoFilesCount = min(limits.RepoFilesCount, self.RepoFilesCount)
		limits.RepoFilesNameCount = min(limits.RepoFilesNameCount, self.RepoFilesNameCount)
		limits.RepoFilesByteCount = min(limits.RepoFilesByteCount, self.RepoFilesByteCount)
		limits.RepoFilesTimeout = self.RepoFilesTimeout
	}
	return limits
}

// What the note says where nobody could answer a question. Models asked, and took the silence for a yes.
const harnessSituationNobody = "Nobody is there to answer questions now. What stays open goes in your last message."

// A copy scoped to one live native run and agent. Only values eligible for the trusted note are held.
type harnessSituationSnapshot struct {
	agentId              Id
	runId                Id
	at                   time.Time
	zone                 *TimeZone
	profile              HarnessProfile
	deviceLabel          string
	deviceScope          *harnessSituationDeviceScope
	work                 *harnessSituationWork
	waitingQuestionCount int
	// Whether somebody could answer a question now, as ask_person finds it.
	attended      bool
	worktreeLines []string
	// Where the person's files are, the fullest first, of which the first that the note has room for stands. nil but for a
	// model of this device.
	repoLines []string
	// A template's program, nil for any other agent.
	template *harnessTemplateTask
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
	if err != nil || agent.profile != HarnessProfileLocal && agent.template == nil {
		return nil
	}
	at := self.clock.Now()
	if at.IsZero() {
		return nil
	}

	snapshot := &harnessSituationSnapshot{
		agentId:   agentId,
		runId:     runId,
		at:        at,
		zone:      self.timeZone(),
		profile:   agent.profile,
		work:      agent.run.situationWork(),
		template:  agent.template,
		repoLines: agent.localRepoLines(ctx, self.settings.Situation),
		attended:  self.ui.Attached(runId),
	}
	if network, ok := self.network.(*harnessSidecarNetwork); ok && network != nil && network.sidecar != nil {
		snapshot.deviceLabel, snapshot.deviceScope = network.sidecar.situationDeviceLabel(at, self.clock)
	}
	if self.questions != nil {
		// One live Ask card can hold several individual questions.
		for _, pending := range self.PendingQuestions(agentId, runId) {
			snapshot.waitingQuestionCount += len(pending.Questions)
		}
	}
	current, err := self.workAgent(agentId, runId)
	if err != nil || current != agent || ctx.Err() != nil {
		return nil
	}
	return snapshot
}

// The installed authority, device generation and verified configuration that vouched for a device label.
type harnessSituationDeviceScope struct {
	sidecar          *Sidecar
	clock            Clock
	authority        *ConfigAuthority
	authorityChanges uint64
	identity         *SidecarIdentity
	state            *ConfigState
	head             *ConfigHead
}

// Resolves just the current identity's label and the evidence needed to check it again after counting.
func (self *Sidecar) situationDeviceLabel(at time.Time, clock Clock) (string, *harnessSituationDeviceScope) {
	identity := self.Identity()
	if identity == nil || identity.SidecarId == (Id{}) || identity.NetworkId == (Id{}) {
		return "", nil
	}
	authority, changes := func() (*ConfigAuthority, uint64) {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		return authority, self.authorities.changes
	}()
	if authority == nil || authority.client == nil {
		return "", nil
	}
	state, head, ok := self.computeConfigHead()
	if !ok || state.NetworkId() != identity.NetworkId {
		return "", nil
	}
	if _, ok := state.standingSidecar(identity.SidecarId, at.UnixMilli()); !ok {
		return "", nil
	}
	table, err := head.Names()
	if err != nil {
		return "", nil
	}
	sidecarIds := state.SidecarIds()
	rows := make([]*bridge.SidecarRow, 0, len(sidecarIds))
	for _, sidecarId := range sidecarIds {
		rows = append(rows, state.SidecarRow(sidecarId))
	}
	labels, err := ConfigNames(table, rows, state.TeamScopeLabels())
	if err != nil {
		return "", nil
	}
	scope := &harnessSituationDeviceScope{
		sidecar: self, clock: clock, authority: authority, authorityChanges: changes,
		identity: identity, state: state, head: head,
	}
	label := labels[identity.SidecarId]
	if label == "" || !scope.current() {
		return "", nil
	}
	return label, scope
}

// Checks the exact device, its standing and the installed authority after observing the cached head and fresh time.
func (self *harnessSituationDeviceScope) current() bool {
	if !self.authorityCurrent() {
		return false
	}
	client := self.authority.client
	localHead := client.localHead.Load()
	state, head, ok := self.sidecar.computeConfigHead()
	if !ok || state != self.state || head != self.head {
		return false
	}
	now := self.clock.Now()
	if now.IsZero() || client.Fork() != nil || client.State() != state || client.localHead.Load() != localHead {
		return false
	}
	current, held := self.sidecar.Identity(), self.identity
	_, standing := state.standingSidecar(held.SidecarId, now.UnixMilli())
	return current != nil && current.SidecarId == held.SidecarId && current.NetworkId == held.NetworkId &&
		current.ClientId == held.ClientId && current.Generation == held.Generation && standing && self.authorityCurrent()
}

// Checks the installation generation as well as the pointer, since an authority can be installed again.
func (self *harnessSituationDeviceScope) authorityCurrent() bool {
	authorities := &self.sidecar.authorities
	authorities.stateLock.Lock()
	defer authorities.stateLock.Unlock()
	return authorities.authority == self.authority && authorities.changes == self.authorityChanges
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

// The program and what its approved template says of it (§33.8, §41.9), "" for any other agent. Each is one line.
func (self *harnessTemplateTask) noteLines() string {
	if self == nil {
		return ""
	}
	lines := []string{}
	for _, part := range []struct{ name, text string }{
		{name: "Program", text: self.program}, {name: "Goal", text: self.goal}, {name: "Why", text: self.why}, {name: "Done", text: self.done},
	} {
		if text := HarnessSanitizeLine(part.text); text != "" {
			lines = append(lines, part.name+" "+text)
		}
	}
	return strings.Join(lines, "\n")
}

// Renders only for the captured run and agent. The counter sees the entire note, including the
// worktree lines that fit the byte limit. Zero or an error withholds the note.
func (self *harnessSituationSnapshot) render(agentId Id, runId Id, settings *HarnessSituationSettings, countTokens func(string) (int64, error)) string {
	limits := settings.limits()
	if self == nil || agentId == (Id{}) || runId == (Id{}) || agentId != self.agentId || runId != self.runId ||
		self.profile != HarnessProfileLocal && self.template == nil || self.at.IsZero() || countTokens == nil || limits.TokenCount <= 0 || limits.ByteCount <= 0 {
		return ""
	}
	at := self.at.Format(time.RFC3339)
	if self.zone != nil {
		at = self.zone.TimeText(self.at) + ", " + self.zone.Text()
	}
	lines := []string{"Situation", "Local time " + at}
	var deviceScope *harnessSituationDeviceScope
	if label := self.deviceLabel; 0 < len(label) && len(label) <= limits.DeviceLabelByteCount && isDnsLowerBytes(label, "-") &&
		label[0] != '-' && label[len(label)-1] != '-' {
		lines = append(lines, "Device "+label)
		deviceScope = self.deviceScope
	}
	if work := self.work; work != nil && 0 <= work.openStepCount && 0 <= work.openItemCount {
		lines = append(lines, fmt.Sprintf("Open steps %d\nOpen reported items %d", work.openStepCount, work.openItemCount))
	}
	if count := self.waitingQuestionCount; 0 < count {
		lines = append(lines, fmt.Sprintf("Waiting questions %d", count))
	}
	note := strings.Join(lines, "\n")
	if limits.ByteCount < len(note) {
		return ""
	}
	if program := self.template.noteLines(); 0 < len(program) && len(program) <= limits.ProgramByteCount {
		// the goal, its reasons and its done have a bound of their own, whole or not at all
		note += "\n" + program
		limits.ByteCount += 1 + len(program)
	}
	if !self.attended {
		// a fixed line, which takes no room from the others
		note += "\n" + harnessSituationNobody
		limits.ByteCount += 1 + len(harnessSituationNobody)
	}
	for _, line := range self.worktreeLines {
		if len(note)+1+len(line) <= limits.ByteCount {
			note += "\n" + line
		}
	}
	for _, line := range self.repoLines {
		// whole or not at all: the rest of the note doesn't give way to it
		if count, err := countTokens(note + "\n" + line); err == nil && 0 < count && count <= limits.TokenCount {
			note += "\n" + line
			break
		}
	}
	if count, err := countTokens(note); err != nil || count <= 0 || limits.TokenCount < count {
		return ""
	}
	if deviceScope != nil && !deviceScope.current() {
		return ""
	}
	return note
}
