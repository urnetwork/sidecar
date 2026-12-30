//go:build !ios_extension && !sidecar_http

// The person's original messages and the agent's plan (§33.9 and §33.10)
// are separate sources. Trust alone never proves authorship. A quoted
// answer, a tool result and a trusted child's prompt cannot become a source.
package sidecar

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Only the receiving harness stamps a verified person's own message.
const harnessPersonMember = "personMessage"

// On a message that the Harness itself steers its agent with.
const harnessNoteMember = "harnessNote"

// A source id points at a message in this run. Only text enters the summary.
type harnessPersonMessage struct {
	id   string
	text string
}

// Record authorship explicitly at both initial and queued delivery.
func harnessStampPerson(message *HarnessPiMessage, origin *HarnessOrigin) {
	if origin != nil && origin.Kind == HarnessOriginPerson {
		message.object.set(harnessPersonMember, true)
	} else if origin != nil && origin.guest != nil {
		message.object.set(harnessGuestAuthorMember, origin.guest)
	}
}

// Trust and authorship are required together on replay.
func harnessPersonMessageOf(entry *HarnessPiEntry) (harnessPersonMessage, bool) {
	if entry == nil {
		return harnessPersonMessage{}, false
	}
	message := entry.Message()
	if message == nil || message.Role() != HarnessPiRoleUser || string(message.Field(harnessPersonMember)) != "true" {
		return harnessPersonMessage{}, false
	}
	return harnessPersonMessage{id: entry.Id(), text: message.Text()}, true
}

// Keep the run's originals, across branches and compactions. A middle
// message's tail remains available by id after it exceeds the section limit.
func (self *harnessAgent) rememberPerson(entry *HarnessPiEntry) {
	source, ok := harnessPersonMessageOf(entry)
	if !ok {
		return
	}
	self.run.addPersonInput(source.text)
	settings := self.harness.settings
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.personMessages = append(self.personMessages, source)
	self.personBytes += len(source.text)
	if self.personBytes > settings.PersonSummaryByteCount {
		for i := 1; i+1 < len(self.personMessages); i++ {
			message := &self.personMessages[i]
			if len(message.text) > settings.PersonExcerptCharCount {
				runes := []rune(message.text)
				if len(runes) > settings.PersonExcerptCharCount {
					message.text = string(runes[:max(0, settings.PersonExcerptCharCount)])
				}
			}
		}
	}
}

// The plan is a claim by the agent. Only the opening section contains
// literal human words. Omitted entries can be read using the same run's id.
func (self *harnessAgent) intentSections() string {
	return self.boundedIntentSections(0)
}

// A message larger than the context being recovered must itself use a
// record pointer. Otherwise carrying it whole would trigger another compaction.
func (self *harnessAgent) boundedIntentSections(window int64) string {
	sources, short := func() ([]harnessPersonMessage, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.personMessages), self.personBytes > self.harness.settings.PersonSummaryByteCount
	}()
	var sections strings.Builder
	if len(sources) > 0 {
		sections.WriteString("\n\nThe person's words")
		for i, source := range sources {
			oversize := window > 0 && harnessEstimateTokens(self.harness.settings, len(source.text)) >= window
			if oversize {
				runes := []rune(source.text)
				source.text = string(runes[:min(len(runes), max(0, self.harness.settings.PersonExcerptCharCount))])
			}
			if oversize || short && i > 0 && i < len(sources)-1 {
				fmt.Fprintf(&sections, "\n[result_read id %s]", source.id)
			}
			sections.WriteString("\n")
			sections.WriteString(source.text)
		}
	}
	goal, intent := self.intentSnapshot()
	if goal != "" {
		sections.WriteString("\n\nThe agent's plan\n")
		data, _ := json.Marshal(struct {
			Goal   string           `json:"goal"`
			Intent *agentWorkIntent `json:"intent,omitempty"`
		}{Goal: goal, Intent: intent})
		sections.WriteString(HarnessUntrustedText("plan", string(data)))
	}
	return sections.String()
}

// Snapshot the latest accepted work revision before an advisory or model call.
func (self *harnessAgent) intentSnapshot() (string, *agentWorkIntent) {
	work := &self.run.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	if work.current == nil {
		return "", nil
	}
	return work.current.goal, work.current.intent.clone()
}

// The files the replaced turns touched and the commands they ran (§31.6), read from their calls and never from the
// model's words, each once and the newest where they pass the limit. The calls were the agent's own, so the list is
// fenced as its text.
func (self *harnessAgent) recordedWorkSection(nodes []*harnessContextNode) string {
	lines, byteCount := []string{}, 0
	for i := len(nodes) - 1; 0 <= i; i-- {
		message := nodes[i].entry.Message()
		if message == nil || message.Role() != HarnessPiRoleAssistant {
			continue
		}
		calls := message.ToolCalls()
		for j := len(calls) - 1; 0 <= j; j-- {
			args := struct {
				Path    string `json:"path"`
				Command string `json:"command"`
			}{}
			if json.Unmarshal(calls[j].Arguments, &args) != nil || args.Path == "" && args.Command == "" {
				continue
			}
			line := calls[j].Name + " " + strings.Join(strings.Fields(args.Path+" "+args.Command), " ")
			if slices.Contains(lines, line) {
				continue
			}
			if byteCount += len(line) + 1; self.harness.settings.SummaryWorkByteCount < byteCount {
				i = 0
				break
			}
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	slices.Reverse(lines)
	return "\n\nFiles touched and commands run\n" + HarnessUntrustedText("tool calls", strings.Join(lines, "\n"))
}
