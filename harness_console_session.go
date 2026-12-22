//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What ur's console keeps between its windows (DESIGN-UI.md CN3 and CN8), served beside the Harness's other methods. The
// daemon keeps an unfinished draft in memory. Prompt history comes from the person's verified records.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
)

const HarnessDaemonMethodConsoleSession = "harness.console_session"

// Bounds the drafts and the private history work of a console.
type HarnessConsoleSettings struct {
	// Maximum UTF-8 bytes per draft, including pasted text. Nonpositive disables editing.
	DraftByteCount int
	// Newest runs scanned and total prompt bytes returned. Nonpositive disables history.
	HistoryRunCount  int
	HistoryByteCount int
}

func DefaultHarnessConsoleSettings() *HarnessConsoleSettings {
	return &HarnessConsoleSettings{
		DraftByteCount:   64 * 1024,
		HistoryRunCount:  32,
		HistoryByteCount: 256 * 1024,
	}
}

// Only a saved live run can restore a draft. History is read separately, on demand.
type HarnessConsoleSession struct {
	Task       PickerTask `json:"task,omitempty"`
	Agent      string     `json:"agent,omitempty"`
	Run        string     `json:"run,omitempty"`
	Draft      string     `json:"draft,omitempty"`
	Prompts    []string   `json:"prompts,omitempty"`
	ShortGuide bool       `json:"short_guide,omitempty"`
	// How many agents were at work when a window asked, whichever it opens on.
	Working int `json:"working,omitempty"`
}

// A private, network-scoped resume, save or history request.
type HarnessConsoleSessionParams struct {
	Network string                 `json:"network,omitempty"`
	Save    *HarnessConsoleSession `json:"save,omitempty"`
	History bool                   `json:"history,omitempty"`
}

// One slot per hosted network, discarded with that network's Sidecar.
type harnessConsoleDraft struct {
	sidecar *Sidecar
	session HarnessConsoleSession
}

// Match the same control peer and ancestor requirements as private session search.
func harnessConsoleSessionMethod(source *harnessDaemonSource) *DaemonMethod {
	var stateLock sync.Mutex
	drafts := map[Id]harnessConsoleDraft{}
	settings := DefaultHarnessConsoleSettings()
	return &DaemonMethod{
		Name: HarnessDaemonMethodConsoleSession, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.PeerPid <= 0 ||
				!call.Confirmed || call.Sidecar == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			params := &HarnessConsoleSessionParams{}
			if err := harnessDaemonParams(call, params); err != nil {
				return nil, err
			}
			if params.History {
				return call.Sidecar.harnessConsoleHistory(ctx, settings)
			}
			harness, err := source.harness(call)
			if err != nil {
				return nil, err
			}
			shortGuide := params.Save == nil && harnessConsoleShortGuide(ctx, call.Sidecar)
			var list *RedactionList
			if call.Sidecar.RedactionsPersonal() {
				list, err = call.Sidecar.Redactions()
				if err != nil {
					return nil, err
				}
			}
			if params.Save != nil {
				params.Save.Working = 0
			}
			if save := params.Save; save != nil && (len(save.Draft) > max(0, settings.DraftByteCount) || save.Prompts != nil || (save.Task != "" && save.Task.Label() == "")) {
				return nil, errors.New("invalid console draft")
			}
			session, err := func() (*HarnessConsoleSession, error) {
				stateLock.Lock()
				defer stateLock.Unlock()
				saved := drafts[call.NetworkId]
				if params.Save != nil {
					saved = harnessConsoleDraft{sidecar: call.Sidecar, session: *params.Save}
				}
				id, err := ParseId(saved.session.Agent)
				if err == nil && saved.sidecar == call.Sidecar {
					if agent, ok := harness.Agent(id); ok && agent.Run().Id().String() == saved.session.Run {
						safe, err := HarnessConsoleText(list, saved.session.Draft)
						if err != nil {
							delete(drafts, call.NetworkId)
							return nil, err
						}
						saved.session.Draft = safe
						drafts[call.NetworkId] = saved
						return &saved.session, nil
					}
				}
				if params.Save == nil {
					delete(drafts, call.NetworkId)
				}
				return nil, nil
			}()
			if err != nil {
				return nil, err
			}
			if params.Save != nil {
				if session == nil {
					return nil, ErrHarnessAgentUnknown
				}
				return nil, call.Sidecar.SaveHarnessConsoleTask(session.Task)
			}
			if session == nil {
				session = &HarnessConsoleSession{Task: call.Sidecar.HarnessConsoleTask()}
			}
			session.ShortGuide, session.Working = shortGuide, harness.workingCount()
			return session, nil
		},
	}
}

// How many open agents are at work.
func (self *Harness) workingCount() int {
	count := 0
	for _, agent := range self.Agents() {
		if agent.Running() {
			count++
		}
	}
	return count
}

// Only the last For row survives a closed run, sealed on this device and network.
// An absent, unreadable or unknown value leaves the ordinary Chat default in place.
func (self *Sidecar) HarnessConsoleTask() PickerTask {
	store, err := self.LocalStore().Directory("console", "console")
	if err != nil {
		return ""
	}
	reader, err := store.Open("task")
	if err != nil {
		return ""
	}
	defer reader.Close()
	longest := 0
	for _, task := range PickerTasks() {
		longest = max(longest, len(task))
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(longest)+1))
	task := PickerTask(data)
	if err != nil || len(data) > longest || task.Label() == "" {
		return ""
	}
	return task
}

// A validated live session can remember a type, never a draft, prompt, pick or agent id.
func (self *Sidecar) SaveHarnessConsoleTask(task PickerTask) error {
	if task == "" {
		return nil
	}
	if task.Label() == "" {
		return ErrModelsKeyInvalid
	}
	store, err := self.LocalStore().Directory("console", "console")
	if err != nil {
		return err
	}
	writer, err := store.Create("task")
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte(task)); err != nil {
		return err
	}
	return writer.Commit()
}

// Read just the signed console preference. Missing and unreadable settings use the full welcome.
func harnessConsoleShortGuide(ctx context.Context, running *Sidecar) bool {
	config, err := running.MemberHarnessConfig()
	if err != nil {
		return false
	}
	settings, err := config.Read(ctx)
	if err != nil || settings == nil {
		return false
	}
	raw, ok := settings.Key("console", "guide")
	var guide string
	return ok && json.Unmarshal(raw, &guide) == nil && guide == "short"
}

// Read only the member's own vault, across that member's devices. Never query a caller-supplied log.
func (self *Sidecar) harnessConsoleHistory(ctx context.Context, settings *HarnessConsoleSettings) (*HarnessConsoleSession, error) {
	storage, err := self.SessionStorage()
	if err != nil {
		return nil, err
	}
	sizes, err := storage.Sizes(ctx, &SessionSizesFilter{})
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vault, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	if vault != sizes.LogId {
		return nil, ErrHarnessPersonOnly
	}
	var nodes []*SessionReadNode
	for _, run := range sizes.Runs[:min(len(sizes.Runs), max(0, settings.HistoryRunCount))] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		view, err := reader.Open(ctx, vault, run.RunId)
		if err != nil || view.LogId != vault || view.RunId != run.RunId {
			continue
		}
		nodes = append(nodes, view.Nodes...)
	}
	prompts := settings.prompts(nodes)
	if self.RedactionsPersonal() {
		list, err := self.Redactions()
		if err != nil {
			return nil, err
		}
		for i, text := range prompts {
			prompts[i], err = HarnessConsoleText(list, text)
			if err != nil {
				return nil, err
			}
		}
		prompts = slices.DeleteFunc(prompts, func(text string) bool { return text == "" })
	}
	return &HarnessConsoleSession{Prompts: prompts}, nil
}

// Collect the newest verified, observed turns the person typed. Exclude imported, fenced, erased and flagged entries, and
// the user turns the Harness writes itself: an answer it relays, a job's result, another agent's or a program's prompt.
func (self *HarnessConsoleSettings) prompts(nodes []*SessionReadNode) []string {
	slices.SortStableFunc(nodes, func(a, b *SessionReadNode) int {
		return cmp.Compare(b.TimeMillis, a.TimeMillis)
	})
	remaining := self.HistoryByteCount
	var prompts []string
	for _, node := range nodes {
		if remaining <= 0 {
			break
		}
		if node.Source != RecordSourceObserved || node.Untrusted || node.Flagged || node.Invalid != nil || node.Body == nil {
			continue
		}
		item, err := SessionItemRestore(node.Body.GetItem(), node.Body.GetParts(), node.PartBytes)
		if err != nil {
			continue
		}
		entry := &HarnessPiEntry{}
		if json.Unmarshal(item, entry) != nil || len(entry.Field("untrusted")) != 0 {
			continue
		}
		typed, ok := harnessPersonMessageOf(entry)
		if !ok || slices.Contains(entry.Message().Blocks(), nil) {
			continue
		}
		text := HarnessSanitize(typed.text)
		if text == "" || len(text) > self.DraftByteCount || len(text) > remaining {
			continue
		}
		prompts = append(prompts, text)
		remaining -= len(text)
	}
	return prompts
}

// Never restore a private command as an ordinary editable draft. An
// earlier prompt must use the latest decisions even on a new terminal.
func HarnessConsoleText(list *RedactionList, text string) (string, error) {
	command := strings.TrimLeft(text, " \t")
	if strings.HasPrefix(command, "/redact ") || strings.HasPrefix(command, "/redact\t") {
		return "", nil
	}
	if list == nil || text == "" {
		return text, nil
	}
	clean, err := list.RedactedDisplay([]byte(text))
	if err != nil {
		return "", err
	}
	if clean == nil {
		return text, nil
	}
	return string(clean), nil
}
