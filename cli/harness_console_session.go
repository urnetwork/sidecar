// The daemon keeps an unfinished draft in memory. Prompt history comes from the person's verified records.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

const urHarnessConsoleSessionMethod = "harness.console_session"

// Bounds the per-view keyboard and private history work.
type urHarnessConsoleSettings struct {
	// The solitary Escape decision. A nonpositive value resolves it immediately.
	escapeTimeout time.Duration
	// Maximum UTF-8 bytes per draft, including pasted text. Nonpositive disables editing.
	draftBytes int
	// Newest runs scanned and total prompt bytes returned. Nonpositive disables history.
	historyRuns  int
	historyBytes int
}

// Default local limits and the terminal Escape interval.
func defaultUrHarnessConsoleSettings() urHarnessConsoleSettings {
	return urHarnessConsoleSettings{
		escapeTimeout: 40 * time.Millisecond,
		draftBytes:    64 * 1024,
		historyRuns:   32,
		historyBytes:  256 * 1024,
	}
}

// Only a saved live run can restore a draft. History is read separately, on demand.
type urHarnessConsoleSession struct {
	Task       sidecar.PickerTask `json:"task,omitempty"`
	Agent      string             `json:"agent,omitempty"`
	Run        string             `json:"run,omitempty"`
	Draft      string             `json:"draft,omitempty"`
	Prompts    []string           `json:"prompts,omitempty"`
	ShortGuide bool               `json:"short_guide,omitempty"`
}

// A private, network-scoped resume, save or history request.
type urHarnessConsoleSessionParams struct {
	Network string                   `json:"network,omitempty"`
	Save    *urHarnessConsoleSession `json:"save,omitempty"`
	History bool                     `json:"history,omitempty"`
}

// One slot per hosted network, discarded with that network's Sidecar.
type urHarnessConsoleDraft struct {
	sidecar *sidecar.Sidecar
	session urHarnessConsoleSession
}

// Register alongside the other CLI-only views of the daemon's Harness.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessConsoleMethods)
}

// Match the same control peer and ancestor requirements as private session search.
func urHarnessConsoleMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	var stateLock sync.Mutex
	drafts := map[sidecar.Id]urHarnessConsoleDraft{}
	settings := defaultUrHarnessConsoleSettings()
	return []*sidecar.DaemonMethod{{
		Name: urHarnessConsoleSessionMethod, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != sidecar.DaemonModeControl || call.Hello.PeerPid <= 0 ||
				!call.Confirmed || call.Sidecar == nil || network.harnessRunsUnderHarness(ctx, call) {
				return nil, sidecar.ErrHarnessPersonOnly
			}
			params := &urHarnessConsoleSessionParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			if params.History {
				return settings.history(ctx, call.Sidecar)
			}
			harness, err := call.Sidecar.Harness()
			if err != nil {
				return nil, err
			}
			shortGuide := params.Save == nil && urHarnessShortGuide(ctx, call.Sidecar)
			if save := params.Save; save != nil && (len(save.Draft) > max(0, settings.draftBytes) || save.Prompts != nil || (save.Task != "" && save.Task.Label() == "")) {
				return nil, errors.New("invalid console draft")
			}
			session := func() *urHarnessConsoleSession {
				stateLock.Lock()
				defer stateLock.Unlock()
				saved := drafts[call.NetworkId]
				if params.Save != nil {
					saved = urHarnessConsoleDraft{sidecar: call.Sidecar, session: *params.Save}
				}
				id, err := sidecar.ParseId(saved.session.Agent)
				if err == nil && saved.sidecar == call.Sidecar {
					if agent, ok := harness.Agent(id); ok && agent.Run().Id().String() == saved.session.Run {
						drafts[call.NetworkId] = saved
						return &saved.session
					}
				}
				if params.Save == nil {
					delete(drafts, call.NetworkId)
				}
				return nil
			}()
			if params.Save != nil {
				if session == nil {
					return nil, sidecar.ErrHarnessAgentUnknown
				}
				return nil, saveUrHarnessConsoleTask(call.Sidecar, session.Task)
			}
			if session != nil {
				session.ShortGuide = shortGuide
				return session, nil
			}
			return &urHarnessConsoleSession{ShortGuide: shortGuide, Task: urHarnessConsoleTask(call.Sidecar)}, nil
		},
	}}
}

// Only the last For row survives a closed run, sealed on this device and network.
// An absent, unreadable or unknown value leaves the ordinary Chat default in place.
func urHarnessConsoleTask(running *sidecar.Sidecar) sidecar.PickerTask {
	store, err := running.LocalStore().Directory("console", "console")
	if err != nil {
		return ""
	}
	reader, err := store.Open("task")
	if err != nil {
		return ""
	}
	defer reader.Close()
	longest := 0
	for _, task := range sidecar.PickerTasks() {
		longest = max(longest, len(task))
	}
	data, err := io.ReadAll(io.LimitReader(reader, int64(longest)+1))
	task := sidecar.PickerTask(data)
	if err != nil || len(data) > longest || task.Label() == "" {
		return ""
	}
	return task
}

// A validated live session can remember a type, never a draft, prompt, pick or agent id.
func saveUrHarnessConsoleTask(running *sidecar.Sidecar, task sidecar.PickerTask) error {
	if task == "" {
		return nil
	}
	if task.Label() == "" {
		return sidecar.ErrModelsKeyInvalid
	}
	store, err := running.LocalStore().Directory("console", "console")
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
func urHarnessShortGuide(ctx context.Context, running *sidecar.Sidecar) bool {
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
func (self urHarnessConsoleSettings) history(ctx context.Context, running *sidecar.Sidecar) (*urHarnessConsoleSession, error) {
	storage, err := running.SessionStorage()
	if err != nil {
		return nil, err
	}
	sizes, err := storage.Sizes(ctx, &sidecar.SessionSizesFilter{})
	if err != nil {
		return nil, err
	}
	record, err := running.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vault, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	if vault != sizes.LogId {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	var nodes []*sidecar.SessionReadNode
	for _, run := range sizes.Runs[:min(len(sizes.Runs), max(0, self.historyRuns))] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		view, err := reader.Open(ctx, vault, run.RunId)
		if err != nil || view.LogId != vault || view.RunId != run.RunId {
			continue
		}
		nodes = append(nodes, view.Nodes...)
	}
	return &urHarnessConsoleSession{Prompts: self.prompts(nodes)}, nil
}

// Collect the newest verified, observed user turns. Exclude imported, fenced, erased and flagged entries.
func (self urHarnessConsoleSettings) prompts(nodes []*sidecar.SessionReadNode) []string {
	slices.SortStableFunc(nodes, func(a, b *sidecar.SessionReadNode) int {
		return cmp.Compare(b.TimeMillis, a.TimeMillis)
	})
	remaining := self.historyBytes
	var prompts []string
	for _, node := range nodes {
		if remaining <= 0 {
			break
		}
		if node.Source != sidecar.RecordSourceObserved || node.Untrusted || node.Flagged || node.Invalid != nil || node.Body == nil {
			continue
		}
		item, err := sidecar.SessionItemRestore(node.Body.GetItem(), node.Body.GetParts(), node.PartBytes)
		if err != nil {
			continue
		}
		entry := &sidecar.HarnessPiEntry{}
		if json.Unmarshal(item, entry) != nil || len(entry.Field("untrusted")) != 0 {
			continue
		}
		message := entry.Message()
		if message == nil || message.Role() != sidecar.HarnessPiRoleUser || slices.Contains(message.Blocks(), nil) {
			continue
		}
		text := sidecar.HarnessSanitize(message.Text())
		if text == "" || len(text) > self.draftBytes || len(text) > remaining {
			continue
		}
		prompts = append(prompts, text)
		remaining -= len(text)
	}
	return prompts
}
