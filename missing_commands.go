//go:build !ios_extension && !sidecar_http

// The report of the commands that ur bash is missing (DESIGN-COMPUTE §61.4), so that URnetwork knows which to add. It is off
// until the person turns it on, for a session or for this device's new ones, and an agent can't:
//
//	kept    on this device alone, by how often each was missing. Turning the report off drops what wasn't sent
//	sent    about once a day, at a time of the device's own: names and counts, and nothing of who, where or which script.
//	        The request carries no token
//	names   only those that are public already (package knowncommands). Any other, and any with a slash, counts as other
//	shown   what was sent stays here for the person to read, word for word
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	missingCommandsComponentName = "missing-commands"
	missingCommandsFileName      = "commands"
)

// Tunables of the report.
type MissingCommandsSettings struct {
	// Between two reports.
	SendInterval time.Duration
	// After one that didn't arrive, and the longest wait between two looks at whether one is due.
	RetryInterval time.Duration
	SendTimeout   time.Duration
	// The most names of one report, which the api takes, and the most times one is counted. More names count as other.
	NameCount int
	TimeCount int
	// How many reports the person can read back.
	SentCount int
}

// A report a day, a try each hour, at most 100 names counted up to 1000 each, and 30 reports kept.
func DefaultMissingCommandsSettings() *MissingCommandsSettings {
	return &MissingCommandsSettings{SendInterval: 24 * time.Hour, RetryInterval: time.Hour, SendTimeout: 30 * time.Second, NameCount: 100, TimeCount: 1000, SentCount: 30}
}

// One public name, and how often a command of it was missing.
type MissingCommand struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// What goes out, whole.
type MissingCommandsReport struct {
	Commands []*MissingCommand `json:"commands"`
	// How often a command was missing whose name isn't public.
	Other int `json:"other"`
}

// A report that was sent, and when.
type MissingCommandsSent struct {
	TimeMillis int64                  `json:"time_ms"`
	Report     *MissingCommandsReport `json:"report"`
}

// This device's file.
type missingCommandsState struct {
	// For new sessions.
	On bool `json:"on"`
	// The person was asked once, or answered.
	Offered bool `json:"offered"`
	// Not sent yet, and when it will be.
	NameCounts map[string]int         `json:"counts,omitempty"`
	Other      int                    `json:"other,omitempty"`
	SendMillis int64                  `json:"send_ms,omitempty"`
	Sent       []*MissingCommandsSent `json:"sent,omitempty"`
}

// What waits as it would be sent: the most often missing first, then by name. Commands is empty, never nil.
func (self *missingCommandsState) report() *MissingCommandsReport {
	report := &MissingCommandsReport{Commands: []*MissingCommand{}, Other: self.Other}
	for _, name := range slices.Sorted(maps.Keys(self.NameCounts)) {
		report.Commands = append(report.Commands, &MissingCommand{Name: name, Count: self.NameCounts[name]})
	}
	slices.SortStableFunc(report.Commands, func(a *MissingCommand, b *MissingCommand) int { return cmp.Compare(b.Count, a.Count) })
	return report
}

// What the person sees of it.
type MissingCommandsView struct {
	// The session's, nil where the caller is in none.
	On        *bool                  `json:"on,omitempty"`
	DefaultOn bool                   `json:"default_on"`
	Waiting   *MissingCommandsReport `json:"waiting"`
	Sent      []*MissingCommandsSent `json:"sent"`
}

// What the report needs of a network: a Sidecar's (missingCommandsSidecar), or a test's.
type missingCommandsNetwork interface {
	runs() (*RunStore, error)
	store() (SidecarStore, error)
	send(ctx context.Context, report []byte) error
}

// Counts the commands that scripts didn't find, and reports them where the person turned that on.
type MissingCommands struct {
	network  missingCommandsNetwork
	settings *MissingCommandsSettings
	clock    Clock

	// Held over a change of the file.
	stateLock sync.Mutex
}

// Registers the component; one of a Sidecar with a context looks for a due report until that ends.
func init() {
	registerComputeComponent(missingCommandsComponentName, func(sidecar *Sidecar) (*MissingCommands, error) {
		self := &MissingCommands{network: &missingCommandsSidecar{sidecar: sidecar}, settings: DefaultMissingCommandsSettings(), clock: sidecar.clock}
		if sidecar.ctx != nil {
			go self.run(sidecar.ctx)
		}
		return self, nil
	}, nil)
}

// ErrComputeComponentUnavailable before the Sidecar started and after it closed.
func (self *Sidecar) MissingCommands() (*MissingCommands, error) {
	return sidecarComputeComponent[MissingCommands](self, missingCommandsComponentName)
}

// Reads the file, lets change alter the state, and writes it where it differs, all under stateLock. Nothing is written
// where change fails.
func (self *MissingCommands) change(change func(state *missingCommandsState) error) (*missingCommandsState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.network.store()
	if err != nil {
		return nil, err
	}
	state := &missingCommandsState{}
	if _, err := aclPrefixReadStoreJson(store, missingCommandsFileName, state); err != nil {
		return nil, err
	}
	before, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	if err := change(state); err != nil {
		return nil, err
	}
	after, err := json.Marshal(state)
	if err != nil || bytes.Equal(before, after) {
		return state, err
	}
	return state, aclPrefixWriteStoreFile(store, missingCommandsFileName, after)
}

// Whether what a run's script misses is reported: the run's own setting, else the one for new sessions, which the zero
// id reads too. Called within change, which holds stateLock.
func (self *MissingCommands) onWithLock(state *missingCommandsState, runId Id) (bool, error) {
	if runId == (Id{}) {
		return state.On, nil
	}
	runs, err := self.network.runs()
	if err != nil {
		return false, err
	}
	top, err := runs.TopRun(runId)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return state.On, nil
	}
	if err != nil || top.ReportMissingCommands == nil {
		return state.On, err
	}
	return *top.ReportMissingCommands, nil
}

// Counts the commands that a script of a run, or of the person's own terminal with the zero id, asked for in vain. isKnown
// says which names are public. offer is true the one time that the person, who is asking, should be asked whether to
// report them.
func (self *MissingCommands) Note(ctx context.Context, runId Id, names []string, isPerson bool, isKnown func(name string) bool) (offer bool, err error) {
	if len(names) == 0 {
		return false, nil
	}
	_, err = self.change(func(state *missingCommandsState) error {
		on, err := self.onWithLock(state, runId)
		if err != nil {
			return err
		}
		if !on {
			offer = isPerson && !state.Offered
			state.Offered = state.Offered || offer
			return nil
		}
		for _, name := range names {
			_, counted := state.NameCounts[name]
			if strings.Contains(name, "/") || !isKnown(name) || !counted && self.settings.NameCount <= len(state.NameCounts) {
				state.Other = min(self.settings.TimeCount, state.Other+1)
				continue
			}
			if state.NameCounts == nil {
				state.NameCounts = map[string]int{}
			}
			state.NameCounts[name] = min(self.settings.TimeCount, state.NameCounts[name]+1)
		}
		if state.SendMillis == 0 {
			// anywhere in the next day, so that the time says nothing of the script's
			state.SendMillis = self.clock.Now().Add(rand.N(max(1, self.settings.SendInterval))).UnixMilli()
		}
		return nil
	})
	return offer, err
}

// Turns the report on or off, for a session or for new ones with the zero id. The caller has seen to it that the person
// asked. Off drops what wasn't sent.
func (self *MissingCommands) Set(ctx context.Context, runId Id, on bool) error {
	if runId != (Id{}) {
		runs, err := self.network.runs()
		if err != nil {
			return err
		}
		top, err := runs.TopRun(runId)
		if err != nil {
			return err
		}
		if err := runs.update(ctx, top.RunId, func(run *RunFile) { run.ReportMissingCommands = &on }); err != nil {
			return err
		}
	}
	_, err := self.change(func(state *missingCommandsState) error {
		state.Offered = true
		if runId == (Id{}) {
			state.On = on
		}
		if !on {
			state.NameCounts, state.Other, state.SendMillis = nil, 0, 0
		}
		return nil
	})
	return err
}

// The settings, what waits and what was sent. On is the run's, nil with the zero id.
func (self *MissingCommands) View(runId Id) (*MissingCommandsView, error) {
	view := &MissingCommandsView{Sent: []*MissingCommandsSent{}}
	state, err := self.change(func(state *missingCommandsState) error {
		if runId == (Id{}) {
			return nil
		}
		on, err := self.onWithLock(state, runId)
		view.On = &on
		return err
	})
	if err != nil {
		return nil, err
	}
	view.DefaultOn, view.Waiting, view.Sent = state.On, state.report(), append(view.Sent, state.Sent...)
	return view, nil
}

// Sends what waits where it is due.
func (self *MissingCommands) sendDue(ctx context.Context) error {
	state, err := self.change(func(*missingCommandsState) error { return nil })
	if err != nil || state.SendMillis == 0 || self.clock.Now().UnixMilli() < state.SendMillis {
		return err
	}
	report := state.report()
	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	sendCtx, cancel := context.WithTimeout(ctx, self.settings.SendTimeout)
	defer cancel()
	if err := self.network.send(sendCtx, encoded); err != nil {
		return err
	}
	_, err = self.change(func(state *missingCommandsState) error {
		// what was missing meanwhile waits for the next one
		for _, command := range report.Commands {
			if state.NameCounts[command.Name] -= command.Count; state.NameCounts[command.Name] <= 0 {
				delete(state.NameCounts, command.Name)
			}
		}
		state.Other, state.SendMillis = max(0, state.Other-report.Other), 0
		if 0 < len(state.NameCounts)+state.Other {
			state.SendMillis = self.clock.Now().Add(self.settings.SendInterval).UnixMilli()
		}
		state.Sent = append([]*MissingCommandsSent{{TimeMillis: self.clock.Now().UnixMilli(), Report: report}}, state.Sent...)
		state.Sent = state.Sent[:min(self.settings.SentCount, len(state.Sent))]
		return nil
	})
	return err
}

// Looks every RetryInterval for a due report and sends it, until ctx ends.
func (self *MissingCommands) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.settings.RetryInterval):
		}
		// what fails is due still, and is tried with the next look
		_ = self.sendDue(ctx)
	}
}

// What MissingCommands needs of a Sidecar.
type missingCommandsSidecar struct {
	sidecar *Sidecar
}

// The Sidecar's runs, which keep each session's setting.
func (self *missingCommandsSidecar) runs() (*RunStore, error) { return self.sidecar.Runs() }

// The component's own folder in the local store.
func (self *missingCommandsSidecar) store() (SidecarStore, error) {
	return self.sidecar.LocalStore().Directory(missingCommandsComponentName, missingCommandsComponentName)
}

// Posts a report to the api's bash/missing-commands. A redirect isn't followed, and any status but 200 is an error.
func (self *missingCommandsSidecar) send(ctx context.Context, report []byte) error {
	if self.sidecar.sidecarApi == nil {
		return ErrComputeComponentUnavailable
	}
	address, err := url.JoinPath(self.sidecar.settings.ApiUrl, "bash", "missing-commands")
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(report))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: self.sidecar.sidecarApi.Transport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the report of missing commands was answered %d", response.StatusCode)
	}
	return nil
}
