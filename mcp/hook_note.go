//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The notes of the hook events no daemon took (§16.7's How; D-MCP-5). An event goes with the hello, so a daemon that is
// only busy records it after the hook has left; one whose hook found no socket, a full backlog or a connect that hangs
// reached nobody, and only the hook knows of it. It leaves a note, from which the daemon counts the gap:
//
//	what     HookNote: the harness, the session, the kind of event, the time, the label of the network the hook's `.ur`
//	         names, and the harness process with those above it by pid and start time, as a taint in the spool names them.
//	         Never the event's text, a path, a prompt or the tool. An event no session can be read from names its process
//	         alone
//	where    one file each in <state>/hook-notes/, 0600, whole at once by a rename, so hooks that miss at the same time
//	         each leave their own. The daemon makes the folder once it holds a network's runs: an instance that never had
//	         one has no run a note could name, and its hooks leave none
//	bounds   Ingest.HookNoteCount in all, HookNoteSessionCount of a session, HookNoteByteCount each. What does not fit,
//	         or cannot be written within the hook's own time, is lost as before, and the hook says so
//	taken    when the daemon starts, and before each hook event, MCP call and command in a run, so none is judged by a
//	         taint that misses it; those of a network that is Locked wait for its unlock
//	taint    coverage_lapse for every note, whichever kind it names: a missed event may have been a web tool's result, and
//	         a run without full hook coverage loses its outward actions (I-9). It reaches the runs the event's own taint
//	         would have, and a session no run answers for gets one, as for a taint out of the spool (applySpooledTaint)
//	gap      one missed_event a note, on the session's run, or on each run of the process where no session is known. The
//	         run's file keeps which notes it counted until their files are gone, so a daemon that stops anywhere here
//	         counts each once (RunStore.AddMissedNotes). The coverage of a run that has ended is sealed again
//
// A note is not fsynced: what loses it, the system's own stop, ends the harness and the daemon with it, and the run then
// has its downtime gap.

package mcp

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The folder under <state>, and what a note's file ends with: once left, and while its hook may still hand its event over.
const (
	hookNoteDirectoryName = "hook-notes"
	hookNoteSuffix        = ".json"
	hookNoteDraftSuffix   = ".draft"
)

// The note format's version.
const hookNoteVersion = 1

var (
	// The folder holds as many notes as it may, or as many of the session, or the note is past its bound.
	errHookNoteRoom = errors.New("no room for the hook's note")
	// Nobody could count the note: its event names no session and no harness process, or it is a copy of one that the
	// Grok Build TUI hands its own entry too.
	errHookNoteNameless = errors.New("the hook's event names no run")
	// A file of the folder that no hook of ours left.
	errHookNoteUnread = errors.New("not a hook note")
)

// One event no daemon took.
type HookNote struct {
	Version   int           `json:"version"`
	Harness   string        `json:"harness"`
	SessionId string        `json:"session_id,omitempty"`
	Kind      HookEventKind `json:"kind,omitempty"`
	// the network the hook's `.ur` names, by its label; "" for the only one hosted
	Network string `json:"network,omitempty"`
	// the harness process, and the hook's ancestry, itself first
	Process    sidecar.ProcessIdentity   `json:"process,omitzero"`
	Ancestors  []sidecar.ProcessIdentity `json:"ancestors,omitempty"`
	TimeMillis int64                     `json:"time_millis"`
}

// What the names of the notes of one session start with, or of one process where the session is not known. It holds
// neither as it is, since a harness may name a session anything.
func (self *HookNote) namePrefix() string {
	named, _ := json.Marshal([]any{self.Harness, self.SessionId})
	if self.SessionId == "" {
		named, _ = json.Marshal([]any{self.Harness, self.Process})
	}
	sum := sha256.Sum256(named)
	return hex.EncodeToString(sum[:16]) + "."
}

// The instance's notes, as a hook leaves them and the daemon takes them.
type HookNotes struct {
	directory      string
	stateDirectory string
	settings       *sidecar.SidecarIngestSettings
	processes      sidecar.ProcessTable
}

// The notes of the instance whose <state> is stateDirectory.
func NewHookNotes(stateDirectory string, settings *sidecar.SidecarIngestSettings, processes sidecar.ProcessTable) *HookNotes {
	return &HookNotes{
		directory:      filepath.Join(stateDirectory, hookNoteDirectoryName),
		stateDirectory: stateDirectory,
		settings:       settings,
		processes:      processes,
	}
}

// A hook that could not hand its event over.
type HookNoteArgs struct {
	Harness string
	// nil for a payload past its bound, or one that does not read
	Event *HookEvent
	// the hook's process and working directory, as its hello names them, and the person's home
	Pid  int
	Cwd  string
	Home string
	// ur hook's --tui, and the folder a Grok Build TUI reads its entries from
	Tui           bool
	GrokDirectory string
	Time          time.Time
}

// Writes the note of args under a name the daemon does not take yet: HookNoteDraft.Leave gives it its own.
func (self *HookNotes) Draft(args *HookNoteArgs) (*HookNoteDraft, error) {
	caller := callerProcessIn(self.processes, args.Pid, self.settings)
	note := &HookNote{
		Version:    hookNoteVersion,
		Harness:    args.Harness,
		Process:    caller.harness,
		Ancestors:  caller.ancestors,
		TimeMillis: args.Time.UnixMilli(),
	}
	if args.Event != nil {
		note.SessionId, note.Kind = args.Event.SessionId, args.Event.Kind
	}
	if note.SessionId == "" && !note.Process.Known() ||
		!args.Tui && caller.program == grokTuiProgram && GrokTuiInstalled(self.stateDirectory, args.GrokDirectory, self.settings) {
		return nil, errHookNoteNameless
	}
	// a `.ur` that does not read names no network to the daemon either
	project, err := sidecar.FindSidecarProject(args.Cwd, args.Home)
	if err != nil {
		return nil, err
	}
	if project != nil {
		note.Network = project.Network
	}
	encoded, err := json.Marshal(note)
	if err != nil {
		return nil, err
	}
	if self.settings.HookNoteByteCount < int64(len(encoded)) {
		return nil, errHookNoteRoom
	}
	entries, err := os.ReadDir(self.directory)
	if err != nil {
		return nil, err
	}
	prefix := note.namePrefix()
	sessionCount := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			sessionCount += 1
		}
	}
	if self.settings.HookNoteCount <= len(entries) || self.settings.HookNoteSessionCount <= sessionCount {
		return nil, errHookNoteRoom
	}
	draft := &HookNoteDraft{path: filepath.Join(self.directory, prefix+sidecar.NewId().String())}
	file, err := os.OpenFile(draft.path+hookNoteDraftSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = file.Write(encoded)
	if err := errors.Join(err, file.Close()); err != nil {
		draft.Drop()
		return nil, err
	}
	return draft, nil
}

// A note written and not left yet.
type HookNoteDraft struct {
	path string
}

// Leaves the note for the daemon.
func (self *HookNoteDraft) Leave() error {
	return os.Rename(self.path+hookNoteDraftSuffix, self.path+hookNoteSuffix)
}

// Forgets the note, its event handed over after all.
func (self *HookNoteDraft) Drop() {
	os.Remove(self.path + hookNoteDraftSuffix)
}

// A note as its file stands.
type standingHookNote struct {
	*HookNote
	name string
}

// The notes that stand, oldest first, the folder made where there is none. One that does not read is removed, as is a
// draft whose hook is long gone; the answer counts both.
func (self *HookNotes) standing(now time.Time) ([]*standingHookNote, int, error) {
	entries, err := os.ReadDir(self.directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, os.Mkdir(self.directory, 0o700)
	}
	if err != nil {
		return nil, 0, err
	}
	notes := []*standingHookNote{}
	removedCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, hookNoteDraftSuffix) {
			// its hook leaves or drops it within HookNoteTimeout: one this old was stopped before it could
			if info, err := entry.Info(); err == nil && self.settings.HookLapseTimeout < now.Sub(info.ModTime()) && self.remove(name) == nil {
				removedCount += 1
			}
			continue
		}
		note, err := self.read(name)
		if err != nil && !errors.Is(err, errHookNoteUnread) {
			// it may read the next time
			continue
		}
		if err != nil {
			if self.remove(name) == nil {
				removedCount += 1
			}
			continue
		}
		notes = append(notes, &standingHookNote{HookNote: note, name: name})
	}
	slices.SortStableFunc(notes, func(a *standingHookNote, b *standingHookNote) int { return cmp.Compare(a.TimeMillis, b.TimeMillis) })
	return notes, removedCount, nil
}

// A note, never read past the bound. errHookNoteUnread for a file that is none.
func (self *HookNotes) read(name string) (*HookNote, error) {
	path := filepath.Join(self.directory, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(name, hookNoteSuffix) || !info.Mode().IsRegular() || self.settings.HookNoteByteCount < info.Size() {
		return nil, errHookNoteUnread
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	note := &HookNote{}
	if json.Unmarshal(content, note) != nil || note.Version != hookNoteVersion || note.SessionId == "" && !note.Process.Known() {
		return nil, errHookNoteUnread
	}
	if _, ok := HookAdapterFor(note.Harness); !ok {
		return nil, errHookNoteUnread
	}
	return note, nil
}

// Removes a file of the folder; one that is gone is removed.
func (self *HookNotes) remove(name string) error {
	if err := os.Remove(filepath.Join(self.directory, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Sets where the instance's hooks leave notes. Nil, the default, takes none.
func (self *RunBinder) SetHookNotes(notes *HookNotes) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hookNotes = notes
}

// Applies what waits for network before anything runs in it or is judged by its runs' taint: the taints its spool took
// while it was Locked, then the notes of events no daemon took.
func (self *RunBinder) applyWaiting(ctx context.Context, network McpNetwork) error {
	if err := self.replaySpooledTaint(ctx, network); err != nil {
		return err
	}
	return self.TakeHookNotes(ctx, network)
}

// Takes the notes that name network, as the file's head says. The daemon calls it for each network it hosts once it
// starts. An error is a taint or a gap that was not written, which refuses what waited on it; its notes stand.
func (self *RunBinder) TakeHookNotes(ctx context.Context, network McpNetwork) error {
	notes := func() *HookNotes {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.hookNotes
	}()
	if notes == nil {
		return nil
	}
	runs, err := network.Runs()
	if err == nil {
		_, err = self.indexFor(ctx, runs)
	}
	if errors.Is(err, sidecar.ErrSidecarStoreLocked) {
		return nil
	}
	if err != nil {
		return err
	}
	// one pass at a time, so no note is read by one while another counts it
	self.hookNoteLock.Lock()
	defer self.hookNoteLock.Unlock()
	standing, removedCount, err := notes.standing(self.server.clock.Now())
	if err != nil {
		self.server.log.Warningf("[mcp]the notes of missed hook events do not read: %s", err)
		return nil
	}
	if 0 < removedCount {
		self.server.log.Warningf("[mcp]%d notes of missed hook events were not whole, and are gone", removedCount)
	}
	networkId, mine := self.hookNotesOf(notes, runs, standing)
	if len(mine) == 0 {
		return nil
	}
	testHookBarrier("hook.notes.read", networkId.String())
	return self.countHookNotes(ctx, network, networkId, runs, notes, standing, mine)
}

// The notes of standing that name the network of runs, by the rule an event of the same hook would be given its network,
// and that network's id. One that no hosted network has taken within HookNoteKeepTimeout is removed.
func (self *RunBinder) hookNotesOf(notes *HookNotes, runs *sidecar.RunStore, standing []*standingHookNote) (sidecar.Id, []*standingHookNote) {
	of := sidecar.Id{}
	mine := []*standingHookNote{}
	for _, note := range standing {
		if self.countedNotes[note.name] {
			if notes.remove(note.name) == nil {
				delete(self.countedNotes, note.name)
			}
			continue
		}
		networkId, err := self.server.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: note.Harness}, note.Network)
		if err != nil {
			if age := self.server.clock.Now().Sub(time.UnixMilli(note.TimeMillis)); notes.settings.HookNoteKeepTimeout < age && notes.remove(note.name) == nil {
				self.server.log.Warningf("[mcp]a missed hook event of %s names no network here, and its note is gone after %s", note.Harness, age)
			}
			continue
		}
		hosted, ok := self.server.daemon.Network(networkId)
		if !ok {
			continue
		}
		if hostedRuns, err := hosted.Runs(); err != nil || hostedRuns != runs {
			continue
		}
		of = networkId
		mine = append(mine, note)
	}
	return of, mine
}

// Taints the runs of mine and counts each note's gap, both on disk before any note's file goes.
func (self *RunBinder) countHookNotes(ctx context.Context, network McpNetwork, networkId sidecar.Id, runs *sidecar.RunStore,
	notes *HookNotes, standing []*standingHookNote, mine []*standingHookNote) error {
	index, err := self.indexFor(ctx, runs)
	if err != nil {
		return err
	}
	names := []string{}
	for _, note := range standing {
		names = append(names, note.name)
	}
	missed := []*HookMissed{}
	missedNames := map[sidecar.Id][]string{}
	for _, note := range mine {
		spooled := &hookSpooledTaint{
			Version:   hookSpooledTaintVersion,
			Harness:   note.Harness,
			SessionId: note.SessionId,
			Ancestors: note.Ancestors,
			Reason:    sidecar.RunTaintCoverageLapse,
			Process:   note.Process,
		}
		if note.SessionId == "" {
			// the process's own runs, as a payload no adapter could read is counted (gapProcess)
			spooled.Ancestors = []sidecar.ProcessIdentity{note.Process}
		}
		if err := self.taintBesideSpooled(ctx, network, spooled); err != nil {
			return err
		}
		members, err := self.applySpooledTaint(ctx, runs, index, sidecar.Id{}, spooled)
		if err != nil {
			return err
		}
		if note.SessionId != "" {
			// the session's own run, which the taint names first
			members = members[:1]
		}
		for _, runId := range members {
			if _, ok := missedNames[runId]; !ok {
				missed = append(missed, &HookMissed{Network: network, NetworkId: networkId, RunId: runId, Harness: note.Harness, SessionId: note.SessionId})
			}
			missedNames[runId] = append(missedNames[runId], note.name)
		}
	}
	for _, run := range missed {
		if err := runs.AddMissedNotes(ctx, run.RunId, missedNames[run.RunId], names); err != nil {
			return err
		}
	}
	testHookBarrier("hook.notes.counted", networkId.String())
	if noted := self.server.hookMissed(); noted != nil {
		for _, run := range missed {
			if err := noted(ctx, run); err != nil {
				// the gap is on the run's file: the notes stand until the coverage can name it too
				self.server.log.Warningf("[mcp]a run's coverage does not name its missed hook events yet: %s", err)
				return nil
			}
		}
	}
	kinds := []string{}
	for _, note := range mine {
		if !slices.Contains(kinds, string(note.Kind)) {
			kinds = append(kinds, string(note.Kind))
		}
		if err := notes.remove(note.name); err != nil {
			// its run counts it no more, and this process takes it no more
			self.countedNotes[note.name] = true
			self.server.log.Warningf("[mcp]the note of a missed hook event was not removed: %s", err)
		}
	}
	self.server.log.Warningf("[mcp]%d hook events reached no daemon, each a gap of its run: %q", len(mine), kinds)
	return nil
}

// A run whose file counts events no daemon took.
type HookMissed struct {
	Network   McpNetwork
	NetworkId sidecar.Id
	RunId     sidecar.Id
	Harness   string
	SessionId string
}

// Sees that a run's coverage names the events counted on its file. An error leaves their notes for the next pass.
type HookMissedFunction func(ctx context.Context, missed *HookMissed) error

// Sets what hears of a run's missed events. Nil hears nothing.
func (self *McpServer) SetHookMissed(missed HookMissedFunction) {
	self.hooks.stateLock.Lock()
	defer self.hooks.stateLock.Unlock()
	self.hooks.missed = missed
}

// The seam as set.
func (self *McpServer) hookMissed() HookMissedFunction {
	self.hooks.stateLock.Lock()
	defer self.hooks.stateLock.Unlock()
	return self.hooks.missed
}
