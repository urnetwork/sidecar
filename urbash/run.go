package urbash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/calc"
)

// What a script of `ur bash` runs with.
type Args struct {
	Evs Evs
	// The mailbox, which is /evs/mail, nil for none.
	Mail Mail
	// /tmp: this device's own folder, which is never in EVS.
	Temporary bash.Files
	// Where it starts, /tmp for "".
	Dir string
	Env map[string]string
	// What its messages begin with, "" for bash, and its $1 and on.
	Name  string
	Words []string
	// The script is a file's or an input's text, and not the words of a command.
	IsFile bool
	// The bundled commands by name, each callable with or without `ur` in front, and rg.
	Commands map[string]bash.Command
	// ur has evs read and evs history, and so evs undo too.
	HasUndo bool
	// Tells a table's header for calc, as sidecar.ToolTableHasHeader. See calc.Args.
	HasHeader func(rows [][]string) (named bool, told bool)
	// Hears of the tables that calc wrote, nil for nobody. See calc.Args.
	Printed func(table *calc.Printed)
	// Says more of a command there is none of.
	Missing func(name string) string
	// Hears what the script looks for and moves, nil for nobody.
	Watch bash.Watch
	// Set for an agent's session alone, whose own commands replace whole numbers. See bash.Args.
	Left      func(left *bash.LeftNumber)
	InNumbers func(lines *bash.NumberLines)
	// Hears what we say of its commands beside their own words, nil for nobody.
	Say func(text string)
	// Set for an agent's session alone, whose commands read a file before they write it. See bash.Args.
	ReadsFirst func(text string)
	// Hears that a file of the network is open now, and that it is closed again, nil for nobody.
	Opened func(place *Place, isOpen bool)
	// The folders that a session's scripts made, for each script of it the same. Nil where this one is by itself.
	Folders *MadeFolders
	// The person's name in the network and the device's, for whoami and hostname.
	User string
	Host string
	// What ifconfig shows.
	Interfaces func(ctx context.Context) ([]*bash.Interface, error)
	Now        func() time.Time
	// The zone of a script that names none in TZ, nil for that of OwnZone.
	Zone *time.Location
	// Answers that zone and the words for whose it is, as calc.Args.ZoneText has them. It is asked once, by the first
	// command that needs a zone. Nil for the system's.
	OwnZone func() (zone *time.Location, text string)
	// Nil for the defaults.
	Settings     *Settings
	BashSettings *bash.Settings
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	// For a shell that a person types into, as bash.Args has them.
	Builtins map[string]bash.Command
	Columns  func() int
	Crashed  func()
}

var errNoEvs = errors.New("ur bash needs a network, a folder for /tmp and a clock")

// Runs a script and answers its exit status. An error is why it was stopped: a limit, its context, or that the person
// has to allow something first.
func Run(ctx context.Context, args *Args, script string) (int, error) {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	evsFiles, _, bashArgs, err := args.prepare(func(_ context.Context, err error) { stop(err) })
	if err != nil {
		return bash.StatusUsage, err
	}
	status, err := bash.Run(ctx, bashArgs, script)
	if status == bash.StatusUsage && err == nil {
		_, _ = io.WriteString(bashArgs.Stderr, calcHint(script))
	}
	status = max(status, args.drop(evsFiles, bashArgs.Stderr, "script"))
	if (args.Watch != nil || args.Say != nil) && err == nil {
		names := []string{}
		for _, name := range evsFiles.emptyFolders(ctx, emptyFolderCount) {
			names = append(names, "/evs"+name)
		}
		if text := emptyFoldersText(names, args.Folders != nil); args.Watch != nil && len(names) != 0 {
			// it says itself what the script changed
			args.Watch.Empty(names)
		} else if text != "" {
			args.Say(text)
		}
	}
	return status, err
}

// Says how many changes a buffer still held, and answers 1 for some: a script that ends in one saves nothing of it.
func (self *Args) drop(evsFiles *EvsFiles, stderr io.Writer, what string) int {
	dropped := evsFiles.Drop()
	if dropped == 0 {
		return 0
	}
	text := "changes weren't"
	if dropped == 1 {
		text = "change wasn't"
	}
	fmt.Fprintf(stderr, "bash: the %s ended before sync, so %d %s saved\n", what, dropped, text)
	return 1
}

// The files, and what bash runs with over them. stop ends the command whose context it is given. In a shell that stays
// open, begin comes before each command, which then finds what is there now.
func (self *Args) prepare(stop func(ctx context.Context, err error)) (evsFiles *EvsFiles, begin func(), bashArgs *bash.Args, err error) {
	if self == nil || self.Evs == nil || self.Temporary == nil || self.Now == nil {
		return nil, nil, nil, errNoEvs
	}
	settings, bashSettings, stderr := self.Settings, self.BashSettings, self.Stderr
	if settings == nil {
		settings = DefaultSettings()
	}
	if bashSettings == nil {
		bashSettings = bash.DefaultSettings()
	}
	if stderr == nil {
		stderr = io.Discard
	}
	dir := self.Dir
	if dir == "" {
		dir = "/tmp"
	}
	evsFiles = NewEvsFiles(self.Evs, settings, self.Now, stop)
	evsFiles.heard = self.Opened
	if self.Folders != nil {
		evsFiles.sessionFolders = self.Folders
	}
	begin = func() {
		if evs, ok := self.Evs.(interface{ Forget() }); ok {
			evs.Forget()
		}
		evsFiles.begin()
	}
	ownZone := sync.OnceValues(func() (*time.Location, string) {
		if self.Zone != nil || self.OwnZone == nil {
			return self.Zone, ""
		}
		return self.OwnZone()
	})
	calc := calcCommand(self.HasHeader, func() string {
		_, text := ownZone()
		return text
	}, self.Printed)
	commands := map[string]bash.Command{"calc": calc}
	for name, command := range self.Commands {
		if name == "calc" {
			continue
		}
		if name == "ur" {
			command = withCalc(command, calc)
		}
		if self.HasUndo && (name == "ur" || name == "evs") {
			command = withUndo(name, command, undoCommand(evsFiles))
		}
		commands[name] = func(ctx context.Context, call *bash.Call) int {
			defer evsFiles.Forget()
			return command(ctx, call)
		}
	}
	commands["buffer"] = func(_ context.Context, call *bash.Call) int {
		if err := evsFiles.Buffer(); err != nil {
			return call.Fail("%s", err)
		}
		return 0
	}
	commands["sync"] = func(ctx context.Context, call *bash.Call) int {
		status := bash.Sync(ctx, call)
		err := evsFiles.Sync(ctx)
		if errors.Is(err, errNotBuffering) {
			// everything is saved already, which is what the Unix command makes sure of
			return status
		}
		return max(status, call.FailFiles("/evs", err))
	}
	nameFiles := map[string]bash.Files{"evs": evsFiles, "tmp": self.Temporary}
	if self.Mail != nil {
		mailFiles, beginFiles := NewMailFiles(self.Mail, settings, self.Now), begin
		begin = func() {
			beginFiles()
			mailFiles.begin()
		}
		nameFiles["evs"] = NewEvsRoot(evsFiles, mailFiles)
	}
	return evsFiles, begin, &bash.Args{
		Settings: bashSettings, Files: bash.NewTreeFiles(bashSettings, nameFiles, self.Now),
		Dir: dir, Env: self.Env, Name: self.Name, Words: self.Words, IsFile: self.IsFile, Commands: commands, Missing: self.Missing, Watch: self.Watch, Say: self.Say, ReadsFirst: self.ReadsFirst, Left: self.Left, InNumbers: self.InNumbers, User: self.User, Host: self.Host, Interfaces: self.Interfaces, Now: self.Now,
		ZoneOf: func() *time.Location {
			zone, _ := ownZone()
			return zone
		},
		Stdin: self.Stdin, Stdout: self.Stdout, Stderr: stderr, Builtins: self.Builtins, Columns: self.Columns, Crashed: self.Crashed,
	}, nil
}

// How many empty folders are named to the caller.
const emptyFolderCount = 3

// How long the empty folders that a script made are there, "" for none.
func emptyFoldersText(names []string, hasSession bool) string {
	until := "this script"
	if hasSession {
		until = "this session"
	}
	shownNames := []string{}
	for _, name := range names {
		shownNames = append(shownNames, bash.ShownName(name))
	}
	switch {
	case len(names) == 0:
		return ""
	case len(names) == 1:
		return "the folder " + shownNames[0] + " is empty: it is there for " + until + ", and stays once a file is in it"
	}
	shown := strings.Join(shownNames[:min(len(names), emptyFolderCount)], ", ")
	if emptyFolderCount < len(names) {
		shown += " and more"
	}
	return "the folders " + shown + " are empty: they are there for " + until + ", and each stays once a file is in it"
}
