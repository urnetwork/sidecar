package urbash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/bash"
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
	// Says more of a command there is none of.
	Missing func(name string) string
	// Hears what the script looks for and moves, nil for nobody.
	Watch bash.Watch
	// Hears what we say of its commands beside their own words, nil for nobody.
	Say func(text string)
	// Hears that a file of the network is open now, and that it is closed again, nil for nobody.
	Opened func(place *Place, isOpen bool)
	// The folders that a session's scripts made, for each script of it the same. Nil where this one is by itself.
	Folders *MadeFolders
	// The command that makes a repository where the caller is who makes them, "" for any other.
	MakeRepo string
	// The person's name in the network and the device's, for whoami and hostname.
	User string
	Host string
	Now  func() time.Time
	Zone *time.Location
	// Nil for the defaults.
	Settings     *Settings
	BashSettings *bash.Settings
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

var errNoEvs = errors.New("ur bash needs a network, a folder for /tmp and a clock")

// Runs a script and answers its exit status. An error is why it was stopped: a limit, its context, or that the person
// has to allow something first.
func Run(ctx context.Context, args *Args, script string) (int, error) {
	if args == nil || args.Evs == nil || args.Temporary == nil || args.Now == nil {
		return bash.StatusUsage, errNoEvs
	}
	settings, bashSettings, stderr := args.Settings, args.BashSettings, args.Stderr
	if settings == nil {
		settings = DefaultSettings()
	}
	if bashSettings == nil {
		bashSettings = bash.DefaultSettings()
	}
	if stderr == nil {
		stderr = io.Discard
	}
	dir := args.Dir
	if dir == "" {
		dir = "/tmp"
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	evsFiles := NewEvsFiles(args.Evs, settings, args.Now, stop)
	evsFiles.heard = args.Opened
	if args.Folders != nil {
		evsFiles.sessionFolders = args.Folders
	}
	calc := calcCommand(args.HasHeader)
	commands := map[string]bash.Command{"calc": calc}
	for name, command := range args.Commands {
		if name == "calc" {
			continue
		}
		if name == "ur" {
			command = withCalc(command, calc)
		}
		if args.HasUndo && (name == "ur" || name == "evs") {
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
	nameFiles := map[string]bash.Files{"evs": evsFiles, "tmp": args.Temporary}
	if args.Mail != nil {
		nameFiles["evs"] = NewEvsRoot(evsFiles, NewMailFiles(args.Mail, settings, args.Now))
	}
	status, err := bash.Run(ctx, &bash.Args{
		Settings: bashSettings, Files: bash.NewTreeFiles(bashSettings, nameFiles, args.Now),
		Dir: dir, Env: args.Env, Name: args.Name, Words: args.Words, IsFile: args.IsFile, Commands: commands, Missing: args.Missing, Watch: args.Watch, Say: args.Say, User: args.User, Host: args.Host, Now: args.Now, Zone: args.Zone,
		Stdin: args.Stdin, Stdout: args.Stdout, Stderr: stderr,
	}, script)
	if status == bash.StatusUsage && err == nil {
		_, _ = io.WriteString(stderr, calcHint(script))
	}
	if dropped := evsFiles.Drop(); 0 < dropped {
		text := "changes weren't"
		if dropped == 1 {
			text = "change wasn't"
		}
		fmt.Fprintf(stderr, "bash: the script ended before sync, so %d %s saved\n", dropped, text)
		status = max(status, 1)
	}
	if absent := evsFiles.absentRepository(); args.Say != nil && args.MakeRepo != "" && absent != "" {
		quoted := bash.ShownName(absent)
		args.Say(args.MakeRepo + " " + quoted + " makes the repository " + quoted)
	}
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
