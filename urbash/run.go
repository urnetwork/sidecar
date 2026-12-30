package urbash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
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
	// Tells a table's header for calc, as sidecar.ToolTableHasHeader. See calc.Args.
	HasHeader func(rows [][]string) (named bool, told bool)
	// Says more of a command there is none of.
	Missing func(name string) string
	// Hears what the script looks for and moves, nil for nobody.
	Watch bash.Watch
	// The person's name in the network and the device's, for whoami and hostname.
	User string
	Host string
	Now  func() time.Time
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
	ownZone := sync.OnceValues(func() (*time.Location, string) {
		if args.Zone != nil || args.OwnZone == nil {
			return args.Zone, ""
		}
		return args.OwnZone()
	})
	calc := calcCommand(args.HasHeader, func() string {
		_, text := ownZone()
		return text
	})
	commands := map[string]bash.Command{"calc": calc}
	for name, command := range args.Commands {
		if name == "calc" {
			continue
		}
		if name == "ur" {
			command = withCalc(command, calc)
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
		Dir: dir, Env: args.Env, Name: args.Name, Words: args.Words, IsFile: args.IsFile, Commands: commands, Missing: args.Missing, Watch: args.Watch, User: args.User, Host: args.Host, Now: args.Now,
		ZoneOf: func() *time.Location {
			zone, _ := ownZone()
			return zone
		},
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
	return status, err
}
