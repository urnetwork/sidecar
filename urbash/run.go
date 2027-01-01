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
	// Says more of a command there is none of.
	Missing func(name string) string
	// The person's name in the network and the device's, for whoami and hostname.
	User string
	Host string
	// What ifconfig shows.
	Interfaces func(ctx context.Context) ([]*bash.Interface, error)
	Now        func() time.Time
	Zone       *time.Location
	// The caller can ask for the network zone lazily. A run uses
	// the same answer for dates and the names in its mailbox.
	OwnZone func() *time.Location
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
	sayLost(evsFiles, bashArgs.Stderr)
	return max(status, args.drop(evsFiles, bashArgs.Stderr, "script")), err
}

// Says what was written to files that were gone by then. The status stays, as it does on a disk.
func sayLost(evsFiles *EvsFiles, stderr io.Writer) {
	for _, text := range evsFiles.takeLostTexts() {
		fmt.Fprintf(stderr, "bash: %s\n", text)
	}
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
	begin = func() {
		if evs, ok := self.Evs.(interface{ Forget() }); ok {
			evs.Forget()
		}
		evsFiles.begin()
	}
	commands := map[string]bash.Command{}
	for name, command := range self.Commands {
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
	zone := sync.OnceValue(func() *time.Location {
		if self.OwnZone != nil {
			if location := self.OwnZone(); location != nil {
				return location
			}
		}
		if self.Zone != nil {
			return self.Zone
		}
		return time.Local
	})
	if self.Mail != nil {
		mailFiles, beginFiles := NewMailFiles(self.Mail, settings, self.Now), begin
		mailFiles.zone = zone
		begin = func() {
			beginFiles()
			mailFiles.begin()
		}
		nameFiles["evs"] = NewEvsRoot(evsFiles, mailFiles)
	}
	return evsFiles, begin, &bash.Args{
		Settings: bashSettings, Files: bash.NewTreeFiles(bashSettings, nameFiles, self.Now),
		Dir: dir, Env: self.Env, Name: self.Name, Words: self.Words, IsFile: self.IsFile, Commands: commands, Missing: self.Missing, User: self.User, Host: self.Host, Interfaces: self.Interfaces, Now: self.Now, OwnZone: zone,
		Stdin: self.Stdin, Stdout: self.Stdout, Stderr: stderr, Builtins: self.Builtins, Columns: self.Columns, Crashed: self.Crashed,
	}, nil
}
