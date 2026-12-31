// ur curl (DESIGN-COMPUTE §22.14; CO-291): the curl of ur bash, by itself in any terminal.
//
//	ur curl -LO https://data.example/tides.csv
//	ur curl -o ur://plum-home/notes/tides.csv https://data.example/tides.csv
//	ur curl --network=plum-home -d @order.json https://shop.example/orders
//
//	who     the same sender as in a script: the daemon sends each request and judges by the process that asks, so that
//	        an agent's shell gets here what it gets through ur bash
//	files   the computer's own from the folder that ur was started in, and the network's by every form of their names
//	        (urbash.CurlFiles). An address may name any of the person's networks. What is written there is saved once the
//	        call has ended
//	help    ours for --help alone and ur help curl. With a word after it, --help is curl's own

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
	"github.com/urnetwork/sidecar/scriptevs"
	"github.com/urnetwork/sidecar/urbash"
)

const urCurlUsage = "  ur curl [--network=<net>] <curl-argument>..."

const urCurlSummary = "get and send files and data over HTTP and HTTPS, with curl's own options; for a page's text, ur fetch"

const urCurlHelp = `ur curl: get and send files and data over HTTP and HTTPS, as curl does

Takes curl's own words, prints what curl prints and ends with curl's statuses.
What a site sends comes as it is: files, APIs and headers. For the text of a web
page use ur fetch, which leaves the menus and the code out.

A request goes through your network's way out and never from this computer's own
address. An address of this computer or of the network it is in is reached from
here, and there alone -k takes any certificate. An agent's shell reads with ur
curl and sends nothing.

Options:
  <curl-argument>  curl's own words: options and addresses. ur curl --help all
      lists the options, and ur curl --manual says what is different here
  --network=<net>  which of your networks the request goes through, where this
      computer is in more than one; it goes before the other words

A file is one of this computer's, or one of your network's by its address,
ur://<network>/<repository>/<path>, or as ur bash has it, /evs/<name>/<path>. It
may stand wherever curl takes a file: -o, --output-dir, -T, -d @, -F name=@, -b,
-c, -H @ and -K.

Examples:
  ur curl -LO https://data.example/tides.csv
      the file, into the folder you are in
  ur curl -o ur://plum-home/notes/tides.csv https://data.example/tides.csv
      the file, into the repository notes
  ur curl -d @ur://plum-home/notes/order.json https://shop.example/orders
      sends a file of a repository with POST
  ur curl -sS -f https://api.example/status | jq .state
      status 22 where the site answers with an error

See also:
  ur fetch
  ur web-search
  ur bash
`

func init() {
	registerUrCommand(&urCommand{name: "curl", usage: urCurlUsage, summary: urCurlSummary, help: urCurlHelpText(), raw: runUrCurl})
}

func runUrCurl(ctx context.Context, cli *urCli, args []string) int {
	network := ""
	if 0 < len(args) {
		if name, ok := strings.CutPrefix(args[0], "--network="); ok {
			network, args = name, args[1:]
		} else if args[0] == "--network" && 1 < len(args) {
			network, args = args[1], args[2:]
		}
	}
	if len(args) == 1 && slices.Contains([]string{"-h", "--help", "-?", "--?"}, args[0]) {
		fmt.Fprintf(cli.stdout, "%s", urCurlHelpText())
		return urExitOk
	}
	callCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	networks := &urCurlNetworks{cli: cli, network: network, stop: stop, nameNetworks: map[string]*urCurlNetwork{}}
	own := networks.of(network)
	files := &urbash.CurlFiles{Own: &urLocalFiles{cli: cli}, Evs: own.files, Address: networks.address, Full: func(word string) string {
		name, err := cli.localFile(word)
		if err != nil {
			return word
		}
		return name
	}}
	status := curl.Run(callCtx, &curl.Args{
		Words: args, Files: files, Stdin: cli.stdin, Stdout: cli.stdout, Stderr: cli.stderr, Sender: own.script.webSender(),
		IsTerminal: cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal(),
	})
	lines := networks.save(callCtx)
	if ctx.Err() != nil {
		// ended from outside, which let go of what wasn't saved
		return urExitInterrupted
	}
	if callCtx.Err() != nil {
		lines = []string{context.Cause(callCtx).Error()}
	}
	if 0 < len(lines) {
		for _, line := range lines {
			fmt.Fprintf(cli.stderr, "curl: %s\n", line)
		}
		if status == int(curl.StatusOk) {
			status = int(curl.StatusWrite)
		}
	}
	return status
}

func urCurlHelpText() string {
	title, rest, _ := strings.Cut(urCurlHelp, "\n\n")
	return title + "\n\nUsage:\n" + urCurlUsage + "\n\n" + rest
}

// The networks whose files one call names.
type urCurlNetworks struct {
	cli *urCli
	// The call's own, "" for the one that this computer is in.
	network string
	// Ends the call, once the person said no to what it would replace.
	stop func(err error)

	stateLock    sync.Mutex
	nameNetworks map[string]*urCurlNetwork
}

type urCurlNetwork struct {
	script *urScript
	files  curl.Files
	save   func(ctx context.Context) error
}

func (self *urCurlNetworks) of(network string) *urCurlNetwork {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if made := self.nameNetworks[network]; made != nil {
		return made
	}
	script := self.cli.newScript(network, "", func(text string) { fmt.Fprintf(self.cli.stderr, "curl: in ur bash, %s\n", text) })
	settings, now := urbash.DefaultSettings(), self.cli.scriptNow()
	evs := urbash.NewEvsRoot(urbash.NewEvsFiles(script.evs, settings, now, self.stop), urbash.NewMailFiles(&urScriptMail{cli: self.cli, network: network}, settings, now))
	files, save := bash.NewTreeFiles(bash.DefaultSettings(), map[string]bash.Files{"evs": evs}, now).ForCommand()
	made := &urCurlNetwork{script: script, files: urbash.NewCurlFiles(files), save: save}
	self.nameNetworks[network] = made
	return made
}

// The files that have what an address names: those of its network, or of the call's own where the address leaves its
// network out.
func (self *urCurlNetworks) address(ctx context.Context, address string) (curl.Files, string, error) {
	name, network, ok := scriptevs.EvsPath(address)
	if !ok {
		return nil, "", errors.New("it names no file. An address is ur://<network>/<repository>/<file>")
	}
	named, own := self.of(network), self.of(self.network)
	_, err := named.script.evs.Repos(ctx)
	if err == nil {
		return named.files, name, nil
	}
	if name, ownErr := own.script.evs.AddressName(ctx, address); ownErr == nil {
		return own.files, name, nil
	}
	return nil, "", err
}

// Saves what the call wrote into the networks, or lets go of it where the call was ended. It answers a line for each file
// that couldn't be saved.
func (self *urCurlNetworks) save(ctx context.Context) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lines := []string{}
	for _, one := range self.nameNetworks {
		lines = append(lines, bash.ErrorLines(one.save(ctx))...)
	}
	slices.Sort(lines)
	return lines
}

// This computer's files for curl, by their names from the folder that ur was started in.
type urLocalFiles struct{ cli *urCli }

var _ curl.Files = (*urLocalFiles)(nil)

// Opens a file, and makes one with the rights that the person's own umask gives, as curl does.
func (self *urLocalFiles) Open(_ context.Context, word string, flag int) (curl.File, error) {
	name, err := self.cli.localFile(word)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(name, flag, 0o666)
	if err != nil {
		return nil, urLocalFileError(err)
	}
	return file, nil
}

func (self *urLocalFiles) Stat(_ context.Context, word string) (fs.FileInfo, error) {
	if word == "" {
		return nil, &fs.PathError{Op: "stat", Path: word, Err: fs.ErrNotExist}
	}
	name, err := self.cli.localFile(word)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(name)
	return info, urLocalFileError(err)
}

func (self *urLocalFiles) Mkdir(_ context.Context, word string) error {
	name, err := self.cli.localFile(word)
	if err != nil {
		return err
	}
	return urLocalFileError(os.Mkdir(name, 0o750))
}

// Curl takes away nothing but files, so no stream and no folder.
func (self *urLocalFiles) Remove(ctx context.Context, word string) error {
	info, err := self.Stat(ctx, word)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return &fs.PathError{Op: "remove", Path: word, Err: fs.ErrInvalid}
	}
	name, err := self.cli.localFile(word)
	if err != nil {
		return err
	}
	return urLocalFileError(os.Remove(name))
}

func (self *urLocalFiles) SetTime(_ context.Context, word string, changed time.Time) error {
	name, err := self.cli.localFile(word)
	if err != nil {
		return err
	}
	return urLocalFileError(os.Chtimes(name, changed, changed))
}

// A system's error in the words that a command has for it, which begin with a capital.
func urLocalFileError(err error) error {
	inner := (*fs.PathError)(nil)
	if !errors.As(err, &inner) {
		return err
	}
	for _, known := range []error{fs.ErrNotExist, fs.ErrExist, fs.ErrPermission} {
		if errors.Is(inner.Err, known) {
			return &fs.PathError{Op: inner.Op, Path: inner.Path, Err: known}
		}
	}
	text := inner.Err.Error()
	return &fs.PathError{Op: inner.Op, Path: inner.Path, Err: errors.New(strings.ToUpper(text[:1]) + text[1:])}
}

// The time that a script goes by.
func (self *urCli) scriptNow() func() time.Time {
	if self.settings.ScriptClock != nil {
		return self.settings.ScriptClock.Now
	}
	return sidecar.RealClock{}.Now
}
