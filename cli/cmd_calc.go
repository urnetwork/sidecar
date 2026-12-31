// ur calc at a terminal (package calc; CO-270): Excel formulas over the computer's own files, the network's by their ur://
// address or by the folder that ur bash has them in, and what is piped to it. In a script of ur bash it is urbash's, over
// the script's files. The network's files come from the daemon, which judges each call by the process that makes it.

package cli

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/calc"
	"github.com/urnetwork/sidecar/scriptevs"
	"github.com/urnetwork/sidecar/urbash"
)

func init() {
	registerUrCommand(&urCommand{
		name: "calc", usage: "  ur calc [--network=<net>] '<formula>' [<file>...] [--by <columns>]", summary: "Excel formulas for your files, columns by name, groups, and any CSV or piped table",
		raw: runUrCalc,
	})
}

func runUrCalc(ctx context.Context, cli *urCli, args []string) int {
	files := &urCalcFiles{cli: cli}
	if 0 < len(args) && strings.HasPrefix(args[0], "--network=") {
		files.network, args = strings.TrimPrefix(args[0], "--network="), args[1:]
	}
	clock := cli.scriptClock()
	ownZone := sync.OnceValues(func() (*time.Location, string) { return cli.scriptZone(ctx, files.network) })
	stdout, stderr := bytes.Buffer{}, bytes.Buffer{}
	calcArgs := &calc.Args{Words: args, Files: files, Stdout: &stdout, Stderr: &stderr, HasHeader: sidecar.ToolTableHasHeader,
		Now: func() time.Time {
			zone, _ := ownZone()
			return clock.Now().In(zone)
		},
		ZoneText: func() string {
			_, text := ownZone()
			return text
		}}
	if cli.stdinIsTerminal == nil || !cli.stdinIsTerminal() {
		calcArgs.Stdin = cli.stdin
	}
	status := calc.Run(ctx, calcArgs)
	// a cell is anybody's text, which a terminal takes no control from
	text := stdout.String()
	if cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal() {
		text = urTerminalText(text)
	}
	if _, err := io.WriteString(cli.stdout, text); err != nil {
		status = max(status, urExitFailed)
	}
	fmt.Fprint(cli.stderr, urTerminalText(stderr.String()))
	return status
}

// The computer's files and the network's.
type urCalcFiles struct {
	cli     *urCli
	network string
	// Nil until a word names one of them.
	evs *urbash.CalcFiles
}

func (self *urCalcFiles) Find(ctx context.Context, word string) (*calc.File, error) {
	name, network, isEvs := urEvsPath(word)
	if !isEvs {
		local, err := self.local(word)
		if err != nil {
			return nil, err
		}
		if info, err := os.Stat(local); err == nil {
			return &calc.File{Name: word, IsThere: true, IsFolder: info.IsDir()}, nil
		}
		if rest, ok := strings.CutPrefix(strings.TrimPrefix(word, "./"), "evs/"); ok {
			name, isEvs = "/evs/"+rest, true
		}
		if !isEvs {
			file := &calc.File{Name: word}
			entries, _ := os.ReadDir(filepath.Dir(local))
			for _, entry := range entries {
				file.Neighbours = append(file.Neighbours, entry.Name())
			}
			return file, nil
		}
	}
	if self.evs != nil && network != "" && network != self.network {
		return nil, fmt.Errorf("one network at a time")
	}
	if self.evs == nil {
		self.network = cmp.Or(network, self.network)
		evs := &scriptevs.Evs{
			Network: self.network, Ask: self.cli.confirmScriptChanges, Say: func(string) {},
			Call: func(ctx context.Context, method string, params any, result any) error {
				return self.cli.callDaemon(ctx, method, params, false, result)
			},
		}
		files := urbash.NewEvsFiles(evs, urbash.DefaultSettings(), time.Now, func(context.Context, error) {})
		self.evs = &urbash.CalcFiles{
			Files: bash.NewTreeFiles(bash.DefaultSettings(), map[string]bash.Files{"evs": files}, time.Now),
			Path:  func(name string) string { return name },
		}
	}
	return self.evs.Find(ctx, name)
}

// A word as the computer has the file, from the folder that ur was started in.
func (self *urCalcFiles) local(word string) (string, error) {
	if rest, ok := strings.CutPrefix(word, "~/"); ok {
		home, err := os.UserHomeDir()
		return filepath.Join(home, rest), err
	}
	if filepath.IsAbs(word) {
		return word, nil
	}
	folder, err := self.cli.cwd()
	return filepath.Join(folder, word), err
}

func (self *urCalcFiles) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	if self.evs != nil && strings.HasPrefix(name, "/evs/") {
		return self.evs.Open(ctx, name)
	}
	local, err := self.local(name)
	if err != nil {
		return nil, err
	}
	return os.Open(local)
}
