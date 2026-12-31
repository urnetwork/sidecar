package urbash

import (
	"cmp"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/calc"
	"mvdan.cc/sh/v3/syntax"
)

// calc in a script (package calc; CO-270): over the script's own files, with what is piped to it as a table. It is there as
// calc and as ur calc. zoneText says whose the zone is of a script that names none, and printed hears of its tables.
func calcCommand(hasHeader func(rows [][]string) (named bool, told bool), zoneText func() string, printed func(table *calc.Printed)) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		args := &calc.Args{Words: call.Args, Files: &CalcFiles{Files: call.Files, Path: call.Path}, Stdout: call.Stdout, Stderr: call.Stderr, HasHeader: hasHeader, Now: call.Now, Printed: printed}
		if call.Env("TZ") == "" {
			args.ZoneText = zoneText
		}
		if call.HasInput() {
			args.Stdin = call.Stdin
		}
		return calc.Run(ctx, args)
	}
}

// ur, whose calc is the one here, which reads the script's files as they are and not as they were saved.
func withCalc(ur bash.Command, calc bash.Command) bash.Command {
	return func(ctx context.Context, call *bash.Call) int {
		if len(call.Args) == 0 || call.Args[0] != "calc" {
			return ur(ctx, call)
		}
		inner := *call
		inner.Args = call.Args[1:]
		return calc(ctx, &inner)
	}
}

// A script's files for calc: /evs and /tmp.
type CalcFiles struct {
	Files bash.Files
	// A name as Files takes it, from where the caller stands.
	Path func(name string) string
}

// Finds the file that a word names, however it is written: from the script's folder or the root, with /evs before it, as
// evs/notes/a.csv or /notes/a.csv, or by its ur:// url, with its network or without. It is named as the root has it.
func (self *CalcFiles) Find(ctx context.Context, word string) (*calc.File, error) {
	names := []string{}
	if rest, ok := strings.CutPrefix(word, "ur://"); ok {
		names = append(names, "/evs/"+rest)
		if _, inner, ok := strings.Cut(rest, "/"); ok {
			names = append(names, "/evs/"+inner)
		}
	} else {
		names = append(names, self.Path(word))
		if !strings.HasPrefix(word, "/evs/") && !strings.HasPrefix(word, "/tmp/") {
			rest := strings.TrimPrefix(strings.TrimPrefix(word, "./"), "/")
			if rest, ok := strings.CutPrefix(rest, "evs/"); ok {
				names = append(names, "/evs/"+rest)
			} else if strings.HasPrefix(word, "/") {
				names = append(names, "/evs/"+rest)
			}
		}
	}
	var refused error
	for _, name := range names {
		name = path.Clean(name)
		info, err := self.Files.Stat(ctx, name)
		if err == nil {
			return &calc.File{Name: name, IsThere: true, IsFolder: info.IsDir()}, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			refused = cmp.Or(refused, plainError(name, err))
		}
	}
	if refused != nil {
		return nil, refused
	}
	file := &calc.File{Name: path.Clean(names[0])}
	for _, name := range names {
		entries, err := self.Files.ReadDir(ctx, path.Dir(path.Clean(name)))
		for _, entry := range entries {
			file.Neighbours = append(file.Neighbours, entry.Name())
		}
		if err == nil && 0 < len(entries) {
			file.Name = path.Clean(name)
			break
		}
	}
	return file, nil
}

func (self *CalcFiles) Open(ctx context.Context, name string) (io.ReadCloser, error) {
	file, err := self.Files.Open(ctx, name, os.O_RDONLY)
	if err != nil {
		return nil, plainError("", err)
	}
	return file, nil
}

// An error without the name of the step that it came at.
func plainError(name string, err error) error {
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		err = inner.Err
	}
	if name == "" {
		return err
	}
	return errors.New(bash.ShownName(name) + ": " + err.Error())
}

var bareCalc = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?m)(?:^|[\s;|&(])calc\s+(?:--?[\w-]+\s+)*[^\s'"|;&]*\(`)
})

// What a script that isn't one may be told: an expression's brackets are the shell's own where nothing quotes them.
func calcHint(script string) string {
	if !bareCalc().MatchString(script) {
		return ""
	}
	if _, err := syntax.NewParser().Parse(strings.NewReader(script), ""); err == nil {
		return ""
	}
	return "ur calc: put the expression in single quotes, as in: ur calc 'sum(price)' orders.csv\n"
}
