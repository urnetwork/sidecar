// knowncommands makes the list of package knowncommands from what two public package archives say of themselves:
//
//	go run ./tools/knowncommands -out knowncommands/names.gz <file>...
//
//	https://deb.debian.org/debian/dists/<release>/main/Contents-amd64.gz, and Contents-all.gz
//	https://formulae.brew.sh/api/internal/executables.txt
//
// Names alone are taken, and none that Debian or Homebrew doesn't have.
package main

import (
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// A name that a command has: what is stranger is no command that anybody types.
var nameForm = regexp.MustCompile(`^[A-Za-z0-9\[][A-Za-z0-9._+\[-]{0,39}$`)

var folders = []string{"bin", "sbin", "usr/bin", "usr/sbin", "usr/games"}

func main() {
	out := flag.String("out", "", "the list's file")
	flag.Parse()
	if err := run(*out, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "knowncommands:", err)
		os.Exit(1)
	}
}

func run(out string, sources []string) error {
	names := map[string]bool{}
	for _, source := range sources {
		if err := read(source, func(name string) {
			if nameForm.MatchString(name) {
				names[name] = true
			}
		}); err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
	}
	file, err := os.Create(out)
	if err != nil {
		return err
	}
	defer file.Close()
	writer, err := gzip.NewWriterLevel(file, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(writer, strings.Join(slices.Sorted(maps.Keys(names)), "\n")); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	fmt.Printf("%d names\n", len(names))
	return file.Close()
}

func read(source string, visit func(name string)) error {
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(source, ".gz") {
		if reader, err = gzip.NewReader(file); err != nil {
			return err
		}
	}
	lines := bufio.NewScanner(reader)
	lines.Buffer(nil, 16*1024*1024)
	for lines.Scan() {
		line := lines.Text()
		if strings.HasSuffix(source, ".gz") {
			// a file's path, then its packages
			full, _, _ := strings.Cut(line, " ")
			if slices.Contains(folders, path.Dir(full)) {
				visit(path.Base(full))
			}
			continue
		}
		// a formula, a colon and its commands
		if _, commands, ok := strings.Cut(line, ":"); ok {
			for _, name := range strings.Fields(commands) {
				visit(name)
			}
		}
	}
	return lines.Err()
}
