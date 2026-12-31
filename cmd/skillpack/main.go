//go:build !js

// skillpack makes the library of public skills that agents search on the device (DESIGN-COMPUTE §60.4; package skillpack),
// for a stage of build/all/run.sh:
//
//	go run ./cmd/skillpack build -source <SkillHub> -commit <commit> -state <folder> -out <new folder> [-accept <change>]
//	go run ./cmd/skillpack published -state <folder> -out <the same folder>
//
// build reads SkillHub's folder and writes both kinds of the pack, their chunk indexes and the statement for the release
// keys to sign. It writes nothing where the skills are the ones that are published. A change past the limits is held: it
// says what changed and by which name a rerun accepts it, that change and no other.
//
// published takes note of the pack in the out folder as the one in force, once it is.
//
// The state folder is kept between builds:
//
//	standing.json   the names and digests of the pack in force, and its counter
//	verdicts.json   what the scan said of each skill, by its digest. A person clears a flagged one by a date in "cleared"
//	withdrawn.txt   the names or digests of skills that must go, one a line, with why after a #
//
// exit: 0 done, 1 failed, 3 nothing changed, 4 held

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/skillpack"
)

const (
	exitDone    = 0
	exitFailed  = 1
	exitNothing = 3
	exitHeld    = 4
)

// Small enough that a phone's connection that drops loses little.
const chunkByteCount = 4 * 1024 * 1024

const (
	standingName  = "standing.json"
	verdictsName  = "verdicts.json"
	withdrawnName = "withdrawn.txt"
	statementName = "statement"
	leftOutName   = "left-out.json"
)

func main() {
	code, err := run(os.Args[1:], os.Stdout, time.Now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skillpack:", err)
	}
	os.Exit(code)
}

func run(arguments []string, out io.Writer, now func() time.Time) (int, error) {
	if len(arguments) == 0 {
		return exitFailed, errors.New("build or published")
	}
	flags := flag.NewFlagSet("skillpack "+arguments[0], flag.ContinueOnError)
	source := flags.String("source", "", "SkillHub's folder")
	commit := flags.String("commit", "", "the commit it is of")
	state := flags.String("state", "", "the folder that is kept between builds")
	output := flags.String("out", "", "a new folder for the pack")
	accept := flags.String("accept", "", "the change that a person accepts though it is held")
	if err := flags.Parse(arguments[1:]); err != nil {
		return exitFailed, err
	}
	if *state == "" || *output == "" {
		return exitFailed, errors.New("-state or -out is missing")
	}
	switch arguments[0] {
	case "build":
		if *source == "" || *commit == "" {
			return exitFailed, errors.New("-source or -commit is missing")
		}
		return build(os.DirFS(*source), *commit, *state, *output, *accept, out, now)
	case "published":
		return exitDone, published(*state, *output)
	}
	return exitFailed, fmt.Errorf("%s is no command: build or published", arguments[0])
}

// What the scan said of a skill, by its digest.
type verdict struct {
	Name string `json:"name"`
	// The pack that was being made when the scan first saw it: a flagged one counts as new for that pack alone, however
	// often its build is held and run again.
	Counter uint64 `json:"counter"`
	// The file and what it holds, "" for nothing.
	Flag string `json:"flag,omitempty"`
	// The date a person read it and let it in, written by hand.
	Cleared string `json:"cleared,omitempty"`
}

func build(source fs.FS, commit string, state string, output string, accept string, out io.Writer, now func() time.Time) (int, error) {
	settings := skillpack.DefaultSettings()
	standing, err := readJson[*skillpack.Catalog](filepath.Join(state, standingName))
	if err != nil {
		return exitFailed, err
	}
	digestVerdicts, err := readJson[map[string]*verdict](filepath.Join(state, verdictsName))
	if err != nil {
		return exitFailed, err
	}
	if digestVerdicts == nil {
		digestVerdicts = map[string]*verdict{}
	}
	withdrawn, err := readWithdrawn(filepath.Join(state, withdrawnName))
	if err != nil {
		return exitFailed, err
	}
	read, leftOut, err := skillpack.ReadSource(source, settings, withdrawn)
	if err != nil {
		return exitFailed, err
	}
	counter := uint64(1)
	if standing != nil {
		counter = standing.Counter + 1
	}
	skills, flaggedCount := []*skillpack.SourceSkill{}, 0
	for _, skill := range read {
		said := digestVerdicts[skill.Digest]
		if said == nil {
			said = &verdict{Name: skill.Name, Counter: counter, Flag: scan(skill)}
			digestVerdicts[skill.Digest] = said
		}
		if said.Flag == "" || said.Cleared != "" {
			skills = append(skills, skill)
			continue
		}
		leftOut = append(leftOut, &skillpack.LeftOut{Name: skill.Name, Repository: skill.Repository, Reason: skillpack.LeftOutFlagged, Detail: said.Flag, Digest: skill.Digest})
		if said.Counter == counter {
			flaggedCount += 1
		}
	}
	// a verdict is kept once it is given, whatever becomes of the pack
	if err := writeJson(filepath.Join(state, verdictsName), digestVerdicts); err != nil {
		return exitFailed, err
	}
	catalog := skillpack.NewCatalog(skills, counter, commit)
	change := skillpack.Compare(standing, catalog, flaggedCount)
	if change.IsNothing() {
		fmt.Fprintf(out, "The skill library is as it was: %d skills of SkillHub %s.\n", len(skills), commit)
		return exitNothing, nil
	}
	fmt.Fprintf(out, "The skill library changes: %s. %d skills of SkillHub %s, %d left out.\n", change, len(skills), commit, len(leftOut))
	if why := change.Held(settings); why != "" && accept != change.Id {
		fmt.Fprintf(out, "It is held, because %s. Nothing is published, and the last pack stays.\n", why)
		for _, list := range []struct {
			is    string
			names []string
		}{{"added", change.Added}, {"changed", change.Changed}, {"removed", change.Removed}} {
			if 0 < len(list.names) {
				fmt.Fprintf(out, "  %s: %s\n", list.is, few(list.names, 20))
			}
		}
		fmt.Fprintf(out, "To accept this change and no other: -accept %s\n", change.Id)
		return exitHeld, nil
	}
	if err := os.MkdirAll(output, 0o755); err != nil {
		return exitFailed, err
	}
	licenses, err := fs.Sub(source, "licenses")
	if err != nil {
		return exitFailed, err
	}
	statement := &skillpack.Statement{Format: skillpack.StatementFormat, Counter: counter, MadeMillis: now().UnixMilli(), Commit: commit, SkillCount: len(skills)}
	for _, kind := range []string{skillpack.KindFull, skillpack.KindText} {
		file, err := writePack(output, catalog, skills, licenses, kind, settings)
		if err != nil {
			return exitFailed, err
		}
		statement.Files = append(statement.Files, file)
		fmt.Fprintf(out, "  %s: %.1f MB, sha256 %s\n", kind, float64(file.ByteCount)/1e6, file.Sha256)
	}
	encoded, err := statement.Encode(settings)
	if err != nil {
		return exitFailed, err
	}
	err = errors.Join(
		writeJson(filepath.Join(output, standingName), named(catalog)), writeJson(filepath.Join(output, leftOutName), leftOut),
		// last, so that a folder with a statement is whole
		os.WriteFile(filepath.Join(output, statementName), encoded, 0o644))
	if err != nil {
		return exitFailed, err
	}
	fmt.Fprintf(out, "  the statement to sign: %s\n", filepath.Join(output, statementName))
	return exitDone, nil
}

// The first thing that a file of the skill holds and shouldn't, with the file, "" for nothing.
func scan(skill *skillpack.SourceSkill) string {
	for _, file := range skill.Files {
		if flag := sidecar.SkillFileFlag(file.Path, skill.PathContents[file.Path]); flag != "" {
			return file.Path + ": " + flag
		}
	}
	return ""
}

// Writes a pack's file and its chunk index, by the names that they are published under.
func writePack(output string, catalog *skillpack.Catalog, skills []*skillpack.SourceSkill, licenses fs.FS, kind string, settings *skillpack.Settings) (*skillpack.StatementFile, error) {
	content := &bytes.Buffer{}
	if err := skillpack.Write(content, catalog, skills, licenses, kind, settings); err != nil {
		return nil, err
	}
	index, err := sidecar.InferModelIndexBuild(bytes.NewReader(content.Bytes()), chunkByteCount, sidecar.DefaultInferSettings())
	if err != nil {
		return nil, err
	}
	file := &skillpack.StatementFile{Kind: kind, ByteCount: index.ByteCount(), Sha256: index.FileSha256(), IndexSha256: index.IndexSha256()}
	return file, errors.Join(
		os.WriteFile(filepath.Join(output, file.Sha256), content.Bytes(), 0o644),
		os.WriteFile(filepath.Join(output, file.Sha256+".index"), index.Bytes(), 0o644))
}

// The catalog with names and digests alone, which is all that the next build compares with.
func named(catalog *skillpack.Catalog) *skillpack.Catalog {
	short := &skillpack.Catalog{Format: catalog.Format, Counter: catalog.Counter, Commit: catalog.Commit}
	for _, skill := range catalog.Skills {
		short.Skills = append(short.Skills, &skillpack.Skill{Name: skill.Name, Digest: skill.Digest})
	}
	return short
}

func published(state string, output string) error {
	next, err := readJson[*skillpack.Catalog](filepath.Join(output, standingName))
	if err != nil {
		return err
	}
	if next == nil {
		return fmt.Errorf("%s has no pack", output)
	}
	standing, err := readJson[*skillpack.Catalog](filepath.Join(state, standingName))
	if err != nil {
		return err
	}
	if standing != nil && next.Counter <= standing.Counter {
		return fmt.Errorf("pack %d is in force, and %s has %d", standing.Counter, output, next.Counter)
	}
	return writeJson(filepath.Join(state, standingName), next)
}

func few(names []string, count int) string {
	if len(names) <= count {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:count], ", "), len(names)-count)
}

func readWithdrawn(name string) ([]string, error) {
	content, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	withdrawn := []string{}
	for _, line := range strings.Split(string(content), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" && !slices.Contains(withdrawn, line) {
			withdrawn = append(withdrawn, line)
		}
	}
	return withdrawn, err
}

// The file's value, its zero for a file that isn't there.
func readJson[T any](name string) (value T, err error) {
	content, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return value, nil
	}
	if err != nil {
		return value, err
	}
	if err := json.Unmarshal(content, &value); err != nil {
		return value, fmt.Errorf("%s: %w", name, err)
	}
	return value, nil
}

func writeJson(name string, value any) error {
	content, err := json.MarshalIndent(value, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(content, '\n'), 0o644)
}
