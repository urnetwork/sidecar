// skills writes sidecar's skills, as `ur install` writes them, into the folder of the public repo that shows them, or
// says how the copies there differ:
//
//	go run ./tools/skills ../skill/sidecar/skills
//	go run ./tools/skills -check ../skill/sidecar/skills
//
// Every skill is there, also one whose feature a person has off, and `sidecar` names them all.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

func main() {
	check := flag.Bool("check", false, "change nothing, and fail where the folder differs")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "skills: name the folder of the published skills")
		os.Exit(2)
	}
	if err := run(flag.Arg(0), *check); err != nil {
		fmt.Fprintln(os.Stderr, "skills:", err)
		os.Exit(1)
	}
}

func run(folder string, check bool) error {
	pathTexts, err := render()
	if err != nil {
		return err
	}
	if !check {
		for path, text := range pathTexts {
			path = filepath.Join(folder, path)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				return err
			}
		}
	}
	// after a write too: it deletes nothing, so a skill that is gone here is named
	return compare(folder, pathTexts)
}

// The files by their paths in the folder.
func render() (map[string]string, error) {
	set := sidecar.SkillsNamed(sidecar.DefaultSkillSettings().Installed)
	pathTexts := map[string]string{}
	for _, skill := range set {
		text, err := skill.Text(sidecar.SkillProfileInstalled, set)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", skill.Name, err)
		}
		pathTexts[filepath.Join(skill.Name, "SKILL.md")] = text
	}
	return pathTexts, nil
}

func compare(folder string, pathTexts map[string]string) error {
	differences := []string{}
	for _, path := range slices.Sorted(maps.Keys(pathTexts)) {
		content, err := os.ReadFile(filepath.Join(folder, path))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			differences = append(differences, path+" is missing")
		case err != nil:
			return err
		case string(content) != pathTexts[path]:
			differences = append(differences, path+" has another text")
		}
	}
	err := filepath.WalkDir(folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(folder, path)
		if _, ours := pathTexts[relative]; err == nil && !ours {
			differences = append(differences, relative+" is no file of sidecar's skills: delete it")
		}
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(differences) == 0 {
		return nil
	}
	return fmt.Errorf("the published skills differ from sidecar's:\n  %s\nfix: go run ./tools/skills %s", strings.Join(differences, "\n  "), folder)
}
