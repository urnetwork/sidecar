//go:build !ios_extension && !sidecar_http

// A library as a repository has it (DESIGN-COMPUTE §54.6), read before a first skill for it is written:
//
//	uses     a file of the repository's own that imports, calls or runs it. A manifest, a lockfile and a document that only
//	         name it are no use, and neither are the library's own files
//	tasks    the merged changes that touch such a file. The preview counts those that could be one; the run proves each
//	source   what the drafting model reads: the library's own folder where the repository holds it, else what the agents'
//	         enclave has installed, or a command's own help. Nothing is fetched
//
// All of it is the repository's or the library's data. Nothing in it is followed.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// One library among a repository's files.
type templateLibrary struct {
	name string
	// The name as a word of any text, and the ways code and scripts use it.
	word *regexp.Regexp
	use  *regexp.Regexp
	// What is the library itself in the repository: folders, each with a slash at its end, and single files.
	own []string
}

// A library by the name a person gave it, in files.
func newTemplateLibrary(name string, files map[string]string) *templateLibrary {
	const before, after = `(?:^|[^\pL\pN_-])`, `(?:$|[^\pL\pN_-])`
	quoted := regexp.QuoteMeta(name)
	library := &templateLibrary{name: name, word: regexp.MustCompile(`(?m)` + before + quoted + after)}
	library.use = library.word
	if strings.IndexFunc(name, func(r rune) bool {
		return r != '_' && !('a' <= r && r <= 'z') && !('A' <= r && r <= 'Z') && !('0' <= r && r <= '9')
	}) < 0 {
		// a plain word is often only a word, so it counts where code or a script would use it
		library.use = regexp.MustCompile(`(?m)` + strings.Join([]string{
			`^[^\n]*\b(?:import|from|require|include|use|using|crate|package)\b[^\n]*` + before + quoted + after,
			"[\"'`/]" + quoted + "[\"'`/]",
			`(?:^|[^\pL\pN_.-])` + quoted + `(?:\.|::|->|\()[\pL_]`,
			`(?:^[ \t@$>-]*(?:run:[ \t]*)?(?:sudo[ \t]+)?|(?:&&|\|\||[|;(])[ \t]*)` + quoted + `[ \t]+\S`,
		}, "|"))
	}
	library.own = templateLibraryOwn(name, files)
	return library
}

// The name a manifest gives the package of its folder, "" for a file that is none.
func templateManifestName(file, text string) string {
	line := func(pattern string) string {
		if found := regexp.MustCompile(pattern).FindStringSubmatch(text); found != nil {
			return found[1]
		}
		return ""
	}
	switch strings.ToLower(path.Base(file)) {
	case "go.mod":
		return line(`(?m)^module\s+"?([^\s"]+)`)
	case "cargo.toml", "pyproject.toml":
		return line(`(?m)^name\s*=\s*["']([^"']+)["']`)
	case "package.json":
		var manifest struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(text), &manifest) == nil {
			return manifest.Name
		}
	}
	return ""
}

// Where the repository holds the library itself: a package that a manifest names so, a copy of another's, a folder of
// that name, or a script. The whole repository is never one of its own libraries.
func templateLibraryOwn(name string, files map[string]string) []string {
	own := []string{}
	add := func(place string) {
		if place != "" && place != "." && place != "./" && !slices.Contains(own, place) {
			own = append(own, place)
		}
	}
	for file, text := range files {
		if declared := templateManifestName(file, text); declared != "" && declared == name {
			add(path.Dir(file) + "/")
		} else if inside, ok := strings.CutPrefix(name, declared+"/"); ok && declared != "" {
			// a package of the repository's own module
			if folder := path.Join(path.Dir(file), inside) + "/"; templatePath(strings.TrimSuffix(folder, "/")) {
				for other := range files {
					if strings.HasPrefix(other, folder) {
						add(folder)
						break
					}
				}
			}
		}
		folder := path.Dir(file)
		if stem := strings.TrimSuffix(path.Base(file), path.Ext(file)); stem == name && slices.Contains([]string{"bin", "scripts", "script", "tools", "cmd"}, path.Base(folder)) {
			add(file)
		}
		for ; folder != "."; folder = path.Dir(folder) {
			if folder == name || strings.HasSuffix(folder, "/"+name) {
				add(folder + "/")
			}
		}
	}
	slices.Sort(own)
	return own
}

// Whether a file is part of the library itself.
func (self *templateLibrary) owns(file string) bool {
	return slices.ContainsFunc(self.own, func(place string) bool {
		return place == file || strings.HasSuffix(place, "/") && strings.HasPrefix(file, place)
	})
}

// Whether a file declares or locks what a repository depends on.
func templateDependencyFile(file string) bool {
	leaf := strings.ToLower(path.Base(file))
	switch leaf {
	case "go.mod", "go.sum", "go.work", "go.work.sum", "package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock",
		"cargo.toml", "cargo.lock", "pyproject.toml", "uv.lock", "poetry.lock", "pdm.lock", "pipfile", "pipfile.lock", "setup.cfg", "gemfile", "gemfile.lock",
		"composer.json", "composer.lock", "package.resolved", "libs.versions.toml":
		return true
	}
	return strings.HasPrefix(leaf, "requirements") && strings.HasSuffix(leaf, ".txt")
}

// Whether a file of the repository's own uses the library.
func (self *templateLibrary) usedBy(file, text string) bool {
	switch strings.ToLower(path.Ext(file)) {
	case ".md", ".rst", ".txt":
		return false
	}
	return strings.Contains(text, self.name) && !templateDependencyFile(file) && !self.owns(file) && self.use.MatchString(text)
}

// Whether a repository uses the library at all, a manifest's word for it included.
func (self *templateLibrary) usedIn(files map[string]string) bool {
	for file, text := range files {
		if self.usedBy(file, text) || templateDependencyFile(file) && !self.owns(file) && strings.Contains(text, self.name) && self.word.MatchString(text) {
			return true
		}
	}
	return false
}

// Whether a merged change is work with the library: a file it changed used it before or after.
func (self *templateLibrary) changed(commit *templateHistoryCommit) bool {
	return slices.ContainsFunc(commit.files, func(file templateHistoryFile) bool {
		return self.usedBy(file.path, file.before) || self.usedBy(file.path, file.after)
	})
}

// The order a library's files are read in: what introduces it, then its code from the top down, then its other documents.
func templateLibraryRank(file string) int {
	leaf := strings.ToLower(path.Base(file))
	switch {
	case strings.HasPrefix(leaf, "readme"):
		return 0
	case strings.HasPrefix(leaf, "license"), strings.HasPrefix(leaf, "changelog"), strings.HasPrefix(leaf, "changes"):
		return 3
	}
	switch path.Ext(leaf) {
	case ".md", ".rst", ".txt":
		return 2
	}
	return 1
}

// The library's source from the repository's own files, "" where it isn't there. No file takes more than a quarter of the
// limit, so one long file leaves room for the others.
func (self *templateLibrary) source(files map[string]string, limit int) string {
	names := []string{}
	for file, text := range files {
		if self.owns(file) && !templateTestFile(file) && !templateDependencyFile(file) && programEvalDraftText(text, len(text)) {
			names = append(names, file)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(templateLibraryRank(a)-templateLibraryRank(b), strings.Count(a, "/")-strings.Count(b, "/"), strings.Compare(a, b))
	})
	var source strings.Builder
	for _, file := range names {
		part := "== " + file + " ==\n" + strings.TrimRight(templateEvalExcerpt(files[file], limit/4), "\n") + "\n\n"
		if limit < source.Len()+len(part) {
			break
		}
		source.WriteString(part)
	}
	return source.String()
}

// Prints an installed library's files, or a command's help, from a room with no network. Its first argument is the
// library and its second the most bytes. What isn't installed prints nothing.
const templateLibraryScript = `export LC_ALL=C
at=
if [ -f go.mod ] && command -v go >/dev/null; then
  at=$(go list -f '{{.Dir}}' "$1" 2>/dev/null) || at=$(go list -m -f '{{.Dir}}' "$1" 2>/dev/null)
fi
for folder in "node_modules/$1" "vendor/$1" "${VIRTUAL_ENV:-.venv}/src/$1"; do
  if [ -z "$at" ] && [ -d "$folder" ]; then at=$folder; fi
done
for python in .venv/bin/python python3; do
  if [ -z "$at" ] && command -v "$python" >/dev/null; then
    at=$("$python" -c 'import importlib.util, os, sys
found = importlib.util.find_spec(sys.argv[1])
origin = found.origin if found and found.has_location else ""
print(os.path.dirname(origin) if os.path.basename(origin or "") == "__init__.py" else origin or "")' "$1" 2>/dev/null)
  fi
done
if [ -z "$at" ]; then at=$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$1"-[0-9]* 2>/dev/null | tail -n 1); fi
{
  if [ -n "$at" ] && [ -e "$at" ]; then
    find -L "$at" -type f -size -256k \( -iname 'readme*' -o -name '*.md' -o -name '*.go' -o -name '*.py' -o -name '*.pyi' -o -name '*.ts' -o -name '*.js' -o -name '*.mjs' \
      -o -name '*.rs' -o -name '*.java' -o -name '*.kt' -o -name '*.swift' -o -name '*.rb' -o -name '*.sh' -o -name '*.h' -o -name '*.c' \) \
      ! -name '*_test.*' ! -name '*.test.*' ! -name '*.spec.*' ! -name '*.min.js' ! -path '*/node_modules/*/node_modules/*' ! -path '*/tests/*' ! -path '*/testdata/*' |
      awk -F/ '{ leaf = tolower($NF); kind = leaf ~ /^readme/ ? 0 : leaf ~ /\.md$/ ? 2 : 1; printf "%d %03d %s\n", kind, NF, $0 }' | sort | cut -d ' ' -f 3- |
      while IFS= read -r file; do
        name=${file#"$at"}
        printf '== %s ==\n' "${name#/}"
        head -c "$(($2 / 4))" -- "$file"
        printf '\n\n'
      done
  elif command -v -- "$1" >/dev/null; then
    printf '== %s --help ==\n' "$1"
    timeout 20 "$1" --help </dev/null 2>&1
  fi
} 2>/dev/null | head -c "$2"`

// The script for one library as one command line.
func templateLibraryCommand(library string, limit int) string {
	return "set -- " + importShellQuote(library) + " " + strconv.Itoa(limit) + "\n" + templateLibraryScript
}

// How many merged changes on the line from base back could be tasks: each has tests, code and a description. Their tests
// run nowhere here.
func (self *templateHistory) evalCount(ctx context.Context, base string, settings *ProgramTemplateEvalSettings) (int, error) {
	count, most := 0, min(settings.TaskMaxCount, templateMinedTaskCount)
	err := self.walk(ctx, base, settings.HistoryMaxAge, func(commit *templateHistoryCommit) (bool, error) {
		if self.only == nil || self.only(commit) {
			task, err := self.evalTask(ctx, commit, false, settings)
			if err != nil {
				return false, err
			}
			if task != nil {
				count++
			}
		}
		return count < most, nil
	})
	if errors.Is(err, errTemplateNoHistory) {
		return 0, nil
	}
	return count, err
}

// What was read of libraries last, each at one commit, which never changes. An install asks for the same one several
// times. Safe for concurrent use.
type programTemplateLibraryReads struct {
	stateLock sync.Mutex
	held      []programTemplateLibraryRead
}

// What was read of a library in a repository: whether the repository uses it, and how many tasks came of it.
type programTemplateLibraryRead struct {
	repository, base, library string
	used                      bool
	mined                     int
}

// How many readings are kept.
const templateLibraryReadCount = 8

// The reading of one library, by read where it isn't held.
func (self *programTemplateLibraryReads) at(repository, base, library string, read func() (bool, int, error)) (bool, int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, held := range self.held {
		if held.repository == repository && held.base == base && held.library == library {
			return held.used, held.mined, nil
		}
	}
	used, mined, err := read()
	if err != nil {
		return false, 0, err
	}
	self.held = append(self.held, programTemplateLibraryRead{repository: repository, base: base, library: library, used: used, mined: mined})
	self.held = self.held[max(len(self.held)-templateLibraryReadCount, 0):]
	return used, mined, nil
}

// See programTemplateTeachProvider. The history is read at the offer's own commit, and nothing of it runs: the run itself
// proves each task before it asks for money, and stops where too few are left.
func (self *programTemplateNative) TemplateLibrary(ctx context.Context, owner ProgramTemplateOwner, repository, base, task, library, model string) (ProgramTemplateTeachOffer, error) {
	none := ProgramTemplateTeachOffer{}
	place, err := self.place(ctx, repository)
	if err != nil {
		return none, err
	}
	harness, err := self.device.Harness()
	if err != nil {
		return none, err
	}
	drafter, err := harness.modelEntry(ctx, model)
	if err != nil {
		return none, err
	}
	// as the quote has it: the approval's own model on a runner, else the one the person's picks name
	measured := templateApproved(ctx).Model
	if measured == "" {
		if measured, err = self.model(ctx, task); err != nil {
			return none, err
		}
	}
	worker, err := harness.modelEntry(ctx, measured)
	if err != nil {
		return none, err
	}
	offer, limits := ProgramTemplateTeachOffer{Library: library}, self.settings.templateEval()
	offer.Used, offer.MinedCount, err = self.libraries.at(repository, base, library, func() (bool, int, error) {
		tree, err := self.repositories.tree(ctx, place, base)
		if err != nil {
			return false, 0, err
		}
		files, err := self.repositories.texts(ctx, place, tree, tree.names())
		if err != nil {
			return false, 0, err
		}
		found := newTemplateLibrary(library, files)
		if !found.usedIn(files) {
			return false, 0, nil
		}
		history := &templateHistory{settings: self.settings, only: found.changed, read: func(ctx context.Context, oid string) (string, []byte, error) {
			return self.repositories.object(ctx, place, oid)
		}}
		mined, err := history.evalCount(ctx, base, limits)
		return true, mined, err
	})
	if err != nil {
		return none, err
	}
	_, _, offer.RunNanoUsd = limits.price(worker.Entry)
	session := uint64(0)
	if harnessRunBudgetBinds(drafter.Entry) {
		_, _, session = limits.price(drafter.Entry)
	}
	// one skill, and a second try of it (ProgramEvalDraftSources.write)
	offer.DraftNanoUsd = templateDraftCents(2 * session)
	return offer, ctx.Err()
}

// What a run can't go on without, in words for the person.
func templateLibraryUnread(library string) string {
	return fmt.Sprintf("nothing of %s is in the agents' enclave, neither its source nor a command's help, so no skill can be written from it; nothing was measured", library)
}
