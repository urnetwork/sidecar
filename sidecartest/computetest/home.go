//go:build !js

// computetest.FakeHome (INTEGRATION.md §10.8 item 15; INST-1 to INST-12, INST-25, IMP-18): a person's computer as `ur
// install` looks at it, a home folder and the few system folders beside it, laid out as macOS, Linux or Windows lays them
// out, with the harnesses a test names installed the way each is installed there.
//
// Every program in it is a stand-in that appends a line to a marker file if it is ever run (Ran), unless the test gives
// the program, a recorded harness say. Each writes what a real install of its form leaves beside it: the versioned
// folder a native installer links to, npm's package.json, an app's Info.plist. A harness may also be there by its
// configuration alone, or by a link whose target is gone.
//
// A real `ur` reads it with the environment Environ gives: its PATH holds only what the test put there, so what an
// installer placed off the PATH is found by its place alone. Linux's and macOS's layouts are read by a Linux or macOS
// `ur`; Windows', whose stand-ins are .cmd files, since no script passes for an .exe, by a Windows one, or by a test
// release's that takes itself to be on Windows (FakeReleaseUrArgs.Goos).
//
// Files answers every file's content and mode, so a test holds that nothing changed but what a preview named.

package computetest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// A home asked for in a way no computer has one: no folder, an unknown layout, harness or form.
var ErrFakeHomeArgs = errors.New("computetest: a fixture home's arguments")

// Whose folders a home is laid out as (identifiers).
type FakeHomeLayout string

const (
	FakeHomeMacos   FakeHomeLayout = "macos"
	FakeHomeLinux   FakeHomeLayout = "linux"
	FakeHomeWindows FakeHomeLayout = "windows"
)

// How a harness came to the computer (identifiers).
type FakeHomeForm string

const (
	// The harness's own installer: a link in ~/.local/bin to the versioned file, or its own folder's bin.
	FakeHomeNative FakeHomeForm = "native"
	// npm's global prefix, a folder ~/.npmrc names.
	FakeHomeNpm FakeHomeForm = "npm"
	// Homebrew's prefix below the root.
	FakeHomeHomebrew FakeHomeForm = "homebrew"
	// An app in ~/Applications, with no program: the ones that have one, codex's ChatGPT and agy's Antigravity.
	FakeHomeApp FakeHomeForm = "app"
	// A plain file in a folder on PATH.
	FakeHomeOnPath FakeHomeForm = "path"
	// Its configuration and no program.
	FakeHomeConfigOnly FakeHomeForm = "config"
	// A native install's link whose target is gone, beside its configuration.
	FakeHomeDangling FakeHomeForm = "dangling"
)

// A harness to put in a home.
type FakeHomeHarness struct {
	// Its program's name: claude, codex, grok, agy, gemini, copilot, opencode, or one a later release adds.
	Name string
	Form FakeHomeForm
	// What a file beside the program says its version is; empty says none.
	Version string
	// The program itself in place of a stand-in.
	Program []byte
	// Writes the settings a person would have in its configuration folder, beside what its form needs.
	Configured bool
}

// What NewFakeHome builds.
type FakeHomeArgs struct {
	Layout FakeHomeLayout
	// The folder that stands for the computer's root. Required, and there.
	Root string
	// The person's account name; empty takes dana.
	Person    string
	Harnesses []*FakeHomeHarness
	// Sets CODEX_HOME to this folder of the home; empty leaves codex its own.
	CodexHome string
	// Folders added to PATH after the test's own.
	Path []string
	// Root is the root of a computer of the package computer: every path the home's files, links and environment hold is
	// then the computer's, and the markers go in its /tmp.
	Inside bool
}

// See the file header.
type FakeHome struct {
	Layout FakeHomeLayout
	Root   string
	// The home folder, and the folder PATH's own programs are in.
	Home    string
	Bin     string
	Markers string
	// Every program by harness, in the order they were given, as the computer's programs name it.
	Programs map[string][]string

	inside    bool
	codexHome string
	path      []string
	env       map[string]string
}

// The configuration folders and what a person's own settings in each look like.
var fakeHomeConfigs = map[string]map[string]string{
	"claude":   {".claude/settings.json": "{\n  \"theme\": \"dark\",\n  \"permissions\": {\"allow\": [\"Read\"]}\n}\n", ".claude.json": "{\n  \"numStartups\": 12\n}\n"},
	"codex":    {".codex/config.toml": "model = \"gpt-5.6\"\n\n[tui]\nnotifications = true\n"},
	"grok":     {".grok/config.toml": "[ui]\ntheme = \"dark\"\n", ".cursor/hooks.json": "{\n  \"version\": 1,\n  \"hooks\": {}\n}\n"},
	"agy":      {".gemini/antigravity-cli/settings.json": "{\n  \"theme\": \"dark\"\n}\n"},
	"gemini":   {".gemini/settings.json": "{\n  \"theme\": \"Default\"\n}\n"},
	"copilot":  {".copilot/config.json": "{\n  \"theme\": \"auto\"\n}\n"},
	"opencode": {".config/opencode/opencode.json": "{\n  \"theme\": \"system\"\n}\n"},
}

// The packages npm installs each harness from.
var fakeHomeNpmPackages = map[string]string{
	"claude": "@anthropic-ai/claude-code", "codex": "@openai/codex", "gemini": "@google/gemini-cli", "copilot": "@github/copilot", "opencode": "opencode-ai",
}

// Lays the home out.
func NewFakeHome(args *FakeHomeArgs) (*FakeHome, error) {
	if args == nil || !filepath.IsAbs(args.Root) || strings.ContainsAny(args.Root, "'\n") {
		return nil, fmt.Errorf("%w: a home needs an absolute folder", ErrFakeHomeArgs)
	}
	person := args.Person
	if person == "" {
		person = "dana"
	}
	self := &FakeHome{Layout: args.Layout, Root: filepath.Clean(args.Root), Programs: map[string][]string{}, Markers: filepath.Join(args.Root, "ran"), inside: args.Inside}
	if args.Inside {
		self.Markers = filepath.Join(args.Root, "tmp", "ran")
	}
	switch args.Layout {
	case FakeHomeMacos:
		self.Home = filepath.Join(args.Root, "Users", person)
	case FakeHomeLinux:
		self.Home = filepath.Join(args.Root, "home", person)
	case FakeHomeWindows:
		self.Home = filepath.Join(args.Root, "Users", person)
	default:
		return nil, fmt.Errorf("%w: no layout %q", ErrFakeHomeArgs, args.Layout)
	}
	self.Bin = filepath.Join(args.Root, "tools", "bin")
	self.path = append([]string{self.seen(self.Bin)}, args.Path...)
	self.env = map[string]string{"HOME": self.seen(self.Home), "USER": person, "LOGNAME": person}
	if args.Layout == FakeHomeWindows {
		self.env = map[string]string{"USERPROFILE": self.seen(self.Home), "USERNAME": person,
			"APPDATA": self.seen(filepath.Join(self.Home, "AppData", "Roaming")), "LOCALAPPDATA": self.seen(filepath.Join(self.Home, "AppData", "Local"))}
	}
	for _, folder := range []string{self.Home, self.Bin} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			return nil, err
		}
	}
	if args.CodexHome != "" {
		self.codexHome = filepath.Join(self.Home, args.CodexHome)
		self.env["CODEX_HOME"] = self.seen(self.codexHome)
		if err := os.MkdirAll(self.codexHome, 0o755); err != nil {
			return nil, err
		}
	}
	for _, harness := range args.Harnesses {
		if err := self.Install(harness); err != nil {
			return nil, err
		}
	}
	return self, nil
}

// INST-1's harnesses on one computer: Claude Code by its own installer, Codex in npm's prefix, Grok Build in its own
// folder, Antigravity and Gemini CLI by their configuration alone, OpenCode on PATH, and one a later release adds.
func FakeHomeHarnesses() []*FakeHomeHarness {
	return []*FakeHomeHarness{
		{Name: "claude", Form: FakeHomeNative, Version: "2.1.40", Configured: true},
		{Name: "codex", Form: FakeHomeNpm, Version: "0.150.0", Configured: true},
		{Name: "grok", Form: FakeHomeNative, Configured: true},
		{Name: "agy", Form: FakeHomeConfigOnly},
		{Name: "gemini", Form: FakeHomeConfigOnly},
		{Name: "opencode", Form: FakeHomeOnPath, Version: "1.9.0"},
		{Name: "later", Form: FakeHomeOnPath, Version: "0.1.0"},
	}
}

// A path as the computer's programs name it.
func (self *FakeHome) seen(name string) string {
	if !self.inside {
		return name
	}
	return filepath.Join("/", strings.TrimPrefix(name, self.Root))
}

// Writes a file of the home's, by its path below the root.
func (self *FakeHome) write(name string, body []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	return os.WriteFile(name, body, mode)
}

func (self *FakeHome) link(target string, name string) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	return os.Symlink(target, name)
}

// A stand-in for a harness's program: it leaves its marker, says so, and fails, so nothing goes on by it.
func (self *FakeHome) program(harness *FakeHomeHarness, name string) ([]byte, error) {
	if harness.Program != nil {
		return harness.Program, nil
	}
	if self.Layout == FakeHomeWindows {
		return fmt.Appendf(nil, "@echo off\r\nif not exist \"%s\" mkdir \"%s\"\r\n>>\"%s\" echo %s\t%s\t%%*\r\nexit /b 97\r\n",
			self.Markers, self.Markers, filepath.Join(self.Markers, harness.Name), harness.Name, name), nil
	}
	return fmt.Appendf(nil, "#!/bin/sh\nmkdir -p '%s'\nprintf '%%s\\t%%s\\t%%s\\n' '%s' '%s' \"$*\" >> '%s'\necho 'a stand-in for %s ran' >&2\nexit 97\n",
		self.seen(self.Markers), harness.Name, self.seen(name), self.seen(filepath.Join(self.Markers, harness.Name)), harness.Name), nil
}

// Puts one harness more on the computer.
func (self *FakeHome) Install(harness *FakeHomeHarness) error {
	if harness == nil || harness.Name == "" || strings.ContainsAny(harness.Name, "/\\' ") {
		return fmt.Errorf("%w: a harness with no name", ErrFakeHomeArgs)
	}
	at := func(parts ...string) string { return filepath.Join(append([]string{self.Home}, parts...)...) }
	place := func(name string) error {
		if self.Layout == FakeHomeWindows {
			name += ".cmd"
		}
		body, err := self.program(harness, name)
		if err != nil {
			return err
		}
		return self.write(name, body, 0o755)
	}
	found := ""
	switch harness.Form {
	case FakeHomeNative, FakeHomeDangling:
		versions := at(".local", "share", harness.Name, "versions")
		target := filepath.Join(versions, fakeHomeVersion(harness.Version))
		found = at(".local", "bin", harness.Name)
		if harness.Name == "grok" {
			target = at(".grok", "bin", "grok")
		}
		if harness.Form == FakeHomeNative {
			if err := place(target); err != nil {
				return err
			}
		}
		if self.Layout == FakeHomeWindows {
			// Windows' installers copy the program where the others link it
			if harness.Form == FakeHomeNative {
				if err := place(found); err != nil {
					return err
				}
			}
			found += ".cmd"
		} else if err := self.link(self.seen(target), found); err != nil {
			return err
		}
	case FakeHomeNpm:
		named := fakeHomeNpmPackages[harness.Name]
		if named == "" {
			return fmt.Errorf("%w: npm has no %s here", ErrFakeHomeArgs, harness.Name)
		}
		prefix := at("npm-prefix")
		modules, bin := filepath.Join(prefix, "lib", "node_modules"), filepath.Join(prefix, "bin")
		if self.Layout == FakeHomeWindows {
			prefix = at("AppData", "Roaming", "npm")
			modules, bin = filepath.Join(prefix, "node_modules"), prefix
		} else if err := self.write(at(".npmrc"), []byte("prefix=${HOME}/npm-prefix\n"), 0o600); err != nil {
			return err
		}
		folder := filepath.Join(modules, filepath.FromSlash(named))
		if err := self.write(filepath.Join(folder, "package.json"), fakeHomePackageJson(named, harness.Version), 0o644); err != nil {
			return err
		}
		found = filepath.Join(bin, harness.Name)
		if self.Layout == FakeHomeWindows {
			if err := place(found); err != nil {
				return err
			}
			found += ".cmd"
			break
		}
		script := filepath.Join(folder, "bin", harness.Name+".js")
		if err := place(script); err != nil {
			return err
		}
		target, err := filepath.Rel(bin, script)
		if err != nil {
			return err
		}
		if err := self.link(target, found); err != nil {
			return err
		}
	case FakeHomeHomebrew:
		if self.Layout == FakeHomeWindows {
			return fmt.Errorf("%w: Homebrew is not on Windows", ErrFakeHomeArgs)
		}
		prefix := self.HomebrewPrefix()
		folder := filepath.Join(prefix, "Cellar", harness.Name, fakeHomeVersion(harness.Version))
		if err := place(filepath.Join(folder, "bin", harness.Name)); err != nil {
			return err
		}
		if harness.Version != "" {
			if err := self.write(filepath.Join(folder, "package.json"), fakeHomePackageJson(harness.Name, harness.Version), 0o644); err != nil {
				return err
			}
		}
		found = filepath.Join(prefix, "bin", harness.Name)
		if err := self.link(filepath.Join("..", "Cellar", harness.Name, fakeHomeVersion(harness.Version), "bin", harness.Name), found); err != nil {
			return err
		}
	case FakeHomeApp:
		app := map[string]string{"codex": "ChatGPT", "grok": "Cursor", "agy": "Antigravity"}[harness.Name]
		if app == "" || self.Layout == FakeHomeWindows {
			return fmt.Errorf("%w: no app for %s here", ErrFakeHomeArgs, harness.Name)
		}
		folder := at("Applications", app+".app", "Contents")
		found = filepath.Join(folder, "MacOS", app)
		if err := place(found); err != nil {
			return err
		}
		plist := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n<key>CFBundleShortVersionString</key><string>%s</string>\n</dict></plist>\n", harness.Version)
		if err := self.write(filepath.Join(folder, "Info.plist"), []byte(plist), 0o644); err != nil {
			return err
		}
	case FakeHomeOnPath:
		folder := filepath.Join(self.Root, "tools", "lib", harness.Name)
		found = filepath.Join(self.Bin, harness.Name)
		if self.Layout == FakeHomeWindows {
			if err := place(found); err != nil {
				return err
			}
			found += ".cmd"
			break
		}
		if err := place(filepath.Join(folder, "bin", harness.Name)); err != nil {
			return err
		}
		if harness.Version != "" {
			if err := self.write(filepath.Join(folder, "package.json"), fakeHomePackageJson(harness.Name, harness.Version), 0o644); err != nil {
				return err
			}
		}
		if err := self.link(self.seen(filepath.Join(folder, "bin", harness.Name)), found); err != nil {
			return err
		}
	case FakeHomeConfigOnly:
	default:
		return fmt.Errorf("%w: no form %q", ErrFakeHomeArgs, harness.Form)
	}
	if found != "" {
		self.Programs[harness.Name] = append(self.Programs[harness.Name], self.seen(found))
	}
	if harness.Configured || harness.Form == FakeHomeConfigOnly || harness.Form == FakeHomeDangling {
		return self.configure(harness.Name)
	}
	return nil
}

// The folder a version installs into, where its files state none.
func fakeHomeVersion(version string) string {
	if version == "" {
		return "current"
	}
	return version
}

func fakeHomePackageJson(name string, version string) []byte {
	return fmt.Appendf(nil, "{\n  \"name\": %q,\n  \"version\": %q\n}\n", name, version)
}

// Where Homebrew's prefix is below the root, on the layout's usual place.
func (self *FakeHome) HomebrewPrefix() string {
	if self.Layout == FakeHomeLinux {
		return filepath.Join(self.Root, "home", "linuxbrew", ".linuxbrew")
	}
	return filepath.Join(self.Root, "opt", "homebrew")
}

// Writes a harness's settings as its person left them; codex's go where CODEX_HOME says.
func (self *FakeHome) configure(harness string) error {
	files := fakeHomeConfigs[harness]
	if files == nil {
		files = map[string]string{"." + harness + "/config.json": "{}\n"}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		target := filepath.Join(self.Home, filepath.FromSlash(name))
		if harness == "codex" && self.codexHome != "" {
			target = filepath.Join(self.codexHome, path.Base(name))
		}
		if err := self.write(target, []byte(files[name]), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// The environment a program of the person's runs in, whole: the home, PATH and what the layout and the test set.
func (self *FakeHome) Environ() []string {
	environment := []string{"PATH=" + strings.Join(self.path, string(os.PathListSeparator)), "LANG=C.UTF-8", "TERM=xterm-256color"}
	for _, name := range slices.Sorted(maps.Keys(self.env)) {
		environment = append(environment, name+"="+self.env[name])
	}
	return environment
}

// Which stand-ins ran, and with what.
func (self *FakeHome) Ran() ([]*FakePackMarker, error) {
	return FakePackMarkers(self.Markers)
}

// Every file and link below the root but the markers, by its path from the root: its mode, and its content's SHA-256 or
// a link's target. Two answers differ where anything changed.
func (self *FakeHome) Files() (map[string]string, error) {
	files := map[string]string{}
	err := filepath.WalkDir(self.Root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == self.Markers {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(self.Root, name)
		if err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			files[filepath.ToSlash(relative)] = "-> " + target
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			files[filepath.ToSlash(relative)] = info.Mode().String()
			return nil
		}
		body, err := os.ReadFile(name)
		digest := sha256.Sum256(body)
		files[filepath.ToSlash(relative)] = info.Mode().String() + " " + hex.EncodeToString(digest[:])
		return err
	})
	return files, err
}
