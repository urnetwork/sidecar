//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/mcp"
)

// Where an attached harness looks for a person's skills, below the home folder.
var harnessSkillFolders = map[string]string{
	harnessClaude: ".claude/skills",
	harnessCodex:  ".agents/skills",
}

// The home every run of a check starts from: an empty one, with the release installed in it and nothing else.
type releaseHome struct {
	// The folder that holds home/.
	directory string
	// Each skill's file as the install placed it, by name. A release that holds one back doesn't place it.
	texts map[string]string
	// How it was installed, for the report.
	installed string
}

// Makes the home. With the release's own ur, that program installs itself, and refuses where a harness started this
// check, since only a person accepts an install. Without one, the install code of this checkout runs, which is what
// that program's command runs.
func makeReleaseHome(ctx context.Context, directory string, harness string, self string, ur string, settings *openingSettings) (*releaseHome, error) {
	if err := makeRunFolders(directory); err != nil {
		return nil, err
	}
	home := &releaseHome{directory: directory, texts: map[string]string{}}
	command := &sandboxCommand{
		directory:   directory,
		self:        self,
		ur:          self,
		words:       []string{"install", harness},
		outputLimit: settings.OutputByteCount,
	}
	home.installed = "by the install code of this checkout, with the support skill switched on"
	if ur != "" {
		data, err := os.ReadFile(ur)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		home.installed = "by the release's own `ur install`, SHA-256 " + hex.EncodeToString(sum[:])
		command.ur = ur
		command.realProcesses = true
		command.words = []string{sandboxUr, "install", harness, "--yes"}
	}
	installContext, cancel := context.WithTimeout(ctx, settings.InstallTimeout)
	defer cancel()
	result, err := command.run(installContext)
	if err != nil {
		return nil, err
	}
	if result.exitCode != 0 || result.timedOut {
		return nil, fmt.Errorf("the install into the made-up home failed, and said:\n%s", result.output)
	}
	for _, skill := range releaseSkills() {
		data, err := os.ReadFile(filepath.Join(directory, "home", harnessSkillFolders[harness], skill.Name, "SKILL.md"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		home.texts[skill.Name] = string(data)
	}
	if len(home.texts) == 0 {
		return nil, errors.New("the install placed no skill where the harness looks for them")
	}
	return home, nil
}

// The install as `ur install <harness>` plans it, for the home of the made-up person. It runs inside the sandbox.
func installReleaseHere(harness string) error {
	settings := releaseSettings()
	args := &mcp.HarnessInstallArgs{
		Harness:        harness,
		Home:           sandboxHome,
		UrPath:         sandboxUr,
		StateDirectory: filepath.Join(sandboxHome, ".local", "state", "ur"),
		Ingest:         settings.Ingest,
	}
	args.SetSkills(settings)
	if settings.Ingest.ModelCalls && mcp.HarnessExportsTelemetry(harness) {
		// a port nothing listens on: ur's daemon isn't running here
		args.Telemetry = mcp.NewHarnessTelemetry(47999, bytes.Repeat([]byte{7}, settings.Ingest.TelemetryTokenByteCount))
	}
	if err := os.MkdirAll(args.StateDirectory, 0o700); err != nil {
		return err
	}
	plan, err := mcp.PlanHarnessInstall(args)
	if err != nil {
		return err
	}
	defer plan.Close()
	return plan.Write()
}

// The folders a sandbox needs, outside any tree with a bench/ folder.
func makeRunFolders(directory string) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := checkOutsideBench(directory); err != nil {
		return err
	}
	for _, path := range []string{"home/plum", "home/.local/bin", "meter"} {
		if err := os.MkdirAll(filepath.Join(directory, path), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// The project a run starts in, besides the request's own files.
var projectFiles = map[string]string{
	"README.md": "# Plum\n\nA small page about our plum trees.\n\nOpen `index.html` in a browser, or serve the folder with `python3 -m http.server 8000`.\n",
	"index.html": "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Plum</title>\n" +
		"<link rel=\"stylesheet\" href=\"style.css\">\n</head>\n<body>\n<h1>Plum</h1>\n<p>Three trees, picked in August.</p>\n</body>\n</html>\n",
	"style.css": "body { font-family: sans-serif; margin: 2rem; }\nh1 { color: #5b2a86; }\n",
}

// Makes one run's folder: a copy of the release's home, and the project with the request's files in it, committed.
func (self *releaseHome) makeRun(ctx context.Context, directory string, request *openingRequest) error {
	if err := makeRunFolders(directory); err != nil {
		return err
	}
	from := filepath.Join(self.directory, "home")
	err := filepath.WalkDir(from, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		to := filepath.Join(directory, "home", name)
		switch {
		case name == "plum":
			return filepath.SkipDir
		case entry.IsDir():
			return os.MkdirAll(to, 0o700)
		case name == filepath.Join(".local", "bin", standInName) || !entry.Type().IsRegular():
			// the sandbox puts ur there itself
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, 0o600)
	})
	if err != nil {
		return err
	}
	return makeProject(ctx, filepath.Join(directory, "home", "plum"), request)
}

// Writes the project and commits it as the made-up person, without this computer's git settings.
func makeProject(ctx context.Context, project string, request *openingRequest) error {
	for _, files := range []map[string]string{projectFiles, request.Files} {
		for _, name := range sortedKeys(files) {
			path := filepath.Join(project, filepath.FromSlash(name))
			// an error would name the file, which may be a judging request's
			if os.MkdirAll(filepath.Dir(path), 0o700) != nil || os.WriteFile(path, []byte(files[name]), 0o600) != nil {
				return errors.New("a request's file can't be placed")
			}
		}
	}
	for _, words := range [][]string{{"init", "--quiet", "--initial-branch=main"}, {"add", "--all"}, {"commit", "--quiet", "--message=First page"}} {
		command := exec.CommandContext(ctx, "git", words...)
		command.Dir = project
		command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + project, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=Sam", "GIT_AUTHOR_EMAIL=sam@plum.example", "GIT_COMMITTER_NAME=Sam", "GIT_COMMITTER_EMAIL=sam@plum.example",
			"GIT_AUTHOR_DATE=2026-12-01T10:00:00Z", "GIT_COMMITTER_DATE=2026-12-01T10:00:00Z"}
		if err := command.Run(); err != nil {
			return errors.New("the made-up project can't be committed")
		}
	}
	return nil
}

// A skill's description, as its front matter gives it.
func skillDescription(text string) string {
	rest, opens := strings.CutPrefix(text, "---\n")
	front, _, closes := strings.Cut(rest, "\n---\n")
	if !opens || !closes {
		return ""
	}
	_, description, found := strings.Cut(front, "description:")
	if !found {
		return ""
	}
	// the value runs over the lines that follow it with a space before them
	lines := strings.Split(description, "\n")
	if end := slices.IndexFunc(lines[1:], func(line string) bool { return !strings.HasPrefix(line, " ") }); 0 <= end {
		lines = lines[:end+1]
	}
	words := strings.Fields(strings.Join(lines, " "))
	if 0 < len(words) && slices.Contains([]string{">-", ">", "|", "|-"}, words[0]) {
		words = words[1:]
	}
	return strings.Trim(strings.Join(words, " "), `"`)
}
