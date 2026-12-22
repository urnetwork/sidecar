//go:build !ios_extension && !sidecar_http && !js

// The CI gate's settings for pytest beside the ones a repository already has.
package sidecar

import (
	"crypto/sha256"
	"testing"
)

// The release's strict goes into the one file pytest reads, whose every line stays, and into a pytest.toml of its own
// only where the repository has no settings. What a repository decided otherwise is a proposal beside its file.
func TestProgramTemplatePytestSettings(t *testing.T) {
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	for _, row := range []struct {
		files        map[string]string
		path, action string
		after        string
	}{
		{files: map[string]string{"pyproject.toml": "[project]\nname = \"pipeline\"\n", "tox.ini": "[tox]\n", "setup.cfg": "[metadata]\n"}, path: "pytest.toml", action: "new", after: "[pytest]\nstrict = true\n"},
		{files: map[string]string{"pyproject.toml": "[project]\n\n[tool.pytest.ini_options] # ours\ntestpaths = [\"checks\"]\n"}, path: "pyproject.toml", action: "merge", after: "[project]\n\n[tool.pytest.ini_options] # ours\nstrict = true\ntestpaths = [\"checks\"]\n"},
		{files: map[string]string{"pyproject.toml": "[tool.pytest]\ntestpaths = [\"checks\"]\n", "tox.ini": "[pytest]\n"}, path: "pyproject.toml", action: "merge", after: "[tool.pytest]\nstrict = true\ntestpaths = [\"checks\"]\n"},
		{files: map[string]string{"pytest.ini": "; ours\n[pytest]\nmarkers =\n    slow: takes = a while\n    strict = no key\naddopts = -q\n", "pyproject.toml": "[tool.pytest]\n"}, path: "pytest.ini", action: "merge", after: "; ours\n[pytest]\nstrict = true\nmarkers =\n    slow: takes = a while\n    strict = no key\naddopts = -q\n"},
		{files: map[string]string{".pytest.ini": "# none yet\n"}, path: ".pytest.ini", action: "merge", after: "[pytest]\nstrict = true\n# none yet\n"},
		{files: map[string]string{"tox.ini": "[tox]\nstrict = false\n\n[pytest]\naddopts = -q\n"}, path: "tox.ini", action: "merge", after: "[tox]\nstrict = false\n\n[pytest]\nstrict = true\naddopts = -q\n"},
		{files: map[string]string{"setup.cfg": "[metadata]\nname = pipeline\n\n[tool:pytest]\nstrict: True\n"}, path: "setup.cfg", action: "merge", after: "[metadata]\nname = pipeline\n\n[tool:pytest]\nstrict: True\n"},
		{files: map[string]string{"pytest.toml": "[pytest]\nstrict = true\n"}, path: "pytest.toml", action: "adopt", after: "[pytest]\nstrict = true\n"},
		{files: map[string]string{"setup.cfg": "[tool:pytest]\nstrict = false\n"}, path: ".ur/ci-gate/proposals/setup.cfg", action: "beside", after: "[tool:pytest]\nstrict = true\n"},
		{files: map[string]string{"tox.ini": "[pytest]\naddopts = -q\n[pytest]\n"}, path: ".ur/ci-gate/proposals/tox.ini", action: "beside", after: "[pytest]\nstrict = true\n"},
		// its text was not read
		{files: map[string]string{"pytest.ini": ""}, path: ".ur/ci-gate/proposals/pytest.ini", action: "beside", after: "[pytest]\nstrict = true\n"},
	} {
		row.files["encode.py"] = "def encode():\n    pass\n"
		preview, err := standing.detectTemplate(&ProgramTemplateRequest{Template: "ci-gate", Repository: "acme/pipeline"}, releaseTemplate("ci-gate"), &ProgramTemplateRepository{
			Base: "base", RunnerId: NewId(), Runner: "build1", Zone: "UTC", Model: harnessTestModel, Files: row.files,
			ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return sha256.Sum256([]byte(tool + version)), true }}, "acme/pipeline", nil)
		if err != nil {
			t.Fatal(err)
		}
		var found []ProgramTemplateChange
		for _, change := range preview.Files {
			if name := change.Path; name == row.path || name == "pytest.toml" {
				found = append(found, change)
			}
		}
		if len(found) != 1 || found[0].Path != row.path || found[0].Action != row.action || found[0].After != row.after {
			t.Errorf("%v: %+v", row.files, found)
		}
	}
}
