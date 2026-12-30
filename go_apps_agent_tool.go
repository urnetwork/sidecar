//go:build !ios_extension && !sidecar_http

// go_build and go_run as an agent reads them (DESIGN-COMPUTE.md §58.6): the names, the texts, the arguments and the answers
// that the Harness's tools (harness_tool_go_app.go) and the MCP server's (mcp/tools_go_app.go) share. What either may do is
// go_apps_agent.go's.

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	HarnessToolGoBuild = "go_build"
	HarnessToolGoRun   = "go_run"

	HarnessGoBuildDescription = "Build a folder of Go in the network's storage into a Go app, one file that runs in a sandbox. repo and path " +
		"name the folder that has the go.mod, as evs_list names it. Answers the file's sha256, or what in the source is wrong. It adds no " +
		"module that go.mod doesn't have."
	HarnessGoRunDescription = "Run a Go app that go_build built, to its end, and get what it printed. sha256 is go_build's: a file that was built " +
		"again, or whose source changed, is another file. The app has your own rights through the ur packages and no more: no network and none of " +
		"this computer's files."
)

var goAppSha256Pattern = &lazyRegexp{expression: `^[0-9a-f]{64}$`}

// The folder that a call names, in one of the network's repos.
type GoAppFolderArgs struct {
	Repo string `json:"repo"`
	Path string `json:"path,omitempty"`
}

// The Go app's key. named finds the repo by its name or id, as the caller's evs tools do.
func (self *GoAppFolderArgs) Key(named func(text string) (Id, error)) (string, error) {
	repoId, err := named(self.Repo)
	if err != nil {
		return "", err
	}
	folder, err := harnessEvsPath(strings.Trim(self.Path, "/"), true)
	if err != nil {
		return "", err
	}
	return GoAppKey(repoId, folder), nil
}

// go_run's arguments.
type GoAppRunArgs struct {
	Repo     string `json:"repo"`
	Path     string `json:"path,omitempty"`
	Sha256   string `json:"sha256"`
	TimeoutS int    `json:"timeout_s,omitempty"`
}

// The Go app's key, and how long it may run. named is as for GoAppFolderArgs.Key.
func (self *GoAppRunArgs) Read(named func(text string) (Id, error)) (string, time.Duration, error) {
	key, err := (&GoAppFolderArgs{Repo: self.Repo, Path: self.Path}).Key(named)
	if err != nil {
		return "", 0, err
	}
	if !goAppSha256Pattern.MatchString(self.Sha256) {
		return "", 0, errors.New("sha256 is the file's, as go_build answered it")
	}
	most := int(GoAppAgentRunMaxTimeout / time.Second)
	if self.TimeoutS < 0 || most < self.TimeoutS {
		return "", 0, fmt.Errorf("timeout_s is from 1 to %d", most)
	}
	return key, time.Duration(self.TimeoutS) * time.Second, nil
}

// How a build ended, for the agent that asked for it. Faults quote the source, and a module's.
func (self *GoAppBuild) AgentText() string {
	lines := []string{}
	for _, fault := range self.Faults {
		place := fault.Path
		if place != "" && 0 < fault.Line {
			place += fmt.Sprintf(":%d", fault.Line)
			if 0 < fault.Column {
				place += fmt.Sprintf(":%d", fault.Column)
			}
		}
		if place != "" {
			place += ": "
		}
		lines = append(lines, place+fault.Message)
		if fault.MissingImport != "" && !strings.Contains(fault.Message, fault.MissingImport) {
			lines = append(lines, "missing: "+fault.MissingImport)
		}
	}
	switch {
	case self.Phase != "":
		return "It is still being built. Call go_build again for how it ends."
	case 0 < len(lines):
		return "It doesn't build:\n" + strings.Join(lines, "\n")
	case 0 < len(self.MissingModules):
		return "These modules aren't kept here yet, and your build downloads none:\n" + strings.Join(self.MissingModules, "\n") +
			"\nUse Go's own library, or ask your person to build it once in the app, which downloads them."
	case self.ErrorText != "":
		return "It wasn't built: " + self.ErrorText
	case self.Sha256 == "":
		return "The build was ended."
	}
	return "Built. sha256: " + self.Sha256
}

// How the run ended, for the agent whose run it was in, with the newest of what it printed that maxByteCount has room for.
func (self *GoAppAgentEnd) AgentText(maxByteCount int) string {
	ending := "It ended well."
	switch {
	case self.WasAsking:
		ending = "Its time was over while it waited for your person's approval, so it was ended."
	case self.TimedOut:
		ending = "Its time was over, so it was ended."
	case self.State == GoAppStateStopped:
		ending = "It was stopped."
	case self.State == GoAppStateFailed:
		ending = "It failed: " + self.ErrorText
	}
	lines, more, byteCount := []string{}, self.More, 0
	for i := len(self.Lines) - 1; 0 <= i; i -= 1 {
		line := self.Lines[i]
		if line.App {
			continue
		}
		if byteCount += len(line.Text) + 1; maxByteCount < byteCount {
			more = true
			break
		}
		lines = append(lines, line.Text)
	}
	if len(lines) == 0 && !more {
		return ending + "\nIt printed nothing."
	}
	text := strings.Builder{}
	text.WriteString(ending)
	text.WriteString("\n")
	if more {
		text.WriteString("[Only the end of what it printed:]\n")
	}
	for i := len(lines) - 1; 0 <= i; i -= 1 {
		text.WriteString("\n" + lines[i])
	}
	return text.String()
}

// Whether an agent on this device can build and run Go apps: an app or ur does both here, and no page does.
func (self *GoApps) ServesAgents() bool {
	host := self.theHost()
	if host.Engine == nil || host.Builder == nil || host.InPage {
		return false
	}
	limit, ok := host.Builder.(GoAppBuilderLimit)
	return !ok || limit.GoAppCannotBuild() == ""
}
