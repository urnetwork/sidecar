// The release's install list held to its evidence (DESIGN.md §16.7's Release list; owner decision 819; QD-1589): each
// binary `ur install` offers ships a live conformance session of its own, testdata/harness/<binary>/<version>/ with a
// manifest marked `recorded: live`, the payloads that build of the harness sent and the event each reads as. A
// directory that is missing, one written from a design alone and one that lacks a payload it lists are no evidence, so
// the list that names the binary is refused. What each payload reads as is mcp's TestHookConformanceRecorded.
package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// How a session's manifest says it was recorded: by a live run of the pinned build, which alone is evidence.
const InstallListRecordedLive = "live"

// ErrInstallListEvidence is an install list that names a harness with no live session of its own.
var ErrInstallListEvidence = errors.New("the install list names a harness without live conformance evidence")

// InstallListFinding is one listed harness whose evidence does not stand, and why.
type InstallListFinding struct {
	Harness string
	Reason  string
}

// The finding as a release report prints it.
func (self *InstallListFinding) String() string {
	return self.Harness + ": " + self.Reason
}

// The fields of a session's manifest the list is held to.
type installListManifest struct {
	Harness  string `json:"harness"`
	Version  string `json:"version"`
	Recorded string `json:"recorded"`
}

// InstallListFindings reads each listed harness's sessions under root, testdata/harness in the module, and gives one
// finding for each harness that has no live one whole, in the list's order.
func InstallListFindings(root string, listed []string) ([]*InstallListFinding, error) {
	findings := []*InstallListFinding{}
	for _, harness := range listed {
		reason, err := installListReason(root, harness)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			findings = append(findings, &InstallListFinding{Harness: harness, Reason: reason})
		}
	}
	return findings, nil
}

// CheckInstallList refuses a list with any finding, naming every one: ErrInstallListEvidence.
func CheckInstallList(root string, listed []string) error {
	findings, err := InstallListFindings(root, listed)
	if err != nil || len(findings) == 0 {
		return err
	}
	texts := []string{}
	for _, finding := range findings {
		texts = append(texts, finding.String())
	}
	return fmt.Errorf("%w: %s", ErrInstallListEvidence, strings.Join(texts, "; "))
}

// Why harness has no evidence under root, "" for one with a live session that is whole.
func installListReason(root, harness string) (string, error) {
	if harness == "" || harness != filepath.Base(harness) || harness == "." || harness == ".." {
		return "not a harness's name", nil
	}
	entries, err := os.ReadDir(filepath.Join(root, harness))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	reasons := []string{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		reason, err := installListSessionReason(filepath.Join(root, harness, entry.Name()), harness, entry.Name())
		if err != nil {
			return "", err
		}
		if reason == "" {
			return "", nil
		}
		reasons = append(reasons, entry.Name()+" "+reason)
	}
	if len(reasons) == 0 {
		return "no session directory", nil
	}
	return strings.Join(reasons, ", "), nil
}

// Why the session at directory is no live run of harness at version, "" for one that is.
func installListSessionReason(directory, harness, version string) (string, error) {
	content, err := os.ReadFile(filepath.Join(directory, "manifest.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return "has no manifest", nil
	}
	if err != nil {
		return "", err
	}
	manifest := &installListManifest{}
	if json.Unmarshal(content, manifest) != nil {
		return "has a manifest that does not read", nil
	}
	if manifest.Harness != harness || manifest.Version != version {
		return "has another session's manifest", nil
	}
	if manifest.Recorded != InstallListRecordedLive {
		return "is not a live recording", nil
	}
	if !strings.ContainsAny(version, "0123456789") || strings.HasPrefix(version, "docs-") {
		return "names no pinned version", nil
	}
	content, err = os.ReadFile(filepath.Join(directory, "expected.json"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var expected []struct {
		File string `json:"file"`
	}
	if err != nil || json.Unmarshal(content, &expected) != nil || len(expected) == 0 {
		return "lists no expected event", nil
	}
	recorded := []string{}
	entries, err := os.ReadDir(filepath.Join(directory, "events"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return "", err
		}
		if info.Mode().IsRegular() && 0 < info.Size() {
			recorded = append(recorded, entry.Name())
		}
	}
	listed := []string{}
	for _, event := range expected {
		listed = append(listed, event.File)
	}
	slices.Sort(recorded)
	slices.Sort(listed)
	if !slices.Equal(recorded, listed) {
		return "does not hold exactly the events it lists", nil
	}
	return "", nil
}
