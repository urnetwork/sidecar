//go:build !ios_extension && !sidecar_http

// A template version records every tool's licence and terms, checked when the version is cut (§41.21). The packer reads
// the same list of refused tools, so a version that names one is neither packed nor read from a release.

package sidecar

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
)

//go:embed programtemplates/refused-tools.json
var templateRefusedTools []byte

// Refuses a template that names a tool with no recorded licence, or one the release leaves out, whether as a check's
// tool, as a word of its command or as a pin it installs.
func (self *ProgramTemplate) licenceRefusal(refused []byte) error {
	var rows []struct {
		Tool string `json:"tool"`
		Why  string `json:"why"`
	}
	if err := json.Unmarshal(refused, &rows); err != nil || len(rows) == 0 {
		return fmt.Errorf("%w: no list of refused tools", ErrProgramInvalid)
	}
	whys := map[string]string{}
	for _, row := range rows {
		whys[strings.ToLower(row.Tool)] = row.Why
	}
	var named []string
	for _, check := range self.Checks {
		if strings.TrimSpace(check.Licence) == "" {
			return fmt.Errorf("%w: %s has no recorded licence", ErrProgramInvalid, check.Tool)
		}
		named = append(named, check.Tool)
		for _, word := range slices.Concat(append(slices.Clone(check.Setup), check.Command)...) {
			// a package runner names its tool as a word, with a version after it
			tool, _, _ := strings.Cut(path.Base(word), "@")
			named = append(named, tool)
		}
	}
	for _, file := range self.Install {
		pins := map[string]string{}
		if path.Base(file.Path) == "pins.json" && json.Unmarshal([]byte(file.Content), &pins) == nil {
			for tool := range pins {
				named = append(named, tool)
			}
		}
	}
	for _, tool := range named {
		if why, found := whys[strings.ToLower(tool)]; found {
			return fmt.Errorf("%w: %s can't be in a template: %s", ErrProgramInvalid, tool, why)
		}
	}
	return nil
}
