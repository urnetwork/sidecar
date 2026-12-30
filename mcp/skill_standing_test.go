//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"regexp"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every tool that the standing text names is in the catalog.
func TestStandingTextNamesOnlyRealTools(t *testing.T) {
	names := regexp.MustCompile("`([a-z]+(?:_[a-z]+)+)`").FindAllStringSubmatch(sidecar.SkillStandingText(), -1)
	for _, name := range names {
		if name[1] == "approval_pending" {
			// what a tool answers
			continue
		}
		if !slices.ContainsFunc(mcpCatalogDesign, func(tool mcpCatalogDesignTool) bool { return tool.name == name[1] }) {
			t.Errorf("there is no tool %s", name[1])
		}
	}
	if len(names) < 30 {
		t.Errorf("%d tools", len(names))
	}
}
