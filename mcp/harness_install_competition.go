//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Read-only guidance for ur doctor. Use the same predicates as the session's config check.
package mcp

import (
	"bytes"
	"fmt"
)

// Find personal rules that would still answer for ur after the proposed install. Never echo a rule or edit it.
func (self *HarnessInstallPlan) CompetingEntries() ([]string, error) {
	locations := []string{}
	depth := self.args.Ingest.HarnessConfigDepthCount
	for _, file := range self.Files {
		if file.file == nil || file.Remove {
			continue
		}
		count, err := file.file.kind.competing(file.After, self.template, depth)
		if err != nil {
			return nil, err
		}
		if count == 0 {
			continue
		}
		if _, ok := file.file.kind.(*harnessHooksFile); ok {
			root, err := harnessParseJson(file.Before, depth)
			if err == nil {
				allow := root.get("permissions").get("allow")
				if allow != nil && allow.kind == harnessJsonArray {
					for _, element := range allow.elements {
						if element.kind == harnessJsonString && claudeRuleCovers(element.text) {
							line := 1 + bytes.Count(file.Before[:element.start], []byte("\n"))
							locations = append(locations, fmt.Sprintf("%s:%d allows ur's tools", file.Path, line))
							count--
						}
					}
				}
			}
		}
		if count > 0 {
			locations = append(locations, file.Path+" has another rule for ur's tools")
		}
	}
	return locations, nil
}

// Re-render a recorded scope with today's executable. Pin the complete earlier seal across preview and approval.
func PlanHarnessRepair(args *HarnessInstallArgs, prior *HarnessSeal) (*HarnessInstallPlan, error) {
	if args == nil || prior == nil || args.Harness != prior.Harness || args.ProjectDirectory != prior.ProjectDirectory ||
		args.ProjectDirectory == "" && prior.Home != args.Home {
		return nil, harnessConfigError("the install scope changed")
	}
	snapshot := *args
	snapshot.repairSeal = prior
	return PlanHarnessInstall(&snapshot)
}

// The previous skill inventory belongs to the executable that originally wrote it. Compare that path only
// against the recorded seal, and publish the next inventory against the newly rendered template.
func (self *HarnessInstallPlan) previousSkillRecord() (*harnessSkillRecord, []byte, error) {
	prior := self.args.repairSeal
	if prior == nil {
		return readHarnessSkillRecord(self.args, self.Seal)
	}
	if prior.Instance != self.Seal.Instance {
		return nil, nil, harnessConfigError("the install instance changed")
	}
	current, err := readHarnessSeal(prior.path(self.args.StateDirectory), self.args.Ingest.HarnessConfigByteCount)
	if err != nil || !prior.equal(current) {
		return nil, nil, harnessConfigError("the previous harness seal changed")
	}
	record, raw, err := readHarnessSkillRecord(self.args, current)
	if err == nil && record != nil && record.Pending != nil {
		return nil, nil, harnessConfigError("finish the pending skill install first")
	}
	return record, raw, err
}
