//go:build !ios_extension && !sidecar_http

// What an agent gets where its model runs on this device (DESIGN-COMPUTE §60.7a, §61.7). Such a model has a small window and
// so the small set of tools, which gains ur_bash and evs_repos there (HarnessSettings.LocalToolNames), and a small one opens no skill to
// learn ur, so its system text says how (HarnessSettings.LocalStandingText, skill_standing_local.md). The text goes with
// ur_bash: an agent that may not call it isn't told of it, nor of any other tool that it lacks (harness_own_text.go). An agent on any other model has neither, and its requests stay
// as they were. A small model also looks around with scripts, so those may read before the run's first plan, and only their
// first change waits for it (harnessAgent.onDevice; harness_deadline_plan.go).

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The text's section in the system message, which comes after the skills' and before the person's own instructions.
const harnessLocalTextSection = "local_standing"

// The settings for an agent on entry's model.
func (self *HarnessSettings) localFor(entry *InferCatalogEntry) *HarnessSettings {
	if entry == nil || entry.Kind != InferCatalogKindLocal || len(self.LocalToolNames) == 0 {
		return self
	}
	settings := *self
	if len(self.LocalOnlyToolNames) != 0 {
		settings.SmallToolNames = slices.Clone(self.LocalOnlyToolNames)
		return &settings
	}
	settings.SmallToolNames = slices.Clone(self.SmallToolNames)
	for _, name := range self.LocalToolNames {
		if !slices.Contains(settings.SmallToolNames, name) {
			settings.SmallToolNames = append(settings.SmallToolNames, name)
		}
	}
	return &settings
}

// Whether the settings leave an agent on a model of this device without a plan (LocalOnlyToolNames).
func (self *harnessAgent) localWithoutPlan() bool {
	names := self.harness.settings.LocalOnlyToolNames
	return self.onDevice && len(names) != 0 && !slices.Contains(names, AgentToolWorkPlan)
}

// Where the person's files are, as ur_bash and every tool names it, for the note that opens an agent's prompts: a small
// model asked its person where to look in most runs, and found the file by itself once it had seen the repositories. Each
// line says it whole, the first with what is in them (harness_local_repos.go), the next, for a note without that room, by
// name alone. nil where there is no network, or where names can't be told now.
func (self *harnessAgent) localRepoLines(ctx context.Context, settings *HarnessSituationSettings) []string {
	network := self.harness.network
	limits := settings.limits()
	if !self.onDevice || limits.RepoCount <= 0 || network == nil || network.Identity() == nil {
		return nil
	}
	places := harnessPlacesOf(ctx, network, self.harness.clock.Now())
	repoIds := harnessGuardOmit(network.RepoIds(), func(repoId Id) harnessGuardTarget {
		return harnessEvsTarget(ctx, network, repoId, harnessRepoName, "")
	})
	kinds := map[Id]protocol.RepoKind{}
	for _, repoId := range repoIds {
		readable, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, self.harness.clock.Now())
		if installed && readable.Allowed && network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_GENERAL {
			kinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
		}
	}
	remotes := map[Id]EvsRepoRemote{}
	if len(kinds) != 0 {
		remotes = network.EvsRepoRemotes(kinds)
	}
	named := map[Id]string{}
	for repoId := range kinds {
		named[repoId] = places.Path(repoId, "")
	}
	for _, repoId := range network.RepoIds() {
		// one that nobody gave a name is the network's own, and only sends a model to a door that never opens
		if place := places.Path(repoId, ""); network.RepoKind(repoId) == protocol.RepoKind_REPO_KIND_SECRET && !strings.HasPrefix(place, evsPlaceRoot+"/"+repoIdPrefix) {
			named[repoId] = place
		}
	}
	count := len(named)
	// a name that another member chose is a name, never words of ours
	maps.DeleteFunc(named, func(_ Id, place string) bool {
		return !self.run.plainName(place)
	})
	repoIds = slices.SortedFunc(maps.Keys(named), func(a, b Id) int { return cmp.Compare(named[a], named[b]) })
	open := slices.DeleteFunc(slices.Clone(repoIds), func(repoId Id) bool { return kinds[repoId] == 0 })
	files, room := self.repoFiles(ctx, open, &limits), limits.RepoFilesByteCount
	line := func(withFiles bool) string {
		line, shown := "Your person's files: ", 0
		for _, repoId := range repoIds {
			notes := []string{}
			if kinds[repoId] == 0 {
				notes = append(notes, "locked: only your person can open it")
			} else if remotes[repoId].RefMode == "git" {
				notes = append(notes, "Git")
			}
			word := named[repoId]
			if limits.RepoCount <= shown || limits.RepoByteCount < len(line)+len(word) {
				break
			}
			if held := files[repoId].words(limits.RepoFilesNameCount); withFiles && held != "" && len(held) <= room {
				room -= len(held)
				notes = append(notes, held)
			}
			if len(notes) != 0 {
				word += " (" + strings.Join(notes, ", ") + ")"
			}
			if shown != 0 {
				line += ", "
			}
			line += word
			shown += 1
		}
		if shown == 0 {
			return ""
		}
		if more := count - shown; more != 0 {
			line += fmt.Sprintf(", and %d more that ls /evs lists", more)
		}
		return line
	}
	mail := ""
	if box, ok := self.mailbox(ctx, limits.RepoFilesTimeout); ok && box.isWorthALook() {
		if mail = "Your person's mail: "; box != nil {
			mail += box.words() + ": "
		}
		mail += "ur mail list, in " + HarnessToolUrBash
	}
	lines := []string{}
	for _, withFiles := range []bool{true, false} {
		if both := strings.TrimSpace(line(withFiles) + "\n" + mail); both != "" && !slices.Contains(lines, both) {
			lines = append(lines, both)
		}
	}
	return lines
}

// Adds the text on ur to the set of an agent on entry's model.
func (self *harnessToolSet) localText(settings *HarnessSettings, entry *InferCatalogEntry) {
	if entry == nil || entry.Kind != InferCatalogKindLocal || settings.LocalStandingText == "" || !slices.Contains(self.names, HarnessToolUrBash) {
		return
	}
	self.skills = append(slices.Clone(self.skills), &HarnessToolSkill{Name: harnessLocalTextSection, Text: self.ownText(settings.LocalStandingText)})
}

// Empties the text for a run that continues one that had it and has none itself.
func harnessLocalTextCleared(systems []*HarnessPiEntry, sections []*HarnessPiSection) []*HarnessPiSection {
	named := func(section *HarnessPiSection) bool { return section.Name == harnessLocalTextSection }
	if slices.ContainsFunc(sections, named) {
		return nil
	}
	held := false
	for _, entry := range systems {
		patch, _ := harnessPiSystemSections(entry.Message())
		if index := slices.IndexFunc(patch, named); 0 <= index {
			held = patch[index].Text != ""
		}
	}
	if !held {
		return nil
	}
	return []*HarnessPiSection{{Name: harnessLocalTextSection}}
}
