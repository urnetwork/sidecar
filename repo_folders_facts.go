//go:build !ios_extension && !sidecar_http

package sidecar

// What the key origin's sheet says of a repository's new rules for folders (harness_save_facts.go; owner decision 1595): of
// which repository, whom the change is about and what they may change after it, and what everybody else may. It is read out
// of the very bytes that are signed, opened with this device's own key of the repository, against the rules in force.

import (
	"bytes"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The most subjects whose change one sheet says; the number of the others follows.
const repoFoldersFactsMaxCount = 12

// Adds the lines of the rules. Nobody is asked about rules that this device can't open, or whose rules before them it can't.
func (self *Sidecar) addFolderRulesFacts(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, rules *protocol.RepoPrefixRules) bool {
	repoId, err := IdFromBytes(rules.GetRepoId())
	client, state := self.EvsClient(), facts.state
	if err != nil || client == nil || state == nil {
		return false
	}
	judge := client.prefixJudge()
	if judge == nil {
		return false
	}
	ctx := self.ctx
	repoKey, err := client.args.Gkm.CurrentRepoKey(ctx, repoId)
	if err != nil {
		return false
	}
	set := OpenPrefixRuleSet(rules.GetSealedRules(), NewConfigSealContext(bridge.SignedType_SIGNED_REPO_PREFIX_RULES, rules.GetHeader()),
		func(generation uint64) *EvsRepoKey {
			if generation != repoKey.Generation() {
				return nil
			}
			return repoKey
		}, nil, 0, judge.settings)
	if set.State != AclPrefixSetOpened {
		return false
	}
	sets, err := judge.setsOf(ctx, repoId, state)
	if err != nil {
		return false
	}
	before, verdict, decided := aclPrefixSetInForce(state.Repo(repoId).GetPrefixRules(), sets, state.Pin().GetVersion())
	if decided && verdict.Outcome != AclPrefixAllowed {
		return false
	}
	facts.part(HarnessSaveWordFolderRules, "who may change files in which folders of a repository changes")
	facts.repository(self.directoryRepoTitle(repoId), repoId)
	reach := func(of *AclPrefixRuleSet) (map[Id][][][]byte, []Id) {
		paths, subjects := map[Id][][][]byte{}, []Id{}
		if of == nil {
			return paths, subjects
		}
		of.eachPath(nil, func(_ int, subjectBytes []byte, path [][]byte, _ bool) {
			if subject, err := IdFromBytes(subjectBytes); err == nil {
				if paths[subject] == nil {
					subjects = append(subjects, subject)
				}
				paths[subject] = append(paths[subject], path)
			}
		})
		return paths, subjects
	}
	pathsBefore, subjectsBefore := reach(before)
	pathsAfter, subjectsAfter := reach(set)
	othersBefore := before == nil || before.OthersWrite
	changed := 0
	say := func(subject Id) {
		foldersBefore, everywhereBefore := repoFolderPaths(pathsBefore[subject])
		foldersAfter, everywhereAfter := repoFolderPaths(pathsAfter[subject])
		named := len(pathsAfter[subject]) != 0
		if named == (len(pathsBefore[subject]) != 0) && everywhereBefore == everywhereAfter && slices.Equal(foldersBefore, foldersAfter) &&
			(!repoFolderIsRole(before, set, subject) || repoFolderSamePeople(before, set, subject)) {
			return
		}
		if named && everywhereAfter && slices.Contains(aclRepoStandingAdmins(state.Repo(repoId)), subject) {
			// the filer's own line for an admin's device
			return
		}
		changed += 1
		if repoFoldersFactsMaxCount < changed {
			return
		}
		self.addFolderWho(facts, view, state, names, set, subject)
		switch {
		case !named:
			// what holds for whoever nothing names
			facts.word(HarnessSaveFactMayWrite, HarnessSaveFactMayWrite, "folder_rule_ends", "no rule of their own any more: unless another rule names them, what holds for whoever has access and no rule")
		case everywhereAfter:
			facts.word(HarnessSaveFactMayWrite, HarnessSaveFactMayWrite, "folder_everywhere", "in every folder")
		default:
			facts.names(HarnessSaveFactMayWrite, foldersAfter)
		}
	}
	for _, subject := range subjectsAfter {
		say(subject)
	}
	for _, subject := range subjectsBefore {
		if pathsAfter[subject] == nil {
			say(subject)
		}
	}
	if repoFoldersFactsMaxCount < changed {
		facts.count(HarnessSaveFactMore, HarnessSaveFactMore, changed-repoFoldersFactsMaxCount)
	}
	if set.OthersWrite {
		facts.word(HarnessSaveFactOthers, HarnessSaveFactOthers, "folder_everywhere", "whoever has access and no rule changes files in every folder")
	} else {
		facts.word(HarnessSaveFactOthers, HarnessSaveFactOthers, "folder_nowhere", "whoever has access and no rule changes no files")
	}
	return changed != 0 || othersBefore != set.OthersWrite
}

// Adds whom a rule is about.
func (self *Sidecar) addFolderWho(facts *harnessSaveFacts, view *TeamAccessView, state *ConfigState, names map[Id]string, set *AclPrefixRuleSet, subject Id) {
	if autogroup, ok := aclAtomAutogroup(subject); ok {
		if role := repoFolderBuiltInRoles[autogroup]; role != "" {
			facts.role(HarnessSaveFactWho, role)
		} else {
			switch repoFolderAutogroupKinds[autogroup] {
			case RepoFolderWhoEveryone:
				facts.word(HarnessSaveFactWho, HarnessSaveFactWho, "folder_everyone", "everybody with access")
			case RepoFolderWhoPeople:
				facts.word(HarnessSaveFactWho, HarnessSaveFactWho, "folder_people_all", "every person with access, and their agents")
			case RepoFolderWhoServers:
				facts.word(HarnessSaveFactWho, HarnessSaveFactWho, "folder_servers", "every server with access")
			case RepoFolderWhoTemporary:
				facts.word(HarnessSaveFactWho, HarnessSaveFactWho, "folder_temporary", "every temporary device with access")
			default:
				facts.name(HarnessSaveFactWho, "")
			}
		}
	} else if state.SidecarRow(subject) != nil {
		facts.devices(HarnessSaveFactWho, names, subject)
	} else if state.Member(subject) != nil {
		facts.person(view, subject)
	} else {
		facts.name(HarnessSaveFactWho, self.repoFolderAtoms()[subject])
	}
	for _, role := range set.Roles {
		if bytes.Equal(role.GetRole(), subject[:]) {
			facts.count(HarnessSaveFactRolePeople, HarnessSaveFactRolePeople, len(role.GetMemberIds()))
		}
	}
}

// The members that a set of rules lists for a role, and whether it names the role at all.
func repoFolderRolePeople(set *AclPrefixRuleSet, subject Id) ([][]byte, bool) {
	if set != nil {
		for _, role := range set.Roles {
			if bytes.Equal(role.GetRole(), subject[:]) {
				return role.GetMemberIds(), true
			}
		}
	}
	return nil, false
}

// Whether a subject is a role under the rules before or after the change.
func repoFolderIsRole(before *AclPrefixRuleSet, set *AclPrefixRuleSet, subject Id) bool {
	_, was := repoFolderRolePeople(before, subject)
	_, is := repoFolderRolePeople(set, subject)
	return was || is
}

// Role people are kept sorted (aclPrefixRoleOf), so the same people are the same list.
func repoFolderSamePeople(before *AclPrefixRuleSet, set *AclPrefixRuleSet, subject Id) bool {
	was, _ := repoFolderRolePeople(before, subject)
	is, _ := repoFolderRolePeople(set, subject)
	return slices.EqualFunc(was, is, bytes.Equal)
}
