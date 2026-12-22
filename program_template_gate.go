//go:build !ios_extension && !sidecar_http && !sdk_mobile_bind

// The CI gate's reading of the repository's own workflow (§41.15). It stays off
// the phone apps' build, whose three uses of a YAML parser §15.3 names.
package sidecar

import (
	"slices"

	"gopkg.in/yaml.v3"
)

// Whether this build can put the gate into a repository's workflow.
const templateReadsWorkflows = true

// The repository's one workflow that runs on a pull request, and its gate jobs
// in their order: all but those kept to a push, a tag or a branch, and those
// that need one of these and are skipped with it. Two such workflows have no job
// that could wait for both, and a workflow whose trigger filters by path can
// report nothing at all, so the gate stays in its own file, which the preview
// shows.
func templateGateWorkflow(files map[string]string) (string, []templateGateNeed, bool) {
	workflows, ok := templateRepositoryWorkflows(files)
	if !ok {
		return "", nil, false
	}
	found, jobs := "", []templateGateNeed(nil)
	for name, text := range workflows {
		var workflow struct {
			On   yaml.Node `yaml:"on"`
			Jobs yaml.Node `yaml:"jobs"`
		}
		if yaml.Unmarshal([]byte(text), &workflow) != nil {
			return "", nil, false
		}
		runs, filtered := templatePullTrigger(&workflow.On)
		if !runs {
			continue
		}
		if filtered || found != "" || workflow.Jobs.Kind != yaml.MappingNode || len(workflow.Jobs.Content) == 0 {
			return "", nil, false
		}
		found = name
		others := slices.DeleteFunc([]string{"merge_group", "pull_request_target"}, func(event string) bool {
			return !slices.Contains(templateWorkflowNames(&workflow.On), event)
		})
		// a job that waits for the gate is none the gate can wait for
		skips, after := map[string]templateGateSkip{templateGateName: templateGateOut}, map[string][]string{}
		for i := 0; i < len(workflow.Jobs.Content); i += 2 {
			job := workflow.Jobs.Content[i].Value
			if job == templateGateChecks || job == templateGateName {
				// an earlier version's own
				continue
			}
			var definition struct {
				If    string    `yaml:"if"`
				Needs yaml.Node `yaml:"needs"`
			}
			if !templateJobId.MatchString(job) || workflow.Jobs.Content[i+1].Decode(&definition) != nil {
				return "", nil, false
			}
			skips[job] = templateGateSkipOf(definition.If, others)
			if needs := templateWorkflowNames(&definition.Needs); slices.Contains(needs, templateGateName) || !templateStatusCondition().MatchString(definition.If) {
				after[job] = needs
			}
			jobs = append(jobs, templateGateNeed{job: job})
		}
		for changed := true; changed; {
			changed = false
			for job, needs := range after {
				for _, need := range needs {
					if skips[job] < skips[need] {
						skips[job], changed = skips[need], true
					}
				}
			}
		}
		for i := range jobs {
			jobs[i].skip = skips[jobs[i].job]
		}
		jobs = slices.DeleteFunc(jobs, func(need templateGateNeed) bool { return need.skip == templateGateOut })
	}
	return found, jobs, found != ""
}

// The names a workflow's trigger or a job's needs give: one, a list, or a map's
// keys.
func templateWorkflowNames(node *yaml.Node) []string {
	var names []string
	switch node.Kind {
	case yaml.ScalarNode:
		names = append(names, node.Value)
	case yaml.SequenceNode:
		for _, name := range node.Content {
			names = append(names, name.Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(node.Content); i += 2 {
			names = append(names, node.Content[i].Value)
		}
	}
	return names
}

// Whether a workflow's trigger takes pull requests, and whether it filters
// them by path.
func templatePullTrigger(on *yaml.Node) (bool, bool) {
	switch on.Kind {
	case yaml.ScalarNode:
		return on.Value == "pull_request", false
	case yaml.SequenceNode:
		return slices.ContainsFunc(on.Content, func(event *yaml.Node) bool { return event.Value == "pull_request" }), false
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			if on.Content[i].Value != "pull_request" {
				continue
			}
			var filter struct {
				Paths       []string `yaml:"paths"`
				PathsIgnore []string `yaml:"paths-ignore"`
			}
			if on.Content[i+1].Kind == yaml.MappingNode && on.Content[i+1].Decode(&filter) != nil {
				return true, true
			}
			return true, 0 < len(filter.Paths)+len(filter.PathsIgnore)
		}
	}
	return false, false
}
