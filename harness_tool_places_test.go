//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The place that a member of a tool's call takes, by its name: a repository, or a file in one.
func testHarnessPlaceMembers(name string, schema []byte) []string {
	compiled := NewToolArguments(name, schema, false)
	if compiled == nil {
		return nil
	}
	members := []string{}
	for _, member := range []string{"path", "repo", "repos"} {
		if compiled.schema.properties[member] != nil {
			members = append(members, member)
		}
	}
	return members
}

// A value that a declaration takes, the least that it does.
func testHarnessLeastOf(schema *harnessToolSchema) any {
	switch {
	case schema == nil || len(schema.types) == 0:
		return "one"
	case len(schema.enum) != 0:
		return schema.enum[0].value
	case schema.takes("object"):
		object := map[string]any{}
		for _, member := range schema.required {
			object[member] = testHarnessLeastOf(schema.properties[member])
		}
		return object
	case schema.takes("array"):
		return []any{testHarnessLeastOf(schema.items)}
	case schema.takes("integer"), schema.takes("number"):
		return 1
	case schema.takes("boolean"):
		return false
	}
	return "one"
}

// The tools that TestWhatOneHarnessToolAnswersTheOthersTake leaves out, whose path or repository is none of the network's.
var testHarnessOtherPlaces = map[string]string{
	HarnessToolFolderList: "a folder that the person's phone holds", HarnessToolFolderRead: "a folder that the person's phone holds",
	HarnessToolFolderWrite: "a folder that the person's phone holds", HarnessToolFolderDelete: "a folder that the person's phone holds",
}

// SKL-20. Each tool that is registered and takes a repository or a file takes every one that a tool answers with, as it is:
// the calls go the whole way that a model's do, with the least that the tool's own declaration asks for beside the place.
func TestWhatOneHarnessToolAnswersTheOthersTake(t *testing.T) {
	network := newTestHarnessNamedNetwork("workshop", "choir")
	network.search = &harnessTestSearch{}
	specs := map[string]*HarnessToolSpec{HarnessToolEvsRepos: harnessToolSpecs[HarnessToolEvsRepos]}
	harness := &Harness{settings: DefaultHarnessSettings(), network: network, clock: RealClock{}}
	members, schemas := map[string][]string{}, map[string]*harnessToolSchema{}
	for name, spec := range harnessToolSpecs {
		tool, err := spec.New(harness)
		if err != nil || tool == nil {
			continue
		}
		if found := testHarnessPlaceMembers(name, tool.Schema()); len(found) != 0 {
			specs[name], members[name] = spec, found
			schemas[name] = NewToolArguments(name, tool.Schema(), false).schema
		}
	}
	for name, why := range testHarnessOtherPlaces {
		if members[name] == nil {
			t.Errorf("%s, left out for %s, takes no place", name, why)
		}
		delete(specs, name)
		delete(members, name)
	}
	settings := DefaultHarnessSettings()
	// each of them declared from the start, in the one message that the world's journal gives back
	settings.SmallToolNames, settings.SystemToolByteCount = slices.Sorted(maps.Keys(specs)), 0
	// what is open at a run's end would ask for one more message
	settings.EndFactsCount = 0
	world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network, Settings: settings})
	for name, repo := range map[string]*harnessTestEvsRepo{"workshop": network.repos[network.repoNamed(t, "workshop")], "choir": network.repos[network.repoNamed(t, "choir")]} {
		repo.put("letters/"+name+".md", "one\n", network.identity.SidecarId, &EvsPushProvenance{})
	}
	agent := world.agent(t, &HarnessAgentSpec{Tools: slices.Sorted(maps.Keys(specs))})
	call := func(calls [][3]string) map[string]string {
		world.router.script(harnessToolsCall(calls...), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "go on")
		harnessAwaitIdle(t, agent)
		made := world.router.made()
		texts := map[string]string{}
		for _, one := range calls {
			texts[one[0]] = testHarnessAskToolText(t, made[len(made)-1], one[0])
		}
		return texts
	}
	encoded := func(value any) string {
		text, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	// what the tools answer with
	places := map[string][]string{}
	for id, text := range call([][3]string{{"repos", HarnessToolEvsRepos, `{}`}, {"list", HarnessToolEvsList, `{"path":"/evs/workshop/letters"}`},
		{"read", HarnessToolEvsRead, `{"path":"/evs/choir/letters/choir.md"}`}, {"write", HarnessToolEvsWrite, `{"path":"/evs/choir/letters/new.md","content":"one\n","base_version":0}`}}) {
		if id == "list" || id == "read" {
			// these are text, and their last line says of which place
			_, note, _ := strings.Cut(text, "[sidecar] ")
			place := strings.TrimSuffix(strings.Fields(note + " .")[0], ",")
			if !strings.HasPrefix(place, "/evs/") {
				t.Fatalf("%s names no place: %s", id, text)
			}
			places["path"], places["repo"] = append(places["path"], place), append(places["repo"], strings.Split(place, "/")[2])
			continue
		}
		envelope := &harnessDesignEnvelope{}
		if err := json.Unmarshal([]byte(text), envelope); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		out := struct {
			Repo  string `json:"repo"`
			Path  string `json:"path"`
			Repos []struct {
				Repo string `json:"repo"`
				Path string `json:"path"`
				Id   string `json:"id"`
				Url  string `json:"url"`
			} `json:"repos"`
		}{}
		if err := json.Unmarshal(envelope.Data, &out); err != nil {
			t.Fatal(err)
		}
		if out.Path != "" {
			places["path"] = append(places["path"], out.Path)
			places["repo"] = append(places["repo"], out.Repo)
		}
		for _, repo := range out.Repos {
			places["repo"] = append(places["repo"], repo.Repo, repo.Path, repo.Id, repo.Url)
			places["path"] = append(places["path"], repo.Path+"/letters/"+repo.Repo+".md", repo.Url+"/letters/"+repo.Repo+".md")
		}
	}
	if len(places["path"]) < 6 || len(members) < 12 {
		t.Fatalf("%d places for %d tools", len(places["path"]), len(members))
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		calls := [][3]string{}
		for _, member := range members[name] {
			kind := strings.TrimSuffix(member, "s")
			for _, place := range places[kind] {
				arguments := testHarnessLeastOf(schemas[name]).(map[string]any)
				arguments[member] = place
				if member == "path" {
					delete(arguments, "repo")
				} else if _, needsPath := arguments["path"]; needsPath {
					arguments["path"] = "letters/workshop.md"
				}
				calls = append(calls, [3]string{name + " " + member + " " + place, name, encoded(arguments)})
			}
		}
		for id, text := range call(calls) {
			if strings.Contains(text, ErrEvsDeleteFolder.Error()) {
				// the address was understood, and a folder isn't what a deletion takes
				continue
			}
			if strings.Contains(text, "oldText is empty. It is the text of /evs/") {
				// the address was understood, and the least of an edit names no text of the file
				continue
			}
			for _, refused := range []string{"outside the workspace", "/evs is your person's network", "no repository has the name", "more than one repository",
				"which repository?", "names two places", "name two places", "path is names joined", "address is another network's", "Arguments ", "the arguments do not read", " takes "} {
				if strings.Contains(text, refused) {
					t.Errorf("%s, which a tool answered, is refused: %s", id, text)
					break
				}
			}
		}
	}
}

// SKL-20. A file's versions and the folders that the person gave are named as every other tool takes them.
func TestHarnessHistoryAndFoldersNameWhatOtherToolsTake(t *testing.T) {
	world := newHarnessPlacesTestWorld(t)
	result, err := world.agentCall(t, []string{HarnessToolEvsHistory}, HarnessToolEvsHistory, `{"path":"/evs/family/visits.md"}`)
	if err != nil || !strings.Contains(result.Text, `"path":"/evs/family/visits.md"`) || !strings.Contains(result.Text, `"repo":"family"`) {
		t.Errorf("a file's versions: %+v, %v", result, err)
	}
	listed, err := newTestGivenFolderWorld(t).call(HarnessToolFolderList, map[string]any{})
	if err != nil || !strings.Contains(listed, "Taxes") {
		t.Errorf("the folders: %q, %v", listed, err)
	}
}
