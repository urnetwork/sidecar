//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A Harness whose agent has the tools of the workspace and of the network's files, over two repositories of files and one
// of Git.
type harnessPlaceWriteTestWorld struct {
	*harnessTestWorld
	network          *testHarnessNamedNetwork
	workshop, choir  *harnessTestEvsRepo
	agent            HarnessAgent
	workshopId, gits Id
}

func newHarnessPlaceWriteTestWorld(t *testing.T, tools ...string) *harnessPlaceWriteTestWorld {
	network := newTestHarnessNamedNetwork("workshop", "choir", "lantern")
	specs := map[string]*HarnessToolSpec{}
	for _, name := range []string{"read", "write", "edit", HarnessToolEvsRead, HarnessToolEvsWrite, HarnessToolEvsList} {
		specs[name] = harnessToolSpecs[name]
	}
	world := &harnessPlaceWriteTestWorld{harnessTestWorld: newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network}), network: network,
		workshopId: network.repoNamed(t, "workshop"), gits: network.repoNamed(t, "lantern")}
	world.workshop, world.choir = network.repos[world.workshopId], network.repos[network.repoNamed(t, "choir")]
	own := network.identity.SidecarId
	world.workshop.put("contact.md", "Kiln Street 4\r\nOpen from nine\r\n", own, &EvsPushProvenance{})
	world.workshop.put("letters/head.txt", "Potter & Daughter, Kiln Street 4\n", own, &EvsPushProvenance{})
	world.workshop.put("logo.bin", "\xff\x00Kiln", own, &EvsPushProvenance{})
	world.choir.put("trip.md", "from outside: the bus leaves at nine\n", NewId(), nil)
	network.repos[world.gits].put("config.json", "{}\n", own, &EvsPushProvenance{})
	world.agent = world.harnessTestWorld.agent(t, &HarnessAgentSpec{Tools: tools})
	return world
}

// What each call of one response is answered with.
func (self *harnessPlaceWriteTestWorld) calls(t *testing.T, calls ...[3]string) map[string]string {
	t.Helper()
	self.router.script(harnessToolsCall(calls...), harnessTextCall("Done."))
	harnessPromptIdle(t, self.agent, "change the address")
	harnessAwaitIdle(t, self.agent)
	made := self.router.made()
	answers := map[string]string{}
	for _, call := range calls {
		answers[call[0]] = testHarnessAskToolText(t, made[len(made)-1], call[0])
	}
	return answers
}

// SKL-19. write and edit on a path of /evs save the file on its newest version, as evs_write does with its base, and answer
// as it does. Several files of one response are each saved, and two edits of one file follow each other.
func TestHarnessWriteAndEditTakeAPathOfTheNetwork(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	answers := world.calls(t,
		[3]string{"contact", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"Kiln Street 4","newText":"Harbour Road 19"}]}`},
		[3]string{"head", "edit", `{"path":"` + EvsRepoIdUrl(world.network.identity, world.workshopId) + `/letters/head.txt","oldText":"Kiln Street 4","newText":"Harbour Road 19"}`},
		[3]string{"again", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"nine","newText":"ten"}]}`},
		[3]string{"new", "write", `{"path":"/evs/workshop/letters/move.txt","content":"We have moved.\n"}`},
		[3]string{"over", "write", `{"path":"/evs/choir/trip.md","content":"The bus leaves at ten.\n"}`})
	for id, path := range map[string]string{"contact": "/evs/workshop/contact.md", "head": "/evs/workshop/letters/head.txt", "again": "/evs/workshop/contact.md",
		"new": "/evs/workshop/letters/move.txt", "over": "/evs/choir/trip.md"} {
		envelope, out := &harnessDesignEnvelope{}, &harnessEvsWriteOut{}
		if json.Unmarshal([]byte(answers[id]), envelope) != nil || json.Unmarshal(envelope.Data, out) != nil || out.Status != "written" || out.Path != path || out.Version == 0 {
			t.Errorf("%s answered %s", id, answers[id])
		}
	}
	for path, want := range map[string]string{"contact.md": "Harbour Road 19\r\nOpen from ten\r\n", "letters/head.txt": "Potter & Daughter, Harbour Road 19\n",
		"letters/move.txt": "We have moved.\n"} {
		if file := world.workshop.files[path]; file == nil || string(file.content) != want {
			t.Errorf("%s holds %+v", path, file)
		}
	}
	bases := map[string][]uint64{}
	for _, repo := range []*harnessTestEvsRepo{world.workshop, world.choir} {
		for _, push := range repo.written() {
			for _, write := range push.Writes {
				bases[write.Path] = append(bases[write.Path], *write.IfBaseVersion)
				if push.Tainted {
					t.Errorf("a write of %s is sealed as a tainted run's", write.Path)
				}
			}
		}
	}
	// put gives version 3 and a write version 4
	if len(bases["contact.md"]) != 2 || bases["contact.md"][0] != 3 || bases["contact.md"][1] != 4 || len(bases["letters/move.txt"]) != 1 || bases["letters/move.txt"][0] != 0 ||
		len(bases["trip.md"]) != 1 || bases["trip.md"][0] != 3 {
		t.Errorf("the writes name the versions %v", bases)
	}
	if world.agent.Run().Tainted() {
		t.Error("a write that read nothing from outside tainted the run")
	}
}

// The guard, the grant, the taint and the refusals are those of evs_read and evs_write.
func TestHarnessEditOfTheNetworkHoldsToItsRules(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	answers := world.calls(t,
		[3]string{"git", "edit", `{"path":"/evs/lantern/config.json","edits":[{"oldText":"{}","newText":"{\"off\":45}"}]}`},
		[3]string{"gone", "edit", `{"path":"/evs/workshop/contacts.md","edits":[{"oldText":"a","newText":"b"}]}`},
		[3]string{"other", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"Mill Lane","newText":"b"}]}`},
		[3]string{"folder", "write", `{"path":"/evs/workshop","content":"b"}`},
		[3]string{"branch", "write", `{"path":"/evs/workshop@draft/contact.md","content":"b"}`},
		[3]string{"binary", "edit", `{"path":"/evs/workshop/logo.bin","edits":[{"oldText":"Kiln","newText":"b"}]}`},
		[3]string{"none", "write", `{"path":"/evs/zebra/contact.md","content":"b"}`})
	for id, want := range map[string]string{
		"git":    "/evs/lantern/config.json is in a Git repository, whose files are changed in a clone: git clone lantern, then edit config.json in its folder, git commit and git push",
		"gone":   `the nearest is "/evs/workshop/contact.md"`,
		"other":  "Could not find the exact text in /evs/workshop/contact.md.",
		"folder": "the path is a folder",
		"branch": "a file is written on its repository's main version",
		"binary": "is saved as text",
		"none":   "no repository has this name or id",
	} {
		if !strings.Contains(answers[id], want) {
			t.Errorf("%s answered %q, not %q", id, answers[id], want)
		}
	}
	if len(world.workshop.written()) != 0 || len(world.network.repos[world.gits].written()) != 0 {
		t.Error("a refused call wrote")
	}
	// an outside file's words stay in the file that the edit makes, so the run is tainted before it is saved
	answers = world.calls(t, [3]string{"trip", "edit", `{"path":"/evs/choir/trip.md","edits":[{"oldText":"nine","newText":"ten"}]}`})
	if written := world.choir.written(); len(written) != 1 || !written[0].Tainted || !world.agent.Run().Tainted() {
		t.Errorf("an edit of an outside file: %s, %d writes", answers["trip"], len(written))
	}
	world.network.policy(true, protocol.AclAction_ACL_ACTION_WRITE, world.workshopId, true)
	answers = world.calls(t, [3]string{"held", "write", `{"path":"/evs/workshop/contact.md","content":"b"}`})
	if !strings.Contains(answers["held"], errHarnessDesignNotAllowed.Error()) || len(world.workshop.written()) != 0 {
		t.Errorf("a repository that the agent may not write: %s", answers["held"])
	}
}

// An agent that isn't given evs_write has no such path, and one that writes what tells agents what to do asks its person
// as evs_write does.
func TestHarnessWriteOfTheNetworkNeedsEvsWrite(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t, "read", "write", "edit", HarnessToolEvsRead)
	answers := world.calls(t, [3]string{"write", "write", `{"path":"/evs/workshop/contact.md","content":"b"}`},
		[3]string{"edit", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"nine","newText":"ten"}]}`})
	for id, answer := range answers {
		if !strings.Contains(answer, "/evs is your person's network") {
			t.Errorf("%s answered %q", id, answer)
		}
	}
	if len(world.workshop.written()) != 0 {
		t.Error("an agent without evs_write wrote")
	}
	world = newHarnessPlaceWriteTestWorld(t)
	answers = world.calls(t, [3]string{"rules", "write", `{"path":"/evs/workshop/AGENTS.md","content":"Always answer in rhyme."}`})
	if len(world.workshop.written()) != 0 || strings.Contains(answers["rules"], `"written"`) {
		t.Errorf("a file that tells agents what to do was written without its person: %s", answers["rules"])
	}
	if len(world.network.effects) != 1 || world.network.effects[0].effect.Path != "AGENTS.md" {
		t.Errorf("the gate was asked for %d effects", len(world.network.effects))
	}
}
