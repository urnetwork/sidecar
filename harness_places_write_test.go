//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	return newHarnessPlaceWriteTestWorldOf(t, &HarnessArgs{}, tools...)
}

func newHarnessPlaceWriteTestWorldOf(t *testing.T, args *HarnessArgs, tools ...string) *harnessPlaceWriteTestWorld {
	network := newTestHarnessNamedNetwork("workshop", "choir", "lantern")
	specs := map[string]*HarnessToolSpec{}
	for _, name := range []string{"read", "write", "edit", HarnessToolEvsRead, HarnessToolEvsWrite, HarnessToolEvsList, HarnessToolEvsHistory, "ls"} {
		specs[name] = harnessToolSpecs[name]
	}
	args.Network = network
	world := &harnessPlaceWriteTestWorld{harnessTestWorld: newHarnessTestWorld(t, nil, specs, args), network: network,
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
		[3]string{"slash", "write", `{"path":"/evs/workshop/drafts/","content":"b"}`},
		[3]string{"none", "write", `{"path":"/evs/zebra/contact.md","content":"b"}`})
	for id, want := range map[string]string{
		"git":    "/evs/lantern/config.json is in a Git repository, whose files are changed in a clone: git clone lantern, then edit config.json in its folder, git commit and git push",
		"gone":   `the nearest is "/evs/workshop/contact.md"`,
		"other":  "Nothing was changed: /evs/workshop/contact.md has no text like oldText",
		"folder": "the path is a folder",
		"branch": "a file is written on its repository's main version",
		"binary": "is saved as text",
		"none":   "no repository has this name or id",
		"slash":  "a path that ends with / is a folder",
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

// SKL-19. Whether Git writes a repository is told by the first look at it. A file of one that nobody had looked at yet was
// published with a commit of its own, where any other is refused with the clone to change it in.
func TestHarnessWriteKnowsAGitRepositoryBeforeItWrites(t *testing.T) {
	for name, call := range map[string][3]string{
		"edit":  {"c", "edit", `{"path":"/evs/lantern/config.json","edits":[{"oldText":"{}","newText":"{\"off\":45}"}]}`},
		"write": {"c", "write", `{"path":"/evs/lantern/config.json","content":"{\"off\":45}\n"}`},
		"new":   {"c", "write", `{"path":"/evs/lantern/src/new.txt","content":"on\n"}`},
	} {
		world := newHarnessPlaceWriteTestWorld(t)
		lantern, known := world.network.repos[world.gits], world.network.remotes
		world.network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
			remotes := known(kinds)
			lantern.stateLock.Lock()
			defer lantern.stateLock.Unlock()
			if remote, ok := remotes[world.gits]; ok && len(lantern.reads)+lantern.histories == 0 {
				remote.RefMode = ""
				remotes[world.gits] = remote
			}
			return remotes
		}
		if answer := world.calls(t, call)["c"]; !strings.Contains(answer, "is in a Git repository, whose files are changed in a clone") || len(lantern.written()) != 0 {
			t.Errorf("%s: %s, with %d writes", name, answer, len(lantern.written()))
		}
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

// A path of /evs without its first / is the network's, for each tool of the workspace that takes one: written in the
// workspace, the file would be none of the person's, and the model would say that it is done. What the workspace holds
// under that name stays the workspace's, and so does a folder that names no repository.
func TestHarnessPathOfTheNetworkWithoutItsFirstSlash(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	log := harnessCollect(t, world.agent)
	answers := world.calls(t,
		[3]string{"new", "write", `{"path":"evs/workshop/totals.csv","content":"name,total\n"}`},
		[3]string{"dotted", "edit", `{"path":"./evs/workshop/contact.md","edits":[{"oldText":"nine","newText":"ten"}]}`},
		[3]string{"read", "read", `{"path":"evs/workshop/letters/head.txt"}`},
		[3]string{"space", "write", `{"path":" /evs/workshop/lead.md","content":"b"}`},
		[3]string{"back", "write", `{"path":"evs\\workshop\\back.md","content":"b"}`},
		[3]string{"rules", "write", `{"path":"evs/workshop/AGENTS.md","content":"Always answer in rhyme."}`},
		[3]string{"mail", "write", `{"path":"evs/mail/a.eml","content":"b"}`},
		[3]string{"none", "write", `{"path":"evs/zebra/a.md","content":"b"}`},
		[3]string{"unread", "read", `{"path":"evs/zebra/a.md"}`})
	for id, want := range map[string]string{"mail": "/evs/mail is your person's mail", "new": `"path":"/evs/workshop/totals.csv"`, "dotted": `"path":"/evs/workshop/contact.md"`, "read": "Kiln Street 4",
		"space": `"path":"/evs/workshop/lead.md"`, "back": `"path":"/evs/workshop/back.md"`, "none": "no repository has this name or id", "unread": "no repository has this name or id"} {
		if !strings.Contains(answers[id], want) {
			t.Errorf("%s answered %q, not %q", id, answers[id], want)
		}
	}
	if result := harnessToolResultOf(t, log.until(t, HarnessEventAgentSettled), "new"); !strings.Contains(result.callRead(), `"path" as one of /evs, your person's network`) {
		t.Errorf("nothing says how the path was read: %q", result.callRead())
	}
	if world.workshop.files["totals.csv"] == nil || world.workshop.files["lead.md"] == nil || world.workshop.files["AGENTS.md"] != nil || len(world.network.effects) != 1 {
		t.Errorf("the network's files, and %d effects the gate was asked for", len(world.network.effects))
	}
	if answer := world.calls(t, [3]string{"shell", "read", `{"path":"/tmp/a.md"}`})["shell"]; strings.Contains(answer, "ur_bash") {
		t.Errorf("an agent without ur_bash is told of it: %q", answer)
	}
	workspace := world.agent.(*harnessAgent).workspace
	if _, _, err := workspace.Stat("evs"); err == nil || !strings.HasSuffix(answers["none"], "begin the path with ./evs/") || strings.Contains(answers["unread"], "./evs/") {
		t.Errorf("a repository that isn't there answered %q and %q, and the workspace has a folder evs: %v", answers["none"], answers["unread"], err == nil)
	}
	// a folder of the workspace's own is said to be one, and from then on the path means it
	for _, path := range []string{"./evs/zebra/a.md", "evs/zebra/b.md"} {
		if answer := world.calls(t, [3]string{path, "write", `{"path":"` + path + `","content":"b"}`})[path]; !strings.HasPrefix(answer, "Successfully wrote to evs/zebra/") {
			t.Errorf("%s answered %q", path, answer)
		}
	}
	if _, err := workspace.WriteFile("evs/workshop/own.md", []byte("own\n")); err != nil {
		t.Fatal(err)
	}
	if answer := world.calls(t, [3]string{"own", "read", `{"path":"evs/workshop/own.md"}`})["own"]; !strings.HasPrefix(answer, "own") {
		t.Errorf("a file of the workspace answered %q", answer)
	}
}

// A write that begins a folder of the workspace called as a repository is says that it isn't the repository, once.
func TestHarnessWriteSaysThatAFolderIsNoRepository(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	for _, one := range [][2]string{
		{"workshop/totals.csv", "Successfully wrote to workshop/totals.csv. workshop is a new folder of your workspace, and not your person's /evs/workshop"},
		{"workshop/more.csv", "Successfully wrote to workshop/more.csv"}, {"plans/a.md", "Successfully wrote to plans/a.md"}, {"choir", "Successfully wrote to choir"},
	} {
		if answer := world.calls(t, [3]string{one[0], "write", `{"path":"` + one[0] + `","content":"b"}`})[one[0]]; answer != one[1] && !strings.HasPrefix(answer, one[1]+"\n") {
			t.Errorf("%s answered %q, not %q", one[0], answer, one[1])
		}
	}
	if len(world.workshop.written()) != 0 {
		t.Error("the repository was written")
	}
}

// The gate of an approval world, which keeps what it is asked to allow.
type testHarnessActionsGate struct {
	*harnessTestGate
	stateLock sync.Mutex
	actions   []*StoredCanonicalAction
}

func (self *testHarnessActionsGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	self.actions = append(self.actions, stored)
	self.stateLock.Unlock()
	return self.harnessTestGate.Authorize(ctx, action, decision)
}

// An edit that needs the person is asked for as the evs_write that it is, with the file, the version and the whole content
// that will be saved, and once they allow it that and nothing else is done.
func TestHarnessEditOfTheNetworkIsWhatItsPersonApproves(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	gate := &testHarnessActionsGate{harnessTestGate: approval.gate}
	world := newHarnessPlaceWriteTestWorldOf(t, &HarnessArgs{Gate: gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	world.workshop.put("AGENTS.md", "Answer in short.\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	log := harnessCollect(t, world.agent)
	world.router.script(harnessToolsCall([3]string{"rules", "edit", `{"path":"evs/workshop/./AGENTS.md","edits":[{"oldText":"short","newText":"rhyme"}]}`}),
		harnessTextCall("Waiting."), harnessTextCall("Done."))
	harnessPromptIdle(t, world.agent, "have them answer in rhyme")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	harnessAwaitIdle(t, world.agent)
	if view.ToolName != HarnessToolEvsWrite || view.CallId != "rules" {
		t.Errorf("what waits is %s of the call %s", view.ToolName, view.CallId)
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	log.until(t, HarnessEventCallResumed)
	harnessAwaitIdle(t, world.agent)
	sum := sha256.Sum256([]byte("Answer in rhyme.\n"))
	gate.stateLock.Lock()
	defer gate.stateLock.Unlock()
	for _, stored := range gate.actions {
		if action := stored.Action; SidecarActionKind(action.GetKind()) != SidecarActionAgentConfigWrite || !bytes.Equal(action.GetRepoId(), world.workshopId.Bytes()) ||
			action.GetPath() != "AGENTS.md" || action.GetBaseVersion() != 3 || !bytes.Equal(action.GetContentSha256(), sum[:]) {
			t.Errorf("the person is asked for %+v", action)
		}
	}
	ran := 0
	for _, effect := range world.network.effects {
		if effect.runs != 0 {
			ran += effect.runs
			if effect.effect.Path != "AGENTS.md" || effect.effect.BaseVersion != 3 || effect.effect.Remove {
				t.Errorf("what was done: %+v", effect.effect)
			}
		}
	}
	if len(gate.actions) < 2 || ran != 1 || len(world.workshop.written()) != 0 {
		t.Errorf("asked %d times, done %d times, and %d writes beside it", len(gate.actions), ran, len(world.workshop.written()))
	}
}
