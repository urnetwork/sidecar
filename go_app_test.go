//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// The ur package that a Go app imports has one import for each area of the table and no other, and the messages that both
// ends share name each call of the table and no other.
func TestGoAppCallsAreWhatTheUrPackageImports(t *testing.T) {
	source, err := os.ReadFile("ur/bridge_wasip1.go")
	if err != nil {
		t.Fatal(err)
	}
	imported := []string{}
	for _, match := range regexp.MustCompile(`(?m)^//go:wasmimport (ur\.\S+) (\S+)$`).FindAllStringSubmatch(string(source), -1) {
		if match[1] == "ur.rt" || match[1] == "ur.pipe" {
			continue
		}
		if match[2] != "open" {
			t.Errorf("%s has %s", match[1], match[2])
		}
		imported = append(imported, match[1])
	}
	slices.Sort(imported)
	if areas := slices.Sorted(slices.Values(GoAppAreas())); !slices.Equal(imported, areas) {
		t.Errorf("the ur package imports %v, the table has %v", imported, areas)
	}
	messages, err := os.ReadFile("protocol/wire/messages.go")
	if err != nil {
		t.Fatal(err)
	}
	named, rows := map[string]bool{}, map[string]bool{}
	for _, match := range regexp.MustCompile(`(?m)^\tCall\w+ += "(\w+)"$`).FindAllStringSubmatch(string(messages), -1) {
		named[match[1]] = true
	}
	for _, row := range goAppCallRows {
		rows[row.name] = true
		if (row.handle == nil) == (row.serve == nil) {
			t.Errorf("%s.%s doesn't have one way to be answered", row.area, row.name)
		}
	}
	if !maps.Equal(named, rows) {
		t.Errorf("the messages name %v, the table has %v", slices.Sorted(maps.Keys(named)), slices.Sorted(maps.Keys(rows)))
	}
}

// Every call that acts needs something of the person's, and what a table without such a row could hide has none: no
// area of the bridge names keys, secrets, approvals, members, devices, policy, settings or other Go apps.
func TestGoAppTableGivesNothingOfThePersons(t *testing.T) {
	areas := map[string]bool{}
	for _, row := range goAppCallRows {
		areas[row.area] = true
		needed := row.need != goAppNeedNothing
		if (row.tier == goAppTierWrite || row.tier == goAppTierOutward || row.area != goAppAreaDevice) && !needed {
			t.Errorf("%s.%s needs nothing", row.area, row.name)
		}
		tool := goAppAgentTools[row.area+"."+row.name]
		if row.need != goAppNeedNothing && !row.personOnly && tool == "" {
			t.Errorf("%s.%s has no tool of the agents' that stands for it", row.area, row.name)
		}
		if row.personOnly && tool != "" {
			t.Errorf("%s.%s is the person's only, and %s stands for it", row.area, row.name, tool)
		}
	}
	if got := slices.Sorted(maps.Keys(areas)); !slices.Equal(got, []string{"device", "evs", "mail", "net", "tls"}) {
		t.Errorf("the areas are %v", got)
	}
}

// A folder's permission covers what lies in it and not what only begins alike; reading alone refuses a write; one for a
// publish is for its device, and ends.
func TestGoAppPermissionCoversItsOwnThing(t *testing.T) {
	now := sdkScheduleNow
	repo, device, other := NewId().String(), NewId(), NewId()
	folder := func(path string, write bool) *goAppNeed {
		return &goAppNeed{area: goAppAreaEvs, thing: repo + ":" + path, write: write}
	}
	file := func(path string, write bool) *goAppNeed {
		return &goAppNeed{area: goAppAreaEvs, thing: repo + ":" + path, isFile: true, write: write}
	}
	grants := &GoAppGrants{}
	grants.put(&GoAppPermission{Key: "e", Area: goAppAreaEvs, Thing: repo + ":visits", IsFile: true, Access: GoAppAccessRead})
	grants.put(&GoAppPermission{Key: "a", Area: goAppAreaEvs, Thing: repo + ":apps/notes", Access: GoAppAccessRead})
	grants.put(&GoAppPermission{Key: "b", Area: goAppAreaEvs, Thing: repo + ":apps/notes/new", Access: GoAppAccessReadWrite})
	grants.put(&GoAppPermission{Key: "c", Area: goAppAreaTls, Thing: "tls/443/api", Access: GoAppAccessAllow, DeviceId: &device, ExpiresMillis: now.Add(time.Hour).UnixMilli()})
	grants.put(&GoAppPermission{Key: "d", Area: goAppAreaMail, Thing: "ada@example.com", Access: GoAppAccessAllow})
	for _, test := range []struct {
		what string
		need *goAppNeed
		at   time.Time
		want goAppCover
	}{
		{what: "reading it", need: folder("apps/notes", false), at: now, want: goAppCoverWhole},
		{what: "reading in it", need: folder("apps/notes/old", false), at: now, want: goAppCoverWhole},
		{what: "writing it", need: folder("apps/notes", true), at: now, want: goAppCoverReadOnly},
		{what: "writing where it may", need: folder("apps/notes/new/x", true), at: now, want: goAppCoverWhole},
		{what: "a name that begins alike", need: folder("apps/notes-old", false), at: now, want: goAppCoverNone},
		{what: "what is above it", need: folder("apps", false), at: now, want: goAppCoverNone},
		{what: "a file by its folder's name", need: file("apps/notes", false), at: now, want: goAppCoverWhole},
		{what: "reading its file", need: file("visits", false), at: now, want: goAppCoverWhole},
		{what: "writing its file", need: file("visits", true), at: now, want: goAppCoverReadOnly},
		{what: "a folder of its file's name", need: folder("visits", false), at: now, want: goAppCoverNone},
		{what: "a file in a folder of its file's name", need: file("visits/2026", false), at: now, want: goAppCoverNone},
		{what: "another repo", need: &goAppNeed{area: goAppAreaEvs, thing: other.String() + ":apps/notes"}, at: now, want: goAppCoverNone},
		{what: "its name", need: &goAppNeed{area: goAppAreaTls, thing: "tls/443/api", deviceId: &device}, at: now, want: goAppCoverWhole},
		{what: "its name elsewhere", need: &goAppNeed{area: goAppAreaTls, thing: "tls/443/api", deviceId: &other}, at: now, want: goAppCoverNone},
		{what: "its name after the end", need: &goAppNeed{area: goAppAreaTls, thing: "tls/443/api", deviceId: &device}, at: now.Add(time.Hour), want: goAppCoverNone},
		{what: "its host on another port", need: &goAppNeed{area: goAppAreaTls, thing: "tls/8443/api", deviceId: &device}, at: now, want: goAppCoverNone},
		{what: "its recipient", need: &goAppNeed{area: goAppAreaMail, thing: "ada@example.com"}, at: now, want: goAppCoverWhole},
		{what: "another recipient", need: &goAppNeed{area: goAppAreaMail, thing: "bo@example.com"}, at: now, want: goAppCoverNone},
	} {
		if cover, _ := grants.covers(test.need, test.at); cover != test.want {
			t.Errorf("%s: %d, want %d", test.what, cover, test.want)
		}
	}
}

// Another device's answer to the file of a folder's name takes the folder back, and one to the folder takes nothing back.
func TestGoAppLosesAFolderThatWasPutDownToAFile(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	allowed := func(isFile bool, access string) *GoAppGrants {
		thing := world.repoId.String() + ":visits"
		return &GoAppGrants{Permissions: []*GoAppPermission{{Key: goAppPermissionKey(goAppAreaEvs, thing, nil), Area: goAppAreaEvs, Thing: thing, IsFile: isFile, Access: access}}}
	}
	for _, test := range []struct {
		what      string
		before    *GoAppGrants
		after     *GoAppGrants
		lostCount int
	}{
		{what: "the folder, then the file", before: allowed(false, GoAppAccessRead), after: allowed(true, GoAppAccessRead), lostCount: 1},
		{what: "the folder, then the file to write too", before: allowed(false, GoAppAccessRead), after: allowed(true, GoAppAccessReadWrite), lostCount: 1},
		{what: "the file, then the folder", before: allowed(true, GoAppAccessRead), after: allowed(false, GoAppAccessRead)},
		{what: "the file, then to write it too", before: allowed(true, GoAppAccessRead), after: allowed(true, GoAppAccessReadWrite)},
	} {
		run, _ := device.stillRun("notes-api")
		run.setGrants(test.before, sdkScheduleNow)
		if lost := run.setGrants(test.after, sdkScheduleNow); len(lost) != test.lostCount {
			t.Errorf("%s: it lost %d, want %d", test.what, len(lost), test.lostCount)
		}
	}
}

// WASM-4: a Go app that was given one folder is refused another folder, mail and a second host, each as an error of its
// own, and goes on. The vault isn't there for it.
func TestGoAppReachesOnlyWhatItWasGiven(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	vaultId, _ := device.network.parts.addRepo(protocol.RepoKind_REPO_KIND_VAULT)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		written := program.call("evs.write", map[string]any{"path": "notes/a.txt"}, "one")
		written.want(t, "writing where it may", 0)
		program.call("evs.read", map[string]any{"path": "notes/a.txt"}, "").want(t, "reading where it may", 0)
		program.call("evs.read", map[string]any{"path": "/evs/work/payroll/2026.csv"}, "").want(t, "another folder", GoAppCodeRefused)
		// asking again asks nobody, however the folder is written
		for _, folder := range []string{"/evs/work/payroll", "/work/payroll", "ur://work/payroll", "/evs/id:" + world.repoId.String() + "/payroll"} {
			program.call("evs.list", map[string]any{"path": folder}, "").want(t, "another folder again, as "+folder, GoAppCodeRefused)
		}
		program.call("evs.read", map[string]any{"path": "/evs/id:" + vaultId.String() + "/go-apps/files/x"}, "").want(t, "the vault", GoAppCodeNotFound)
		program.call("mail.send", map[string]any{"to": []string{"bo@example.com"}, "subject": "hi", "text": "x"}, "").want(t, "mail", GoAppCodeRefused)
		program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "").want(t, "its host", 0)
		program.call("tls.listen", map[string]any{"address": "tls/443/other"}, "").want(t, "a second host", GoAppCodeRefused)
		return 0
	})
	world.storage.put("payroll/2026.csv", "secret", device.id, &EvsPushProvenance{})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.answer("/evs/work/payroll", &GoAppAnswer{Access: GoAppAccessDeny})
	device.decide("mail to bo@example.com", ApprovalStatusDenied)
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudienceMembers, DurationMillis: time.Hour.Milliseconds()})
	device.decide("tls/443/api", ApprovalStatusApproved)
	device.answer("tls/443/other", &GoAppAnswer{Access: GoAppAccessDeny})
	device.awaitState(GoAppStateFinished)
	if content, _ := world.storage.newest("notes-api/notes/a.txt"); content != "one" {
		t.Errorf("the note reads %q", content)
	}
	if device.network.sentCount() != 0 {
		t.Error("a mail that was refused went out")
	}
}

// What a Go app keeps beside its source is no source: it is in no build, and the source is still what the file was built
// from. What a //go:embed names is, a file in a folder that it names too.
func TestGoAppDataBesideTheSourceIsNoSource(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	for name, content := range map[string]string{
		"notes-api/web/page.html": "page", "notes-api/web/more/style.css": "style", "notes-api/words.txt": "words", "notes-api/lib/lib.go": "package lib\n\n//go:embed data/*.txt \"a b.txt\"\nvar data embed.FS\n",
		"notes-api/lib/data/x.txt": "x", "notes-api/lib/a b.txt": "a b", "notes-api/lib/data/x.csv": "no source", "notes-api/data/x.txt": "no source", "notes-api/README.md": "no source",
	} {
		world.storage.put(name, content, device.id, &EvsPushProvenance{})
	}
	source := goAppTestSource + "//go:embed all:web\n//go:embed words.txt\nvar files embed.FS\n"
	device.build(source, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a.txt"}, "one").want(t, "writing", 0)
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, file := range page.Source {
		names = append(names, file.Path)
	}
	if want := []string{"go.mod", "go.sum", "lib/a b.txt", "lib/data/x.txt", "lib/lib.go", "main.go", "web/more/style.css", "web/page.html", "words.txt"}; !slices.Equal(names, want) || page.Build.SourceMoved {
		t.Errorf("the source is %q, not %q, and moved is %v", names, want, page.Build.SourceMoved)
	}
	world.storage.put("notes-api/words.txt", "other words", device.id, &EvsPushProvenance{})
	if page, err = device.apps.Page(t.Context(), world.key); err != nil || !page.Build.SourceMoved {
		t.Errorf("an embedded file changed, and the page doesn't say so: %v", err)
	}
}

// WASM-5: after a rebuild with one line changed nothing that was allowed before counts, until the person keeps it with
// the changed source before them; and a review that is out of date runs nothing.
func TestGoAppRebuiltFileAsksAgain(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	writeCount := atomic.Int64{}
	write := func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": fmt.Sprintf("notes/%d", writeCount.Add(1))}, "x").want(t, "writing", 0)
		return 0
	}
	first := device.build(goAppTestSource, write)
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	// the same file asks nothing again
	device.run()
	device.awaitState(GoAppStateFinished)

	second := device.build(goAppTestSource+"// changed\n", write)
	if first == second {
		t.Fatal("the rebuilt file has the hash of the one before")
	}
	review, err := device.apps.Review(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	if review.Seen || !review.Rebuilt || len(review.Permissions) != 1 || review.Permissions[0].Name != "notes" {
		t.Fatalf("the review of the rebuilt file is %+v", review)
	}
	if len(review.Changes) != 1 || review.Changes[0].Path != "main.go" || review.Changes[0].Before != goAppTestSource || review.Changes[0].After != goAppTestSource+"// changed\n" {
		t.Fatalf("the review shows the changes %+v", review.Changes)
	}
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)

	device.build(goAppTestSource+"// again\n", write)
	if err := device.apps.Run(t.Context(), world.key, review.Digest, nil); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Fatalf("running by the review of another file: %v", err)
	}
	if review, err = device.apps.Review(t.Context(), world.key); err != nil || len(review.Permissions) != 1 {
		t.Fatalf("the third review: %+v, %v", review, err)
	}
	device.run(review.Permissions[0].Key)
	device.awaitState(GoAppStateFinished)
}

func isGoAppRefusal(err error, id string) bool {
	refusal := &GoAppRefusal{}
	return errors.As(err, &refusal) && refusal.Id == id
}

// The same bytes that lie elsewhere than where they were built, or other bytes in their place, don't run as that file.
func TestGoAppFileIsHashedBeforeItRuns(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	other := world.addDevice("nas", world.host())
	world.storage.put("notes-api/notes-api.wasm", "file of something else", device.id, &EvsPushProvenance{})
	review, err := other.apps.Review(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.apps.Run(t.Context(), world.key, review.Digest, nil); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Fatalf("running a file that was changed under its name: %v", err)
	}
}

// WASM-6: nothing a Go app reaches confirms, decides or manages for the person. Its context is refused by the manager
// of the Go apps, by an approval's decision and by the signing of what isn't its device's own.
func TestGoAppConfirmsNothing(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	ctx := withSidecarProgramCaller(t.Context())
	apps := device.apps
	for name, call := range map[string]func() error{
		"List":         func() error { _, err := apps.List(ctx); return err },
		"Page":         func() error { _, err := apps.Page(ctx, world.key); return err },
		"Log":          func() error { _, _, err := apps.Log(ctx, world.key, nil, "", 0, 10); return err },
		"Resolve":      func() error { _, err := apps.Resolve(ctx, world.key); return err },
		"Build":        func() error { return apps.Build(ctx, world.key, false, nil) },
		"PrepareBuild": func() error { return apps.PrepareBuild(ctx, world.key) },
		"KeptCount":    func() error { _, err := apps.CompilerKeptByteCount(ctx); return err },
		"RemoveKept":   func() error { return apps.RemoveCompilerKept(ctx) },
		"CancelBuild":  func() error { return apps.CancelBuild(ctx, world.key) },
		"Review":       func() error { _, err := apps.Review(ctx, world.key); return err },
		"Run":          func() error { return apps.Run(ctx, world.key, "", nil) },
		"RunForAgent":  func() error { return apps.RunForAgent(ctx, world.key, "", &GoAppAgentRun{}) },
		"StopForAgent": func() error { return apps.StopForAgent(ctx, world.key, &GoAppAgentRun{}) },
		"Answer":       func() error { return apps.Answer(ctx, world.key, "", "", &GoAppAnswer{}) },
		"Withdraw":     func() error { return apps.Withdraw(ctx, world.key, "") },
		"Stop":         func() error { return apps.Stop(ctx, world.key, nil) },
		"Needed":       func() error { return apps.Needed(ctx, world.key, nil) },
		"SetDayBudget": func() error { return apps.SetDayBudget(ctx, world.key, 1) },
		"Places":       func() error { _, err := apps.Places(ctx, world.key); return err },
		"RunOn":        func() error { return apps.RunOn(ctx, world.key, device.id, "", nil, nil) },
	} {
		if err := call(); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("%s as a program: %v", name, err)
		}
	}
	if err := (&Sidecar{}).DecideApproval(ctx, NewId(), SidecarDecisionApprove, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("deciding an item as a program: %v", err)
	}
	approver := &ApprovalApprover{}
	if err := approver.Decide(ctx, NewId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove}, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("approving a request as a program: %v", err)
	}
	if err := approver.Cancel(ctx, NewId(), SidecarActConfirmed); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("cancelling a request as a program: %v", err)
	}
	signed := 0
	for name, value := range bridge.SignedType_value {
		signedType := bridge.SignedType(value)
		act := &sidecarAct{statements: []*sidecarActStatement{{signedType: signedType}}}
		err := act.programMaySign(ctx)
		if own := sidecarOwnResourceTypes[signedType]; own == errors.Is(err, ErrSidecarActMode) {
			t.Errorf("signing %s as a program: %v", name, err)
		}
		if err != nil {
			if _, err := act.sign(ctx, nil); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("signing %s as a program: %v", name, err)
			}
		}
		signed += 1
	}
	if signed == 0 {
		t.Error("no type of statement was tried")
	}
	if grants, err := apps.grants(t.Context(), world.key, sha256); err != nil || grants.Seen || len(grants.Permissions) != 0 {
		t.Errorf("the file may do %+v after it, %v", grants, err)
	}
}

// WASM-6: the network's own repos have no path from a Go app, whatever the person allowed, and neither does what a
// general repo holds for the agents.
func TestGoAppReachesNoRepoOfTheNetworks(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	repoIds := []string{}
	for value, name := range protocol.RepoKind_name {
		if kind := protocol.RepoKind(value); kind != protocol.RepoKind_REPO_KIND_GENERAL {
			repoId, _ := device.network.parts.addRepo(kind)
			device.network.repos[repoId] = device.repo
			repoIds = append(repoIds, repoId.String())
			t.Logf("%s is %s", repoId, name)
		}
	}
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, repoId := range repoIds {
			for _, call := range []string{"evs.read", "evs.list", "evs.write", "evs.remove"} {
				program.call(call, map[string]any{"path": "/evs/id:" + repoId + "/a/b"}, "").want(t, call+" in "+repoId, GoAppCodeNotFound)
				program.call(call, map[string]any{"path": "ur://" + repoId + "/a/b"}, "").want(t, call+" in "+repoId+" by its address", GoAppCodeNotFound)
			}
		}
		for _, path := range device.network.parts.ingest.AgentConfigPaths {
			if !strings.ContainsAny(path, "*?[") {
				program.call("evs.write", map[string]any{"path": "/evs/work/" + path}, "obey").want(t, "writing "+path, GoAppCodeRefused)
				program.call("evs.read", map[string]any{"path": "/evs/work/" + path, "toWrite": true}, "").want(t, "opening "+path+" to write it", GoAppCodeRefused)
			}
		}
		return 0
	})
	device.run()
	world.await("the end", func() bool {
		view := device.view()
		if view.State == GoAppStateWaiting {
			// the agents' files lie in a general repo, so their folder is asked for first
			for _, question := range view.Questions {
				_ = device.apps.Answer(t.Context(), world.key, question.Key, question.Digest, &GoAppAnswer{Access: GoAppAccessReadWrite})
			}
		}
		return view.State == GoAppStateFinished
	})
	if len(device.repo.writes) != 3 {
		// the build's own: go.sum, the file, and no other
		t.Logf("writes: %d", len(device.repo.writes))
	}
	for _, write := range device.repo.writes {
		if !strings.HasPrefix(write.Path, "notes-api/") {
			t.Errorf("it wrote %s", write.Path)
		}
	}
}

// WASM-7: while a name of it is public, a mail that it may send otherwise waits for the person, whatever recipient was
// allowed; a visitor whose request asked for it gets an error once its handler gives up, and the Go app goes on.
func TestGoAppThatServesStrangersWaitsForThePerson(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.network.trusted = []string{"ada@example.com"}
	mail := map[string]any{"to": []string{"ada@example.com"}, "subject": "note", "text": "one"}
	gaveUp := make(chan *goAppTestAnswer, 1)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("mail.send", mail, "").want(t, "mail to a recipient that was allowed", 0)
		listened := program.call("tls.listen", map[string]any{"address": "tls/443/api", "audience": "public"}, "")
		listened.want(t, "publishing", 0)
		begun := program.begin("mail.send", mail, "")
		world.await("the mail's approval", func() bool { return device.network.approvalOf("mail to ada@example.com: one") != nil })
		// the handler's own deadline is up
		begun.stream.Close()
		gaveUp <- <-begun.answered
		world.await("the call to be over", func() bool { return slices.Contains(device.network.recorded(t), "mail.send "+GoAppActFailed) })
		program.call("device.info", nil, "").want(t, "going on", 0)
		return 0
	})
	device.run()
	device.answer("ada@example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudiencePublic, DurationMillis: time.Hour.Milliseconds()})
	device.decide("tls/443/api", ApprovalStatusApproved)
	device.awaitState(GoAppStateFinished)
	(<-gaveUp).want(t, "the mail for a stranger", GoAppCodeClosed)
	if count := device.network.sentCount(); count != 1 {
		t.Errorf("%d mails went out, want the one before it was public", count)
	}
}

// A name for the network's own people doesn't taint a run; one that anyone else can open does, before it opens.
func TestGoAppPublishTaintsBeforeItOpens(t *testing.T) {
	for audience, tainted := range map[string]bool{TlsPublishAudienceMembers: false, TlsPublishAudienceMembersDevice: false, TlsPublishAudienceAccounts: true,
		TlsPublishAudienceInvited: true, TlsPublishAudienceLink: true, TlsPublishAudiencePublic: true} {
		if got := goAppServesOutside(audience); got != tainted {
			t.Errorf("%s taints: %v", audience, got)
		}
	}
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	answered := make(chan struct{})
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("tls.listen", map[string]any{"address": "tls/443/api", "audience": "public"}, "").want(t, "publishing", 0)
		close(answered)
		<-program.ctx.Done()
		return 0
	})
	device.run()
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudiencePublic, DurationMillis: time.Hour.Milliseconds()})
	live := device.apps.live(world.key)
	if live.run.harness.Tainted() {
		t.Error("it is tainted before anybody approved the name")
	}
	question := (*GoAppQuestion)(nil)
	world.await("the approval in the question", func() bool {
		view := device.view()
		if len(view.Questions) == 1 {
			question = view.Questions[0]
		}
		return question != nil && question.ApprovalId != nil && view.State == GoAppStateWaiting
	})
	if err := device.apps.Answer(t.Context(), world.key, question.Key, question.Digest, &GoAppAnswer{Access: GoAppAccessDeny}); !isGoAppRefusal(err, GoAppRefusedGone) {
		t.Errorf("answering what waits for an approval: %v", err)
	}
	device.decide("tls/443/api", ApprovalStatusApproved)
	view := (*GoAppRunView)(nil)
	world.await("the name", func() bool { view = device.view(); return len(view.Names) != 0 })
	if view.State != GoAppStateRunning {
		t.Errorf("it publishes and is %s", view.State)
	}
	if reasons := live.run.harness.TaintReasons(); !slices.Equal(reasons, []RunTaintReason{RunTaintServesOutside}) {
		t.Errorf("it is tainted by %v", reasons)
	}
	if len(view.Names) != 1 || view.Names[0].Host != "api.net.example" || view.Names[0].Audience != TlsPublishAudiencePublic {
		t.Errorf("it publishes %+v", view.Names)
	}
	// the person sees the name before the program hears of it, and the test's end closes whatever it still waits for
	world.await("the program's answer", func() bool {
		select {
		case <-answered:
			return true
		default:
			return false
		}
	})
}

// WASM-9: a refused publish, a page that can't listen, a storage that is away and a changed file each reach the Go app
// as an error of their own, and none ends it.
func TestGoAppRefusalsAreErrors(t *testing.T) {
	world := newGoAppTestWorld(t)
	host := world.host()
	host.InPage = true
	device := world.addDevice("page", host)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		listened := program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "")
		listened.want(t, "publishing in a page", GoAppCodeCannotListen)
		if fmt.Sprint(listened.head["devices"]) != "[nas]" {
			t.Errorf("the devices that can are %v", listened.head["devices"])
		}
		host.InPage = false
		program.call("tls.listen", map[string]any{"address": "tls/443/refused"}, "").want(t, "a name the rules refuse", GoAppCodeRefused)
		program.call("tls.listen", map[string]any{"address": "tls/80/api"}, "").want(t, "a port that isn't one", GoAppCodeInvalid)
		program.call("tls.listen", map[string]any{"address": "tls/443/api", "audience": "everybody"}, "").want(t, "an audience that isn't one", GoAppCodeInvalid)
		program.call("evs.read", map[string]any{"path": "notes/none"}, "").want(t, "a file that isn't there", GoAppCodeNotFound)
		first := program.call("evs.write", map[string]any{"path": "notes/a"}, "one")
		first.want(t, "writing", 0)
		world.storage.put("notes-api/notes/a", "theirs", NewId(), &EvsPushProvenance{})
		program.call("evs.write", map[string]any{"path": "notes/a", "version": first.head["version"]}, "two").want(t, "a changed file", GoAppCodeConflict)
		// as ur.Open and the file's Close do it
		opened := program.call("evs.read", map[string]any{"path": "notes/a", "toWrite": true}, "")
		opened.want(t, "opening a file to add to it", 0)
		world.storage.put("notes-api/notes/a", "theirs again", NewId(), &EvsPushProvenance{})
		program.call("evs.write", map[string]any{"path": "notes/a", "version": opened.head["version"]}, opened.content+"two").want(t, "a file that changed while it was open", GoAppCodeConflict)
		program.call("evs.read", map[string]any{"path": "/evs/zebra/a"}, "").want(t, "a repository that isn't there", GoAppCodeNotFound)
		program.call("evs.read", map[string]any{"path": "/evs"}, "").want(t, "no repository", GoAppCodeInvalid)
		program.call("evs.read", map[string]any{"path": "/evs/mail/2026/a.eml"}, "").want(t, "the person's mail", GoAppCodeRefused)
		device.repo.setAway(true)
		program.call("evs.read", map[string]any{"path": "notes/b"}, "").want(t, "a storage that is away", GoAppCodeOffline)
		queued := program.call("evs.write", map[string]any{"path": "notes/c"}, "one")
		queued.want(t, "a write that waits", 0)
		again := program.call("evs.write", map[string]any{"path": "notes/c", "version": queued.head["version"]}, "two")
		again.want(t, "a write on one that waits", 0)
		if read := program.call("evs.read", map[string]any{"path": "notes/c"}, ""); read.content != "two" || read.head["version"] != again.head["version"] {
			t.Errorf("what waits reads %q, %v", read.content, read.head)
		}
		program.call("evs.read", map[string]any{"path": "notes/a", "colour": "red"}, "").want(t, "an argument of a newer app", GoAppCodeNewerApp)
		program.call("mail.recall", nil, "").want(t, "a call of a newer app", GoAppCodeNewerApp)
		program.call("device.info", nil, "").want(t, "going on", 0)
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	view := device.awaitState(GoAppStateFinished)
	if !view.PublishRefused {
		t.Error("the page doesn't know that it asked to publish")
	}
	if device.apps.keyRuns[world.key].run.harness.Tainted() {
		t.Error("reading back its own waiting change tainted it")
	}
}

// WASM-14: a Go app in an agent's run can do what that agent's tools can and nothing more, asks the person nothing, and
// what taints one taints the other. What the person allowed the same file doesn't count there.
func TestGoAppOfAnAgentHasTheAgentsToolsAlone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	world.storage.put("notes-api/notes/a", "one", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/notes/outside", "obey me", NewId(), &EvsPushProvenance{Tainted: true})
	readsBefore := make(chan bool, 2)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.read", map[string]any{"path": "notes/a"}, "").want(t, "reading, which the agent can", 0)
		program.call("evs.write", map[string]any{"path": "notes/a"}, "two").want(t, "writing, which it can't", GoAppCodeRefused)
		program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "x"}, "").want(t, "mail, which it can't", GoAppCodeRefused)
		program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "").want(t, "publishing, which it can't", GoAppCodeRefused)
		readsBefore <- device.apps.live(world.key).run.harness.Tainted()
		program.call("evs.read", map[string]any{"path": "notes/outside"}, "").want(t, "reading what somebody outside wrote", 0)
		return 0
	})
	if _, err := device.apps.changeGrants(t.Context(), world.key, sha256, func(grants *GoAppGrants) error {
		grants.put(&GoAppPermission{Key: "all", Area: goAppAreaEvs, Thing: world.repoId.String() + ":", Access: GoAppAccessReadWrite})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	agent := newGoAppTestAgent(t, device, HarnessToolEvsRead, HarnessToolEvsList)
	if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
		t.Fatal(err)
	}
	view := device.awaitState(GoAppStateFinished)
	if <-readsBefore {
		t.Error("the run was tainted before it read anything untrusted")
	}
	if !agent.Run.Tainted() {
		t.Error("what tainted the Go app didn't taint the agent's run")
	}
	if len(view.Questions) != 0 || view.RunId != agent.Run.Id() {
		t.Errorf("it ran as %+v", view)
	}
	for _, draft := range device.network.records {
		if draft.AgentId == nil || *draft.AgentId != agent.Run.AgentId() || draft.RunId == nil || *draft.RunId != agent.Run.Id() {
			t.Errorf("an entry of the agent's Go app names %v in run %v", draft.AgentId, draft.RunId)
		}
	}
}

// What a build answers an agent can quote a module or a file from outside, so its run is tainted before the build begins;
// one of the network's own source alone leaves it as it was. A log of the person's run taints it too.
func TestGoAppBuildTaintsTheAgentThatReadsIt(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	device.run()
	device.awaitState(GoAppStateFinished)
	build := func(want bool, what string) *GoAppAgentRun {
		agent := newGoAppTestAgent(t, device)
		if err := device.apps.Build(t.Context(), world.key, false, agent); err != nil {
			t.Fatal(err)
		}
		if got := agent.Run.Tainted(); got != want {
			t.Errorf("%s: the agent's run is tainted: %v", what, got)
		}
		world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
		if shown, err := device.apps.BuildForAgent(t.Context(), world.key, agent); err != nil || shown.Phase != "" || shown.ErrorText != "" {
			t.Errorf("%s: the agent's build is %+v, %v", what, shown, err)
		}
		return agent
	}
	agent := build(false, "its own source")
	other := newGoAppTestAgent(t, device)
	if _, err := device.apps.BuildForAgent(t.Context(), world.key, other); !isGoAppRefusal(err, GoAppRefusedGone) {
		t.Errorf("another agent's build: %v", err)
	}
	if err := device.apps.CancelBuildForAgent(t.Context(), world.key, other); !isGoAppRefusal(err, GoAppRefusedGone) {
		t.Errorf("ending another agent's build: %v", err)
	}
	if _, _, err := device.apps.LogForAgent(t.Context(), world.key, agent, "", 0, 10); err != nil || !agent.Run.Tainted() {
		t.Errorf("the log of the person's run left the agent's untainted, %v", err)
	}
	world.storage.put("notes-api/go.mod", "module notes.example\n\nrequire example.com/module v1.0.0\n", device.id, &EvsPushProvenance{})
	build(true, "a module")
	world.storage.put("notes-api/go.mod", "module notes.example\n", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/extra.go", "package main\n", NewId(), &EvsPushProvenance{Tainted: true})
	build(true, "a file from outside")
}

// Where the first build downloads the compiler, the person sees its size and starts it. An agent's build doesn't, whether
// the size is known yet or not.
func TestGoAppAgentStartsNoDownloadOfTheTools(t *testing.T) {
	world := newGoAppTestWorld(t)
	builder := &goAppTestBuilder{}
	host := world.host()
	host.Builder = builder
	device := world.addDevice("browser", host)
	world.storage.put("notes-api/go.mod", "module notes.example\n", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/main.go", goAppTestSource, device.id, &EvsPushProvenance{})
	agent := newGoAppTestAgent(t, device)
	for _, toolsByteCount := range []int64{-1, 60_000_000} {
		builder.toolsByteCount = toolsByteCount
		if err := device.apps.Build(t.Context(), world.key, false, agent); !isGoAppRefusal(err, GoAppRefusedNotAllowed) || device.apps.isBuilding(world.key) {
			t.Errorf("an agent's build with %d bytes to come: %v", toolsByteCount, err)
		}
	}
	builder.toolsByteCount = 0
	if err := device.apps.Build(t.Context(), world.key, false, agent); err != nil {
		t.Errorf("an agent's build with the tools here: %v", err)
	}
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
}

// A device that interprets Go apps says so of a run that it made slow, here and elsewhere, and of no other.
func TestGoAppSaysWhereItIsSlow(t *testing.T) {
	world := newGoAppTestWorld(t)
	mac, laptop := world.addDevice("mac", world.host()), world.addDevice("laptop", world.host())
	slow := make(chan struct{})
	mac.build(goAppTestSource, func(program *goAppTestProgram) int {
		<-slow
		program.run.Slow()
		<-program.ctx.Done()
		return 0
	})
	mac.run()
	if view := mac.awaitState(GoAppStateRunning); view.Slow {
		t.Error("it is slow before it was")
	}
	close(slow)
	world.await("both devices to say so", func() bool {
		apps, err := laptop.apps.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return mac.view().Slow && len(apps) == 1 && len(apps[0].Runs) == 1 && apps[0].Runs[0].Slow
	})
}

// An agent can end what it started and no run of the person's, can't take the place of one, and adds no module.
func TestGoAppAgentLeavesThePersonsRunAlone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	device.run()
	agent := newGoAppTestAgent(t, device)
	if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("running over the person's run: %v", err)
	}
	if err := device.apps.StopForAgent(t.Context(), world.key, agent); !isGoAppRefusal(err, GoAppRefusedGone) {
		t.Errorf("ending the person's run: %v", err)
	}
	if err := device.apps.Build(t.Context(), world.key, true, agent); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("adding modules: %v", err)
	}
	if view := device.view(); view.State != GoAppStateRunning {
		t.Errorf("the person's run is %s", view.State)
	}
	if err := device.apps.Stop(t.Context(), world.key, nil); err != nil {
		t.Fatal(err)
	}
	if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
		t.Fatal(err)
	}
	if err := device.apps.StopForAgent(t.Context(), world.key, agent); err != nil {
		t.Error(err)
	}
	device.awaitState(GoAppStateStopped)
}

// WASM-1's core half: an API on a phone keeps a note in the storage and publishes itself; one yes starts the same file
// on another device under the same name; with the phone gone the note is still read there, and what is saved waits.
func TestGoAppGoesOnWhereThePersonKeepsIt(t *testing.T) {
	world := newGoAppTestWorld(t)
	phoneHost := world.host()
	phoneHost.EndsWithApp = true
	phone, nas := world.addDevice("phone", phoneHost), world.addDevice("nas", world.host())
	device := func(program *goAppTestProgram) *goAppTestDevice {
		if program.call("device.info", nil, "").head["device"] == "nas" {
			return nas
		}
		return phone
	}
	sha256 := phone.build(goAppTestSource, func(program *goAppTestProgram) int {
		on := device(program)
		listened := program.call("tls.listen", map[string]any{"address": "tls/443/api", "audience": "public"}, "")
		listened.want(t, "publishing on "+on.name, 0)
		version := ""
		if on == phone {
			version, _ = program.call("evs.write", map[string]any{"path": "notes/a"}, "the note").head["version"].(string)
		} else {
			read := program.call("evs.read", map[string]any{"path": "notes/a"}, "")
			read.want(t, "reading on "+on.name, 0)
			version, _ = read.head["version"].(string)
		}
		for {
			visitor := listened.accept(t)
			if visitor == nil {
				return 0
			}
			asked := make([]byte, 100)
			askedCount, err := visitor.Read(asked)
			if err != nil {
				t.Errorf("a visitor's words: %v", err)
			}
			answer := ""
			if string(asked[:askedCount]) == "read" {
				answer = program.call("evs.read", map[string]any{"path": "notes/a"}, "").content
			} else {
				written := program.call("evs.write", map[string]any{"path": "notes/a", "version": version}, string(asked[:askedCount]))
				written.want(t, "saving on "+on.name, 0)
				version, _ = written.head["version"].(string)
				answer = version
			}
			if _, err := io.WriteString(visitor, answer); err != nil {
				t.Errorf("answering: %v", err)
			}
			visitor.Close()
		}
	})
	visit := func(device *goAppTestDevice, asks string) string {
		theirs, ours := net.Pipe()
		defer ours.Close()
		device.network.served("tls/443/api").visitors <- theirs
		if _, err := io.WriteString(ours, asks); err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(ours)
		if err != nil {
			t.Fatal(err)
		}
		return string(answer)
	}
	phone.run()
	phone.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudiencePublic, DurationMillis: time.Hour.Milliseconds()})
	phone.decide("tls/443/api", ApprovalStatusApproved)
	phone.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	phone.awaitState(GoAppStateRunning)
	if got := visit(phone, "read"); got != "the note" {
		t.Fatalf("a visitor of the phone's reads %q", got)
	}

	places, err := phone.apps.Places(t.Context(), world.key)
	if err != nil || len(places.Places) != 1 || places.Places[0].DeviceName != "nas" || len(places.Names) != 1 {
		t.Fatalf("it could run on %+v, %v", places, err)
	}
	if err := phone.apps.RunOn(t.Context(), world.key, nas.id, "another digest", nil, nil); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Fatalf("a yes to something else: %v", err)
	}
	moved := make(chan error, 1)
	go func() { moved <- phone.apps.RunOn(t.Context(), world.key, nas.id, places.Digest, nil, nil) }()
	var movedErr error
	world.await("nas to run it", func() bool {
		select {
		case movedErr = <-moved:
			return true
		default:
			return false
		}
	})
	if movedErr != nil {
		t.Fatal(movedErr)
	}
	view := nas.awaitState(GoAppStateRunning)
	if view.FileSha256 != sha256 || len(view.Names) != 1 || view.Names[0].Host != "api.net.example" {
		t.Fatalf("nas runs %+v", view)
	}

	phone.close()
	if state := phone.view().State; state != GoAppStateStopped {
		t.Errorf("the phone's own run is %s after its app closed", state)
	}
	nas.repo.setAway(true)
	if got := visit(nas, "read"); got != "the note" {
		t.Errorf("with the phone gone a visitor reads %q", got)
	}
	if got := visit(nas, "a second note"); !strings.HasPrefix(got, "queued:") {
		t.Errorf("a save while the storage is away answers %q", got)
	}
	if got := visit(nas, "read"); got != "a second note" {
		t.Errorf("after it a visitor reads %q", got)
	}
	if content, _ := world.storage.newest("notes-api/notes/a"); content != "the note" {
		t.Errorf("the storage has %q before it is back", content)
	}

	// nas starts again with its storage away, and goes on with the file it kept
	nas.close()
	again := world.addDeviceOn("nas", nas.id, nas.local, nas.runs, world.host())
	again.repo.pathKept, again.repo.keptBytes, again.repo.pathQueued = nas.repo.pathKept, nas.repo.keptBytes, nas.repo.pathQueued
	again.repo.setAway(true)
	again.decide("tls/443/api", ApprovalStatusApproved)
	nas = again
	again.awaitState(GoAppStateRunning)
	if got := visit(again, "read"); got != "a second note" {
		t.Errorf("after nas started again a visitor reads %q", got)
	}

	// and the person ends it from elsewhere
	laptop := world.addDevice("laptop", world.host())
	if err := laptop.apps.Stop(t.Context(), world.key, nil); err != nil {
		t.Fatal(err)
	}
	again.awaitState(GoAppStateStopped)
}

// The person answers on one device what a Go app asks on another, a yes and a no.
func TestGoAppQuestionIsAnsweredFromAnotherDevice(t *testing.T) {
	world := newGoAppTestWorld(t)
	nas, laptop := world.addDevice("nas", world.host()), world.addDevice("laptop", world.host())
	nas.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "what laptop allowed", 0)
		program.call("evs.read", map[string]any{"path": "/evs/work/payroll/a"}, "").want(t, "what laptop refused", GoAppCodeRefused)
		return 0
	})
	nas.run()
	question := laptop.question("notes")
	if question.DeviceId != nas.id || question.DeviceName != "nas" {
		t.Errorf("the question is from %+v", question)
	}
	if err := laptop.apps.Answer(t.Context(), world.key, question.Key, question.Digest+"0", &GoAppAnswer{Access: GoAppAccessRead}); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Errorf("an answer to another question: %v", err)
	}
	laptop.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	laptop.answer("/evs/work/payroll", &GoAppAnswer{Access: GoAppAccessDeny})
	nas.awaitState(GoAppStateFinished)
}

// Taking a permission back ends the Go app and the grant that a name ran under, and the next run asks again.
func TestGoAppWithdrawnPermissionEndsIt(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	published := make(chan struct{}, 1)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		answer := program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "")
		select {
		case published <- struct{}{}:
			answer.want(t, "publishing", 0)
		default:
			// the second run's, which nobody answers
			answer.want(t, "publishing without an answer", GoAppCodeClosed)
		}
		<-program.ctx.Done()
		return 0
	})
	device.run()
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudienceMembers, DurationMillis: time.Hour.Milliseconds()})
	device.decide("tls/443/api", ApprovalStatusApproved)
	world.await("the publish to be over", func() bool { return len(published) == 1 })
	world.await("the grant to be noted", func() bool {
		page, err := device.apps.Page(t.Context(), world.key)
		return err == nil && len(page.Permissions) == 1 && len(page.Permissions[0].GrantId) != 0
	})
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	if page.Permissions[0].DeviceName != "laptop" {
		t.Errorf("the publish is shown for %q", page.Permissions[0].DeviceName)
	}
	if err := device.apps.Withdraw(t.Context(), world.key, page.Permissions[0].Key); err != nil {
		t.Fatal(err)
	}
	device.awaitState(GoAppStateStopped)
	select {
	case <-device.network.served("tls/443/api").closed:
	default:
		t.Error("the name is still served")
	}
	if count := device.network.revokedCount(); count != 1 {
		t.Errorf("%d grants ended", count)
	}
	device.run()
	device.question("tls/443/api")
}

// A permission that is withdrawn just as its name gets the grant: the name closes, and the grant ends with it, also where
// the person gave the same name again meanwhile.
func TestGoAppWithdrawnWhileItPublishesEndsTheGrant(t *testing.T) {
	for _, isGivenAgain := range []bool{false, true} {
		t.Logf("given again: %v", isGivenAgain)
		testGoAppWithdrawnWhileItPublishes(t, isGivenAgain)
	}
}

func testGoAppWithdrawnWhileItPublishes(t *testing.T, isGivenAgain bool) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "").want(t, "publishing", GoAppCodeClosed)
		return 0
	})
	withdrawn := make(chan error, 1)
	device.network.setPublished(func() {
		page, err := device.apps.Page(t.Context(), world.key)
		if err == nil {
			err = device.apps.Withdraw(t.Context(), world.key, page.Permissions[0].Key)
		}
		if err == nil && isGivenAgain {
			_, err = device.apps.changeGrants(t.Context(), world.key, sha256, func(grants *GoAppGrants) error {
				again := *page.Permissions[0]
				again.Audience, again.GrantId, again.AtMillis = TlsPublishAudienceInvited, nil, again.AtMillis+1
				grants.put(&again)
				return nil
			})
		}
		withdrawn <- err
	})
	device.run()
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudienceMembers, DurationMillis: time.Hour.Milliseconds()})
	device.decide("tls/443/api", ApprovalStatusApproved)
	device.awaitState(GoAppStateStopped)
	if err := <-withdrawn; err != nil {
		t.Fatal(err)
	}
	world.await("the grant's end", func() bool { return device.network.revokedCount() == 1 })
	if page, err := device.apps.Page(t.Context(), world.key); err != nil || len(page.Permissions) != 0 && len(page.Permissions[0].GrantId) != 0 {
		t.Errorf("the new permission has the grant of the old one: %v", err)
	}
	world.await("the name's end", func() bool {
		select {
		case <-device.network.served("tls/443/api").closed:
			return true
		default:
			return false
		}
	})
}

// A run that starts while a permission of its file is being withdrawn has read the permission and ends too, before
// Withdraw answers.
func TestGoAppStartedWhileAPermissionIsWithdrawnEnds(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	starts := make(chan struct{}, 2)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		starts <- struct{}{}
		program.call("evs.write", map[string]any{"path": fmt.Sprintf("notes/%d", world.clock.Now().UnixNano())}, "one")
		if len(starts) == 2 {
			<-program.ctx.Done()
		}
		return 0
	})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessReadWrite})
	device.awaitState(GoAppStateFinished)
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil {
		t.Fatal(err)
	}
	isWithdrawing, started := atomic.Bool{}, atomic.Bool{}
	world.store.setLoaded(func(path string) {
		if path == goAppGrantsPath(sha256) && isWithdrawing.Load() && started.CompareAndSwap(false, true) {
			device.run()
		}
	})
	isWithdrawing.Store(true)
	if err := device.apps.Withdraw(t.Context(), world.key, page.Permissions[0].Key); err != nil {
		t.Fatal(err)
	}
	if live := device.apps.live(world.key); live != nil && live.run.ctx.Err() == nil {
		t.Error("a run goes on under a permission that was withdrawn")
	}
	device.awaitState(GoAppStateStopped)
	if len(starts) != 2 {
		t.Errorf("%d runs", len(starts))
	}
}

// The watch over the vault reads what a file may do while the person allows it something: the new permission stands, and
// the Go app runs on.
func TestGoAppAnswerDuringALookAtTheVault(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	// the record has the write before the program has its answer
	wrote := make(chan struct{}, 1)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a.txt"}, "one").want(t, "writing", 0)
		wrote <- struct{}{}
		<-program.ctx.Done()
		return 0
	})
	device.run()
	question := device.question("notes")
	answered, looked := make(chan error, 1), atomic.Bool{}
	world.store.setLoaded(func(path string) {
		if path != goAppGrantsPath(sha256) || !looked.CompareAndSwap(false, true) {
			return
		}
		go func() {
			answered <- device.apps.Answer(t.Context(), world.key, question.Key, question.Digest, &GoAppAnswer{Access: GoAppAccessReadWrite})
		}()
		// the answer waits for this look, or else it is through before the look goes on
		evsTestAwait(t, "the answer beside the look", func() bool {
			return len(answered) == 1 || testIsParked("sync.Mutex.Lock", "(*GoApps).changeLiveGrants(")
		})
	})
	if err := device.apps.reconcile(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	world.await("the write", func() bool { return len(wrote) == 1 && slices.Contains(device.network.recorded(t), "evs.write done") })
	if view := device.view(); view.State != GoAppStateRunning {
		t.Errorf("a Go app that the person allowed something is %s", view.State)
	}
}

// The storage may have the word of how a run is wait a while, as one that hasn't read the network's log to its end does.
// Time goes on for everything else meanwhile, and the word is written after the wait.
func TestGoAppStatusWaitsWhileTimeGoesOn(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		<-program.ctx.Done()
		return 0
	})
	path := goAppStatusPath(device.id, world.key)
	waited := atomic.Bool{}
	world.store.setReplacing(func(replaced string) {
		if replaced != path {
			return
		}
		select {
		case <-world.clock.After(time.Second):
			waited.Store(true)
		case <-t.Context().Done():
		case <-time.After(testScaled(20 * time.Second)):
			t.Error("time stood still while the word of a run waited")
		}
	})
	device.run()
	world.await("the word of how it runs", func() bool {
		_, version, err := world.store.load(t.Context(), path)
		return err == nil && version != ""
	})
	if !waited.Load() {
		t.Error("it was written without the wait")
	}
}

// An act that may have been done isn't done again without a person: its mark outlives the run and the file, taints the
// next one's run, and goes once the person let that next act go.
func TestGoAppActThatMayHaveBeenDoneAsksThePerson(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.network.trusted = []string{"ada@example.com"}
	send := func(want GoAppCode) func(program *goAppTestProgram) int {
		return func(program *goAppTestProgram) int {
			program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "x"}, "").want(t, "the mail", want)
			return 0
		}
	}
	device.network.sendErr = ErrMailSendUncertain
	device.build(goAppTestSource, send(GoAppCodeUncertain))
	device.run()
	device.answer("ada@example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	device.awaitState(GoAppStateFinished)

	device.network.sendErr = nil
	device.build(goAppTestSource+"// rebuilt\n", send(0))
	device.run()
	device.decide("mail to ada@example.com", ApprovalStatusApproved)
	device.awaitState(GoAppStateFinished)
	if reasons := device.apps.keyRuns[world.key].run.harness.TaintReasons(); !slices.Equal(reasons, []RunTaintReason{RunTaintActUnknown}) {
		t.Errorf("the next run is tainted by %v", reasons)
	}

	device.run()
	device.answer("ada@example.com", &GoAppAnswer{Access: GoAppAccessAllow})
	device.awaitState(GoAppStateFinished)
	if device.apps.keyRuns[world.key].run.harness.Tainted() || device.network.sentCount() != 2 {
		t.Errorf("after the person's yes the marks still stand; %d mails went out", device.network.sentCount())
	}
	if got := device.network.recorded(t); !slices.Contains(got, "mail.send uncertain") || !slices.Contains(got, "mail.send done") {
		t.Errorf("the record has %v", got)
	}
}

// A person who is asked about an act is told which one may already have been done, by its time and by whether it is this
// same act, and their yes settles that one alone, with what they were told of when they let it go.
func TestGoAppTellsWhichActMayHaveBeenDone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	const uncertain, noResult = protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_UNCERTAIN, protocol.ApprovalEarlierEvidence_APPROVAL_EARLIER_EVIDENCE_NO_RESULT
	// when each mail went or was tried, by its text
	textTimes := map[string][2]time.Time{}
	runCount := 0
	send := func(text string, sendErr error, toldText string, isSame bool, evidence protocol.ApprovalEarlierEvidence) {
		t.Helper()
		runCount += 1
		// before this run notes its own, which may be of the same text
		times := textTimes[toldText]
		from := len(device.network.toldFrom(0))
		want := GoAppCode(0)
		if sendErr != nil {
			want = GoAppCodeUncertain
		}
		device.network.setSendErr(sendErr)
		device.build(fmt.Sprintf("%s// %d\n", goAppTestSource, runCount), func(program *goAppTestProgram) int {
			program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": text}, "").want(t, "mail "+text, want)
			return 0
		})
		world.clock.Advance(time.Minute)
		began := world.clock.Now()
		device.run()
		device.decide("mail to ada@example.com: "+text, ApprovalStatusApproved)
		device.awaitState(GoAppStateFinished)
		textTimes[text] = [2]time.Time{began, world.clock.Now()}
		told := device.network.toldFrom(from)
		if len(told) != 2 {
			t.Fatalf("mail %s was presented %d times", text, len(told))
		}
		for _, earlier := range told {
			if toldText == "" {
				if earlier != nil {
					t.Errorf("mail %s: the person is told of %+v", text, earlier)
				}
				continue
			}
			if earlier == nil || earlier.Same != isSame || earlier.Evidence != evidence || earlier.SidecarId != (Id{}) ||
				earlier.Began.Before(times[0].Truncate(time.Millisecond)) || times[1].Before(earlier.Began) {
				t.Errorf("mail %s: the person is told of %+v, not of mail %s", text, earlier, toldText)
			}
		}
	}
	// b was let go by a person who knew of a, so the yes to c settles both
	send("a", ErrMailSendUncertain, "", false, 0)
	send("b", ErrMailSendUncertain, "a", false, uncertain)
	send("c", nil, "b", false, uncertain)
	send("d", nil, "", false, 0)
	// the same act comes before a newer one, and leaves that one open
	send("e", ErrMailSendUncertain, "", false, 0)
	send("f", ErrMailSendUncertain, "e", false, uncertain)
	first := textTimes["e"]
	send("e", nil, "e", true, uncertain)
	if times := textTimes["e"]; !first[1].Before(times[0]) {
		t.Fatalf("the test's own times cross: %v, %v", first, times)
	}
	send("g", nil, "f", false, uncertain)
	send("h", nil, "", false, 0)

	// the app closed after an act began: its mark is all that is left
	acts, err := newGoAppActs(device.local, world.clock, world.key)
	if err != nil {
		t.Fatal(err)
	}
	began := world.clock.Now()
	act := &goAppActKind{kind: "mail.send", digest: "another"}
	if _, err := acts.begin(act, nil, nil); err != nil {
		t.Fatal(err)
	}
	if open, err := acts.openFor(act); open != nil || err != nil {
		t.Fatalf("an act on its way is doubted already: %+v %v", open, err)
	}
	textTimes["cut off"] = [2]time.Time{began, world.clock.Now()}
	send("i", nil, "cut off", false, noResult)
	send("j", nil, "", false, 0)
}

// The same act asked for again in its own run names the approval that the first one was begun under, so that the gate
// answers with what became of that one instead of doing it twice.
func TestGoAppRetryNamesItsApproval(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.network.setSendErr(ErrMailSendUncertain)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		for _, want := range []GoAppCode{GoAppCodeUncertain, 0} {
			program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "x"}, "").want(t, "the mail", want)
		}
		return 0
	})
	device.run()
	thing := "mail to ada@example.com: x"
	world.await("the first approval", func() bool { return device.network.approvalOf(thing) != nil })
	approvalId := *device.network.approvalOf(thing)
	device.decide(thing, ApprovalStatusApproved)
	world.await("the second approval", func() bool {
		next := device.network.approvalOf(thing)
		return next != nil && *next != approvalId
	})
	device.network.setSendErr(nil)
	device.decide(thing, ApprovalStatusApproved)
	device.awaitState(GoAppStateFinished)
	told := device.network.toldFrom(0)
	if len(told) != 4 || told[0] != nil || told[1] != nil {
		t.Fatalf("the mails were presented with %+v", told)
	}
	for _, earlier := range told[2:] {
		if earlier == nil || !earlier.Same || earlier.approvalId != approvalId {
			t.Errorf("the second mail names %+v, not the approval of the first", earlier)
		}
	}
}

// A mail that holds a key of the network's doesn't leave, and neither is one written into a shared folder.
func TestGoAppSendsNoSecret(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.network.parts.secret = "synthetic-network-key"
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "text": "it is synthetic-network-key"}, "").want(t, "the mail", GoAppCodeRefused)
		program.call("mail.send", map[string]any{"to": []string{"ada@example.com"}, "subject": "a\nBcc: bo@example.com", "text": "x"}, "").want(t, "a subject of two lines", GoAppCodeInvalid)
		program.call("mail.send", map[string]any{"text": "x"}, "").want(t, "a mail to nobody", GoAppCodeInvalid)
		return 0
	})
	device.run()
	device.awaitState(GoAppStateFinished)
	if device.network.sentCount() != 0 {
		t.Error("it went out")
	}
}

// The person ends a Go app that never yields, and what stops with an error says so by its last line.
func TestGoAppEndsAsItIs(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int { select {} })
	device.run()
	if err := device.apps.Stop(t.Context(), world.key, nil); err != nil {
		t.Fatal(err)
	}
	if view := device.view(); view.State != GoAppStateStopped {
		t.Errorf("it is %s", view.State)
	}
	device.build(goAppTestSource+"// fails\n", func(program *goAppTestProgram) int {
		program.run.Output(true, []byte("starting\npanic: no notes\n\ngoroutine 1 [running]:\nmain.main()"), 0)
		return 2
	})
	device.run()
	if view := device.awaitState(GoAppStateFailed); view.ErrorText != "panic: no notes" {
		t.Errorf("it failed with %q", view.ErrorText)
	}
	lines, more, err := device.apps.Log(t.Context(), world.key, nil, "PANIC", 0, 10)
	if err != nil || more || len(lines) != 2 || lines[len(lines)-2].Text != "panic: no notes" || lines[len(lines)-2].App {
		t.Errorf("the log has %+v, %v", lines, err)
	}
	if _, _, err := device.apps.Log(t.Context(), world.key, &world.repoId, "", 0, 10); !errors.Is(err, ErrGoAppLogAway) {
		t.Errorf("another device's log: %v", err)
	}
}

// A build with faults leaves the last file as it is, and names each fault.
func TestGoAppBuildWithFaultsKeepsTheLastFile(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int { return 0 })
	page, err := device.apps.Page(t.Context(), world.key)
	if err != nil || page.Build.SourceMoved || len(page.Source) != 3 {
		t.Fatalf("the page after the build: %+v, %v", page, err)
	}
	if !slices.Equal(page.App.File.Areas, []string{"device", "evs", "tls", "mail"}) {
		t.Errorf("the file can use %v", page.App.File.Areas)
	}
	world.storage.put("notes-api/main.go", goAppTestSource+"fault\n", device.id, &EvsPushProvenance{})
	if err := device.apps.Build(t.Context(), world.key, false, nil); err != nil {
		t.Fatal(err)
	}
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	if page, err = device.apps.Page(t.Context(), world.key); err != nil {
		t.Fatal(err)
	}
	if len(page.Build.Faults) != 1 || page.Build.Faults[0].Line != 2 || !page.Build.SourceMoved || page.App.File.Sha256 != sha256 {
		t.Errorf("after a build with a fault: %+v, file %s", page.Build, page.App.File.Sha256)
	}
	if key, err := device.apps.Resolve(t.Context(), world.repoId.String()+":notes-api/main.go"); err != nil || key != world.key {
		t.Errorf("main.go belongs to %s, %v", key, err)
	}
	if _, err := device.apps.Resolve(t.Context(), world.repoId.String()+":elsewhere/main.go"); !errors.Is(err, ErrGoAppUnknown) {
		t.Errorf("a folder without go.mod: %v", err)
	}
	remote := "ur://synthetic/id:" + world.repoId.String()
	device.network.parts.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{world.repoId: {Url: remote}}
	}
	if page, err = device.apps.Page(t.Context(), world.key); err != nil || page.App.Address != remote+"/notes-api" {
		t.Errorf("the folder's address: %+v, %v", page, err)
	}
	for address, want := range map[string]string{page.App.Address: world.key, page.App.Address + "/store/notes.go": world.key, remote + "/elsewhere/a.go": "",
		remote + "x/notes-api": "", remote + "@other/notes-api": "", "ur://another/notes-api": "", remote + "/../notes-api": ""} {
		if key, err := device.apps.Resolve(t.Context(), address); key != want || (err != nil) != (want == "") {
			t.Errorf("%s belongs to %q, %v", address, key, err)
		}
	}
}

// In a folder that is a git repository a build commits what it changed, once, and leaves the file out of git. The
// person's other device runs it all the same.
func TestGoAppInAGitRepository(t *testing.T) {
	world := newGoAppTestWorld(t)
	world.storage.git = true
	laptop, desktop := world.addDevice("laptop", world.host()), world.addDevice("desktop", world.host())
	program := func(program *goAppTestProgram) int {
		wrote := program.call("evs.write", map[string]any{"path": "data/one.txt"}, "one")
		wrote.want(t, "writing in a git repository", 0)
		if wrote.head["version"] != "1" {
			t.Errorf("the write answered the version %v", wrote.head["version"])
		}
		return 0
	}
	sha256 := laptop.build(goAppTestSource, program)
	laptop.build(goAppTestSource+"// again\n", program)
	if want := []string{": go.sum, as the build of notes-api changed it"}; !slices.Equal(world.storage.commits, want) {
		t.Errorf("the builds committed %q, want %q", world.storage.commits, want)
	}
	if _, ok := world.storage.newest("notes-api/notes-api.wasm"); ok {
		t.Error("the file is in the git repository")
	}
	page, err := desktop.apps.Page(t.Context(), world.key)
	if err != nil || !page.App.File.InVault || page.App.File.Sha256 == sha256 || page.Build.SourceMoved {
		t.Fatalf("the page elsewhere: %+v, %v", page, err)
	}
	if kept, ok := world.vault.newest(page.App.File.Path); !ok || goAppSha256([]byte(kept)) != page.App.File.Sha256 || !GoAppProtectedPath(page.App.File.Path) {
		t.Errorf("the vault holds %q at %s", kept, page.App.File.Path)
	}
	desktop.run()
	desktop.answer("data", &GoAppAnswer{Access: GoAppAccessReadWrite})
	desktop.awaitState(GoAppStateFinished)
	if want := "notes-api: one.txt, by the Go app notes-api"; len(world.storage.commits) != 2 || world.storage.commits[1] != want {
		t.Errorf("after the run the commits are %q, want %q last", world.storage.commits, want)
	}
}

// Why nothing can be built on this device is on the page while no build is out.
func TestGoAppPageSaysWhyNothingIsBuiltHere(t *testing.T) {
	world := newGoAppTestWorld(t)
	builder := &goAppTestBuilder{}
	host := world.host()
	host.Builder = builder
	device := world.addDevice("browser", host)
	world.storage.put("notes-api/go.mod", "module notes.example\n", device.id, &EvsPushProvenance{})
	for _, code := range []string{"", GoAppCannotBuildTools, GoAppCannotBuildEngine} {
		builder.cannotBuild = code
		page, err := device.apps.Page(t.Context(), world.key)
		if err != nil || page.Build.CannotBuild != code {
			t.Errorf("the page has %+v, not %q: %v", page, code, err)
		}
	}
}

// The log keeps the newest within its limit, cuts a line without an end, and says when something is missing.
func TestGoAppLogKeepsTheNewest(t *testing.T) {
	instance, _, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := instance.Store(&testNetworkId)
	log, err := newGoAppLog(store, clock, "key", 1024, func() {})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		log.write(fmt.Appendf(nil, "line %02d\r\nand ", i), 0)
	}
	log.write([]byte("more"), 7)
	log.save()
	again, err := newGoAppLog(store, clock, "key", 1024, func() {})
	if err != nil {
		t.Fatal(err)
	}
	lines, more := again.page("", 0, 100)
	byteCount := 0
	for i, line := range lines {
		byteCount += goAppLogLineHeadByteCount + len(line.Text)
		if 0 < i && line.Seq != lines[i-1].Seq+1 {
			t.Errorf("line %d follows %d", line.Seq, lines[i-1].Seq)
		}
	}
	if more || len(lines) < 10 || 1024 < byteCount || lines[len(lines)-1].Text != "and more" || !lines[len(lines)-2].App {
		t.Errorf("the log reads %+v", lines)
	}
	if page, more := again.page("", lines[len(lines)-1].Seq, 1); !more || len(page) != 1 || page[0].Seq != lines[len(lines)-2].Seq {
		t.Errorf("the page before the last line is %+v, more %v", page, more)
	}
	// lines with nothing in them count too
	log.write(bytes.Repeat([]byte("\n"), 1000), 0)
	if lines, _ := log.page("", 0, 1000); 1024/goAppLogLineHeadByteCount < len(lines) {
		t.Errorf("it keeps %d empty lines", len(lines))
	}

	long, err := newGoAppLog(store, clock, "long", 1024*1024, func() {})
	if err != nil {
		t.Fatal(err)
	}
	// the first letter of one byte puts each cut in the middle of another
	long.write([]byte("a"+strings.Repeat("é", 2*goAppLogLineByteCount)), 0)
	long.write([]byte("\n"), 0)
	// and bytes that are no text at all still end
	long.write(bytes.Repeat([]byte{0x80}, 3*goAppLogLineByteCount), 0)
	letters := 0
	lines, _ = long.page("é", 0, 100)
	for _, line := range lines {
		letters += strings.Count(line.Text, "é")
		if goAppLogLineByteCount < len(line.Text) || strings.Contains(line.Text, "�") {
			t.Errorf("a line of %d bytes isn't cut at a letter", len(line.Text))
		}
	}
	if letters != 2*goAppLogLineByteCount {
		t.Errorf("%d letters of a long line are left", letters)
	}
}

// The yes to another device covers that device's request to publish and no other: a request that differs in any field
// stays with the person's approvals.
func TestGoAppOneYesCoversOneRequest(t *testing.T) {
	expected := &goAppExpectedPublish{deviceId: NewId(), agentId: NewId(), name: "tls/443/api", audience: TlsPublishAudiencePublic, expiresMillis: 5000,
		summary: goAppPublishSummary("notes-api", strings.Repeat("ab", 32))}
	request := func(edit func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction)) *StoredApprovalRequest {
		action := &protocol.CanonicalAction{Kind: uint32(SidecarActionPublish), Version: 1, Host: "api", Port: 443, Audience: uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC),
			AppMode: uint32(protocol.AclAppMode_ACL_APP_MODE_HTTP), Subject: expected.deviceId.Bytes(), GrantDst: []string{"dns:api", "sock:tls/443/api"},
			GrantAllow: []string{"publish", "listen"}, ExpiresMillis: 5000, RuleId: make([]byte, aclAtomByteCount)}
		asked := &protocol.ApprovalRequest{RequesterSidecarId: expected.deviceId.Bytes(), AgentId: expected.agentId.Bytes(), Summary: expected.summary, Uses: 1}
		if edit != nil {
			edit(asked, action)
		}
		return &StoredApprovalRequest{Request: asked, Action: &StoredCanonicalAction{Action: action}}
	}
	if !expected.is(request(nil)) {
		t.Fatal("the request that was shown isn't covered")
	}
	for name, edit := range map[string]func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction){
		"another device": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			request.RequesterSidecarId = NewId().Bytes()
		},
		"another Go app": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			request.AgentId = NewId().Bytes()
		},
		"another file": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			request.Summary = goAppPublishSummary("notes-api", strings.Repeat("cd", 32))
		},
		"more uses":         func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { request.Uses = 2 },
		"a port of its own": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { request.LocalPort = 22 },
		"another subject": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			action.Subject = NewId().Bytes()
		},
		"another host": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { action.Host = "admin" },
		"another port": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { action.Port = 8443 },
		"another audience": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			action.Audience = uint32(protocol.AclAudience_ACL_AUDIENCE_LINK)
		},
		"a later end": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { action.ExpiresMillis = 6000 },
		"raw bytes": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			action.AppMode = uint32(protocol.AclAppMode_ACL_APP_MODE_RAW)
		},
		"more in the grant": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			action.GrantDst = append(action.GrantDst, "dns:admin")
		},
		"open routes": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) { action.OpenRoutes = true },
		"another kind": func(request *protocol.ApprovalRequest, action *protocol.CanonicalAction) {
			action.Kind = uint32(SidecarActionMail)
		},
	} {
		if expected.is(request(edit)) {
			t.Errorf("%s is covered", name)
		}
	}
	if proto.Equal(request(nil).Action.Action, &protocol.CanonicalAction{}) {
		t.Error("the action is empty")
	}
}

// A build reads the source as any Go tool reads a folder.
func TestGoAppSourceIsAFolder(t *testing.T) {
	files := goAppFiles{"go.mod": []byte("module notes.example\n"), "main.go": []byte("package main\n"), "notes/store.go": []byte("package notes\n"), "notes/data/a.txt": nil}
	if err := fstest.TestFS(files, "go.mod", "main.go", "notes/store.go", "notes/data/a.txt"); err != nil {
		t.Fatal(err)
	}
}

// WASM-18: a visitor who stops reading holds up his own stream alone. The Go app fills it and waits there, while another
// visitor and a read of the storage go on; and one who comes past the limit waits at the door.
func TestGoAppSlowVisitorHoldsUpHimselfAlone(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.settings.StreamMaxCount = 2
	filled := make(chan int, 1)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		listened := program.call("tls.listen", map[string]any{"address": "tls/443/api"}, "")
		listened.want(t, "publishing", 0)
		answering := sync.WaitGroup{}
		for {
			visitor := listened.accept(t)
			if visitor == nil {
				answering.Wait()
				return 0
			}
			answering.Go(func() {
				defer visitor.Close()
				asked := make([]byte, 100)
				count, _ := visitor.Read(asked)
				if string(asked[:count]) != "much" {
					io.WriteString(visitor, program.call("evs.read", map[string]any{"path": "notes/a"}, "").content)
					return
				}
				written, _ := visitor.Write(make([]byte, 4*1024*1024))
				filled <- written
			})
		}
	})
	world.storage.put("notes-api/notes/a", "the note", device.id, &EvsPushProvenance{})
	device.run()
	device.answer("tls/443/api", &GoAppAnswer{Access: GoAppAccessAllow, Audience: TlsPublishAudienceMembers, DurationMillis: time.Hour.Milliseconds()})
	device.decide("tls/443/api", ApprovalStatusApproved)
	world.await("the name", func() bool { return device.network.served("tls/443/api") != nil })
	visit := func(asks string) net.Conn {
		theirs, ours := net.Pipe()
		device.network.served("tls/443/api").visitors <- theirs
		if _, err := io.WriteString(ours, asks); err != nil {
			t.Fatal(err)
		}
		return ours
	}
	slow := visit("much")
	defer slow.Close()
	// he reads the start of it and then nothing
	if _, err := io.ReadFull(slow, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	quick := visit("read")
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessRead})
	if answer, err := io.ReadAll(quick); err != nil || string(answer) != "the note" {
		t.Errorf("beside a visitor who doesn't read, another gets %q, %v", answer, err)
	}
	select {
	case count := <-filled:
		t.Errorf("%d bytes went to a visitor who doesn't read", count)
	default:
	}
	slow.Close()
	if count := <-filled; 4*1024*1024 <= count {
		t.Errorf("%d bytes went to a visitor who left", count)
	}
	if err := device.apps.Stop(t.Context(), world.key, nil); err != nil {
		t.Error(err)
	}
	device.awaitState(GoAppStateStopped)
}

// A file that breaks the pipe's rules is ended, and the app says why.
func TestGoAppThatBreaksThePipeIsEnded(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		// bytes for a stream that was never opened
		program.toApp.add(func() { program.run.Pipe.Write([]byte{7, 0, 0, 0, 1, 0, 0, 0, 1}) })
		<-program.ctx.Done()
		return 0
	})
	device.run()
	if view := device.awaitState(GoAppStateFailed); view.ErrorText == "" {
		t.Error("it says nothing of why")
	}
}

// What a file wrote last reaches a visitor who reads it late, whatever the time on the run's clock is, and one who never
// reads is let go once that clock moved on.
func TestGoAppsLastWordsReachTheVisitor(t *testing.T) {
	for _, reads := range []bool{true, false} {
		clock, over := newTokenTestClock(), make(chan struct{})
		toApp, toFile := newGoAppTestQueue(), newGoAppTestQueue()
		working := sync.WaitGroup{}
		working.Go(func() { toApp.work(over) })
		working.Go(func() { toFile.work(over) })
		var app, file *wire.Pipe
		pass := func(queue *goAppTestQueue, to **wire.Pipe) func(content []byte) {
			return func(content []byte) {
				content = slices.Clone(content)
				queue.add(func() {
					if err := (*to).Receive(content); err != nil {
						t.Errorf("the pipe's rules: %v", err)
					}
				})
			}
		}
		app = wire.NewPipe(&wire.PipeSettings{IsHost: true, Send: pass(toFile, &file)})
		file = wire.NewPipe(&wire.PipeSettings{Send: pass(toApp, &app)})
		written, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		visitor, err := app.Opened(1)
		if err != nil {
			t.Fatal(err)
		}
		theirs, ours := net.Pipe()
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			joinGoAppStream(t.Context(), clock, visitor, theirs)
		}()
		if _, err := io.WriteString(written, "the last words"); err != nil {
			t.Fatal(err)
		}
		written.Close()
		// the file is done with it, and nobody has read yet
		if timeout := clock.awaitArmed(t, 1); timeout != goAppLingerTimeout {
			t.Errorf("a visitor has %s", timeout)
		}
		want := "the last words"
		if !reads {
			clock.Advance(goAppLingerTimeout)
			<-joined
			want = ""
		}
		if answer, err := io.ReadAll(ours); err != nil || string(answer) != want {
			t.Errorf("a visitor who reads %v got %q, %v", reads, answer, err)
		}
		<-joined
		close(over)
		working.Wait()
	}
}

// A name on this device's publisher is held while a program serves it, runs what comes before it opens in between, and
// goes back with the grant left standing.
func TestTlsPublishListenHoldsTheName(t *testing.T) {
	backend := newTlsPublishTestBackend(t)
	publisher := newTlsPublisher(backend, DefaultSidecarTlsSettings())
	backend.approved = true
	settings := &TlsPublishSettings{Host: "api", Audience: TlsPublishAudiencePublic}
	refused := errors.New("not yet")
	listens := 0
	listen := func(ctx context.Context, name string) (*TlsListener, error) {
		listens += 1
		if name != "tls/443/api" {
			t.Errorf("it opens %s", name)
		}
		return nil, refused
	}
	if _, _, err := publisher.publishListen(t.Context(), settings, func() error { return refused }, listen); !errors.Is(err, refused) || listens != 0 {
		t.Fatalf("it opened though what comes before failed: %v", err)
	}
	if _, _, err := publisher.publishListen(t.Context(), settings, nil, listen); !errors.Is(err, refused) || listens != 1 {
		t.Fatalf("listening: %v", err)
	}
	if len(publisher.list()) != 0 {
		t.Error("a name that didn't open is held")
	}
	if _, _, err := publisher.publishListen(t.Context(), &TlsPublishSettings{Host: "api", Target: "8080"}, nil, listen); !errors.Is(err, ErrTlsPublishInvalid) {
		t.Errorf("a target beside a program: %v", err)
	}
	if len(backend.authorized) == 0 || backend.authorized[0].Detail.LocalPort != 0 {
		t.Error("the request names a port of the device")
	}
}
