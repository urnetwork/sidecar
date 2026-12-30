//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !js && !ios_extension

package sidecartest_test

// §22.7's directory row (TEST-M6-01; I-20, owner decisions 170 and 181), on the directory's world on real engines at
// format 2 (sidecartest/fault's fs_directory_evs.go), as every store writes from its first write (§11.6's format row):
// a repo's announcement is its r/ file, a run rides its writer's card, and the cards ref's index holds a document of
// each.
//
//	"the directory's plaintext, decrypted with a member's keys, holds no canary from a prompt past the first line, a
//	tool input or output, a touched path or a diff (I-20); title canaries reach it only in its sealed cards, entries
//	and index files, and never evs metadata, logs or another network's repos; a private repo's display-name canary
//	never reaches it, and after a revoke no stored card, entry or index file holding a revoked name has a readable key"
//
// Two captures hold the two views. stored is evs's: every object of its store by its key, its Redis, and every line
// the devices' directory clients log; no canary of any kind may be there, a title's included, since a title is sealed.
// opened is a member's: every entry, card, repo file and index file a member's device opens with its keys. A run's
// title is meant to be there, which every admitted sidecar reads (§2.8's evs-27, the directory's row), so that kind is
// declared for that view rather than asserted absent, and the test asserts it did arrive, so the view is no empty
// one; every other kind is a finding there.
//
// The last clause is held twice. No reader's copy holds the revoked name once the marker stands; and evs keeps the
// versions the marker and the card's rewrite replaced, which whoever has the directory's key and those bytes opens as
// long as their slot keys stand, so the test follows those keys: the erasure must have destroyed each.
//
// The canaries are planted where a run and a repo reach the directory. A run reaches it through its start alone, whose
// title is SessionStart's text: the prompt's later lines carry the prompt canary and, as a prompt quotes them, a tool
// input, a tool output, a touched path and a diff. A private repo's display name is given to its marker's write and
// as the project label of a run inside it. The mutant for the first clause is a daemon that joins the prompt's lines
// before it hands the title over; for the last, a revocation whose erasure never runs.
//
// Not here: canaries a hook or an MCP tool hands a daemon (no daemon is composed into this world), another network's
// repos, and the keys of the index files an erasure rewrote, which FS-87's index case follows (sidecartest/fault's
// fs87_index_evs.go).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/fault"
)

const (
	privacyDirectoryTitleKind   = "a run title"
	privacyDirectoryRevokedKind = "a revoked repo's name"
	privacyDirectoryPrivateKind = "a private repo's display name"
	privacyDirectoryPromptKind  = "a prompt past its first line"
)

// The world's devices: a directory admin, a member that owns the two repos and runs in both, a member that reads, and
// one whose first sync comes after the revocation, as a member's admitted then does.
const (
	privacyDirectoryAdmin = "daemonD"
	privacyDirectoryOwner = "daemonA"
	privacyDirectoryB     = "daemonB"
	privacyDirectoryFresh = "daemonE"
)

// The world's repos, by the names its fixtures hold them under: one marked private, one announced under its name.
const (
	privacyDirectoryPrivateRepo   = "X"
	privacyDirectoryAnnouncedRepo = "Y"
)

// The kinds that reach no view of the directory, with the prompt's first.
var privacyDirectoryKinds = []string{
	privacyDirectoryPromptKind, "a tool input", "a tool output", "a touched path", "a diff", privacyDirectoryPrivateKind,
}

// The directory's world with the two views captured: see the file header.
type privacyDirectoryWorld struct {
	net       *sidecartest.Net
	directory *fault.DirEvsWorld
	stored    *sidecartest.PrivacyCapture
	opened    *sidecartest.PrivacyCapture
	// each kind's canary text
	canaries map[string]string
	title    string
	// the devices whose opened view is captured
	readers []string
	// the slot keys of the files that held the announced repo's name, as they stood before its revocation
	noted *fault.DirEvsNoted
}

func newPrivacyDirectoryWorld(t *testing.T) *privacyDirectoryWorld {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	world := &privacyDirectoryWorld{
		net: net, stored: sidecartest.NewPrivacyCapture(), opened: sidecartest.NewPrivacyCapture(), canaries: map[string]string{},
		readers: []string{privacyDirectoryB},
	}
	world.directory = fault.NewDirEvsWorld(net, &fault.DirEvsWorldSettings{
		Devices: []*fault.DirEvsDeviceSettings{
			{Name: privacyDirectoryAdmin, Admin: true}, {Name: privacyDirectoryOwner}, {Name: privacyDirectoryB}, {Name: privacyDirectoryFresh},
		},
		RepoAdmins: map[string][]string{
			privacyDirectoryPrivateRepo: {privacyDirectoryOwner}, privacyDirectoryAnnouncedRepo: {privacyDirectoryOwner},
		},
		Log: func(device string) sidecar.Logger { return world.stored.Logger("directory client " + device) },
	})
	canary := func(kind string) string {
		text := world.stored.CanaryText(kind)
		world.opened.Forbid(kind, []byte(text))
		return text
	}
	for _, kind := range privacyDirectoryKinds {
		world.canaries[kind] = canary(kind)
	}
	world.title = canary(privacyDirectoryTitleKind)
	if err := world.opened.Declare("evs-27", privacyDirectoryTitleKind, sidecartest.PrivacyClassObject); err != nil {
		t.Fatal(err)
	}
	// evs's view, read at each scan: every object with its key, and Redis
	world.stored.AddSource(func() []*sidecartest.PrivacyItem {
		items := []*sidecartest.PrivacyItem{}
		for name, body := range net.Fakes().Blobs.Dump() {
			items = append(items,
				&sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassObject, Name: "evs object " + name, Body: body},
				&sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassObject, Name: "evs object key", Body: []byte(name)},
			)
		}
		for key, value := range net.Fakes().Redis.Dump() {
			items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassRedis, Name: "evs redis " + key, Body: append([]byte(key+"\x00"), value...)})
		}
		return items
	})
	return world
}

// Everything device opens of the directory with its keys: each entry's body, each notice, card and repo file, and each
// file of the cards ref's index.
func (self *privacyDirectoryWorld) openedBy(ctx context.Context, name string) ([]*sidecartest.PrivacyItem, error) {
	device := self.directory.Device(name)
	if err := device.Client.Sync(ctx); err != nil {
		return nil, fmt.Errorf("%s's sync: %w", name, err)
	}
	reader := device.Record.Reader()
	if err := reader.Sync(ctx, self.directory.DirectoryId); err != nil {
		return nil, fmt.Errorf("%s's read: %w", name, err)
	}
	items := []*sidecartest.PrivacyItem{}
	add := func(what string, body []byte) {
		items = append(items, &sidecartest.PrivacyItem{Class: sidecartest.PrivacyClassObject, Name: "opened by " + name + ": " + what, Body: bytes.Clone(body)})
	}
	for _, entry := range reader.Entries(self.directory.DirectoryId) {
		add("entry "+entry.EntryId.String(), entry.Body)
		add("entry "+entry.EntryId.String()+" sealed plaintext", entry.Sealed)
	}
	for _, file := range device.Client.Cards() {
		add(file.Path, file.Content)
	}
	indexFiles, err := self.directory.CardsIndexFiles(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("%s's read of the index: %w", name, err)
	}
	for path, plaintext := range indexFiles {
		add(path, plaintext)
	}
	return items, nil
}

// The steps that make the world: A's repos and runs, X private, its marker's write given a display name, Y announced
// under name; a run in Y, whose project is the repo's name and whose prompt carries the title canary on its first line
// and every other canary after it, joined into one line by a daemon that joinsLines; and a run in X whose project
// label is X's display name.
func (self *privacyDirectoryWorld) announce(name string, joinsLines bool) []*fault.Step {
	directory := self.directory
	return []*fault.Step{
		{Actor: privacyDirectoryAdmin, Action: directory.Setup},
		{Actor: privacyDirectoryAdmin, Action: directory.InstallIndexWriters(privacyDirectoryAdmin, privacyDirectoryOwner, privacyDirectoryB, privacyDirectoryFresh)},
		{Actor: privacyDirectoryOwner, Action: func(ctx context.Context, net *sidecartest.Net) error {
			a := directory.Device(privacyDirectoryOwner)
			if err := a.Client.Sync(ctx); err != nil {
				return err
			}
			if _, err := a.Client.AnnounceRepo(ctx, &sidecar.DirectoryRepoAnnounceArgs{
				RepoId: directory.Repo(privacyDirectoryPrivateRepo), DisplayName: self.canaries[privacyDirectoryPrivateKind], Private: true, Confirmed: true,
			}); err != nil {
				return fmt.Errorf("X marked private: %w", err)
			}
			if _, err := a.Client.AnnounceRepo(ctx, &sidecar.DirectoryRepoAnnounceArgs{
				RepoId: directory.Repo(privacyDirectoryAnnouncedRepo), DisplayName: name, Confirmed: true,
			}); err != nil {
				return fmt.Errorf("Y announced: %w", err)
			}
			return a.Client.Sync(ctx)
		}},
		{Actor: privacyDirectoryOwner, Action: func(ctx context.Context, net *sidecartest.Net) error {
			// short lines, so a title of the first two joined is still under the 120 B a title is cut to
			prompt := []string{
				"fix " + self.title,
				self.canaries[privacyDirectoryPromptKind],
				"it ran with " + self.canaries["a tool input"] + " and printed " + self.canaries["a tool output"],
				"after it touched " + self.canaries["a touched path"],
				"+ " + self.canaries["a diff"],
			}
			separator := "\n"
			if joinsLines {
				separator = " "
			}
			privateId, announcedId := directory.Repo(privacyDirectoryPrivateRepo), directory.Repo(privacyDirectoryAnnouncedRepo)
			for _, start := range []*sidecar.DirectoryRunStart{
				{
					RunId: sidecar.NewId(), Claims: sidecar.DirectoryRunClaimsAuto, ProjectKey: "y", AgentLabel: "builder", Harness: "codex",
					Title: strings.Join(prompt, separator), RepoId: &announcedId, Project: name, Branch: "main",
				},
				{
					RunId: sidecar.NewId(), Claims: sidecar.DirectoryRunClaimsAuto, ProjectKey: "x", AgentLabel: "builder", Harness: "codex",
					Title: "rework the private module", RepoId: &privateId, Project: self.canaries[privacyDirectoryPrivateKind], Branch: "main",
				},
			} {
				if err := directory.Device(privacyDirectoryOwner).Client.Runs().Started(start); err != nil {
					return err
				}
			}
			net.Clock().Advance(sidecar.DefaultDirectoryRunsSettings().StartDelay)
			return nil
		}},
	}
}

// The steps of A's revocation of Y, no erasure yet: the keys of the files that hold the name are noted, the marker goes
// over the repo's file, and A's daemon, past a card's write interval, writes its run private.
func (self *privacyDirectoryWorld) revoke() []*fault.Step {
	directory := self.directory
	return []*fault.Step{
		{Actor: privacyDirectoryAdmin, Action: func(ctx context.Context, net *sidecartest.Net) error {
			if err := directory.Device(privacyDirectoryAdmin).Client.Sync(ctx); err != nil {
				return err
			}
			var err error
			self.noted, err = directory.Note(ctx, net, privacyDirectoryAdmin, []string{
				sidecar.DirectoryRepoPath(directory.Repo(privacyDirectoryAnnouncedRepo)),
				sidecar.DirectoryCardPath(directory.Device(privacyDirectoryOwner).SidecarId),
			})
			return err
		}},
		{Actor: privacyDirectoryOwner, Action: func(ctx context.Context, net *sidecartest.Net) error {
			a := directory.Device(privacyDirectoryOwner)
			if err := a.Client.Sync(ctx); err != nil {
				return err
			}
			if _, err := a.Client.RevokeRepo(ctx, &sidecar.DirectoryRevokeArgs{RepoId: directory.Repo(privacyDirectoryAnnouncedRepo), Confirmed: true}); err != nil {
				return fmt.Errorf("Y's revocation: %w", err)
			}
			return a.Record.Flush(ctx)
		}},
		{Advance: fault.DefaultFs99CardsSettings().WriteSpacing},
		{Actor: privacyDirectoryOwner, Action: func(ctx context.Context, net *sidecartest.Net) error {
			a := directory.Device(privacyDirectoryOwner)
			if err := a.Client.Sync(ctx); err != nil {
				return err
			}
			return a.Client.Runs().Reconcile()
		}},
	}
}

// The step of the directory admin's erasure runner.
func (self *privacyDirectoryWorld) erase() *fault.Step {
	return &fault.Step{Actor: privacyDirectoryAdmin, Action: func(ctx context.Context, net *sidecartest.Net) error {
		if _, err := self.directory.Pass(ctx, privacyDirectoryAdmin); err != nil {
			return fmt.Errorf("the erasure runner's pass: %w", err)
		}
		return nil
	}}
}

// What of §22.7's row the two views break, nil when evs's view holds no canary, a member's holds none but the title,
// and, where titled asks, the title arrived there.
func (self *privacyDirectoryWorld) errors(ctx context.Context, titled bool) ([]error, error) {
	errs := []error{}
	for _, finding := range self.stored.Scan() {
		errs = append(errs, fmt.Errorf("evs's view: %s", finding))
	}
	if self.stored.ItemCount(sidecartest.PrivacyClassObject) == 0 {
		errs = append(errs, errors.New("evs's view read no stored object, which shows nothing"))
	}
	arrived := false
	for _, name := range self.readers {
		items, err := self.openedBy(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, finding := range self.opened.ScanItems(items).Findings {
			errs = append(errs, fmt.Errorf("a member's view: %s", finding))
		}
		for _, item := range items {
			arrived = arrived || bytes.Contains(item.Body, []byte(self.title))
		}
	}
	if titled && !arrived {
		errs = append(errs, errors.New("no member opened the title canary, so a member's view shows nothing"))
	}
	return errs, nil
}

// What device opens that holds name, by a capture of its own: every form of the name is looked for.
func (self *privacyDirectoryWorld) readableName(ctx context.Context, device string, name string) ([]*sidecartest.PrivacyFinding, error) {
	items, err := self.openedBy(ctx, device)
	if err != nil {
		return nil, err
	}
	capture := sidecartest.NewPrivacyCapture()
	capture.Forbid(privacyDirectoryRevokedKind, []byte(name))
	return capture.ScanItems(items).Findings, nil
}

// The files whose versions that held the revoked name still have a readable key: a stored slot object holds it.
func (self *privacyDirectoryWorld) readableKeys(ctx context.Context) ([]string, error) {
	paths := []string{}
	for path := range self.noted.Keys {
		held, err := self.directory.KeysHeld(ctx, self.net, self.noted, path)
		if err != nil {
			return nil, err
		}
		if 0 < held {
			paths = append(paths, path)
		}
	}
	return paths, nil
}

// Runs steps on the world's net.
func (self *privacyDirectoryWorld) run(t *testing.T, steps []*fault.Step) {
	t.Helper()
	if result := fault.Run(t.Context(), &fault.Schedule{Id: "the directory's privacy row", Steps: steps, Tiers: []fault.Tier{fault.TierT2}}, self.net); result.Err != nil {
		t.Fatal(result.Err)
	}
}

// The row, whole: evs's view holds no canary, a title's included; a member's view holds the title and no canary from
// past the prompt's first line, of a tool input or output, a touched path, a diff or a private repo's display name;
// and once a revoked announcement's erasure has run, neither a member that read the name before nor one that reads the
// directory from nothing after opens a file or an entry that holds it, and no version that held it has a readable key.
func TestDirectoryPlaintextHoldsNoCanary(t *testing.T) {
	world := newPrivacyDirectoryWorld(t)
	name := world.stored.CanaryText(privacyDirectoryRevokedKind)
	steps := world.announce(name, false)
	steps = append(steps, &fault.Step{Actor: "check", Action: func(ctx context.Context, net *sidecartest.Net) error {
		errs, err := world.errors(ctx, true)
		if err != nil {
			return err
		}
		for _, err := range errs {
			t.Error(err)
		}
		// a repo's name is no title: announced, evs's view holds it sealed alone, and a member opens it
		readable, err := world.readableName(ctx, privacyDirectoryB, name)
		if err != nil {
			return err
		}
		if len(readable) == 0 {
			return errors.New("no member opened the announced repo's name before its revocation, so the erasure shows nothing")
		}
		return nil
	}})
	steps = append(steps, world.revoke()...)
	steps = append(steps, world.erase())
	steps = append(steps, &fault.Step{Actor: "check", Action: func(ctx context.Context, net *sidecartest.Net) error {
		for _, device := range []string{privacyDirectoryB, privacyDirectoryAdmin, privacyDirectoryFresh} {
			readable, err := world.readableName(ctx, device, name)
			if err != nil {
				return err
			}
			for _, finding := range readable {
				t.Errorf("after the erasure a member opens the revoked name: %s", finding)
			}
		}
		paths, err := world.readableKeys(ctx)
		if err != nil {
			return err
		}
		for _, path := range paths {
			t.Errorf("after the erasure a version of %s that held the revoked name has a readable key", path)
		}
		// the rest of the row stands after the revocation's and the erasure's writes
		world.readers = append(world.readers, privacyDirectoryAdmin)
		errs, err := world.errors(ctx, false)
		if err != nil {
			return err
		}
		for _, err := range errs {
			t.Error(err)
		}
		return nil
	}})
	world.run(t, steps)
}

// A canary from past a prompt's first line on a card fails: a daemon that joins the prompt's lines hands over a
// title that holds them, and the row names each kind in a member's view, while evs's view, which holds cards
// sealed, stays clean.
func TestDirectoryACanaryPastAPromptsFirstLineInAnEntryFails(t *testing.T) {
	world := newPrivacyDirectoryWorld(t)
	steps := world.announce("launch site", true)
	steps = append(steps, &fault.Step{Actor: "check", Action: func(ctx context.Context, net *sidecartest.Net) error {
		errs, err := world.errors(ctx, true)
		if err != nil {
			return err
		}
		text := fmt.Sprint(errs)
		if len(errs) == 0 || !strings.Contains(text, "a member's view") || !strings.Contains(text, privacyDirectoryPromptKind) {
			return fmt.Errorf("a prompt's later lines on a card passed the row: %v", errs)
		}
		if strings.Contains(text, "evs's view") {
			t.Errorf("the sealed card showed at evs: %v", errs)
		}
		if strings.Contains(text, privacyDirectoryTitleKind) {
			t.Errorf("the title, which is declared for a member's view, is a finding: %v", errs)
		}
		return nil
	}})
	world.run(t, steps)
}

// A revoked name still readable fails: with the revocation filed, the marker and the run's private card written and
// the erasure not yet run, the replaced versions of both files that hold the name still have their keys, and the
// erasure's run ends that.
func TestDirectoryARevokedNameStillReadableFails(t *testing.T) {
	world := newPrivacyDirectoryWorld(t)
	name := world.stored.CanaryText(privacyDirectoryRevokedKind)
	steps := append(world.announce(name, false), world.revoke()...)
	steps = append(steps, &fault.Step{Actor: "check", Action: func(ctx context.Context, net *sidecartest.Net) error {
		paths, err := world.readableKeys(ctx)
		if err != nil {
			return err
		}
		if len(paths) != len(world.noted.Keys) {
			return fmt.Errorf("a revocation whose erasure never ran left a readable key in %d of %d files that held the name: the row's last clause would pass a runner that does nothing", len(paths), len(world.noted.Keys))
		}
		return nil
	}})
	steps = append(steps, world.erase())
	steps = append(steps, &fault.Step{Actor: "check", Action: func(ctx context.Context, net *sidecartest.Net) error {
		paths, err := world.readableKeys(ctx)
		if err != nil {
			return err
		}
		for _, path := range paths {
			t.Errorf("after the erasure a version of %s that held the revoked name has a readable key", path)
		}
		readable, err := world.readableName(ctx, privacyDirectoryFresh, name)
		if err != nil {
			return err
		}
		for _, finding := range readable {
			t.Errorf("after the erasure: %s", finding)
		}
		return nil
	}})
	world.run(t, steps)
}
