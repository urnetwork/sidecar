//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person's vault with nothing in it but the notes.
type testUnshownVault struct {
	paths map[string]string
	// what a listing and a write answer instead
	listErr, writeErr error
	offline           bool
	did               *[]string
}

func newTestUnshownVault() *testUnshownVault {
	return &testUnshownVault{paths: map[string]string{}, did: &[]string{}}
}

func (self *testUnshownVault) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if !args.Fresh || !args.NoWait {
		return nil, errors.New("a reading that may be old, or waits")
	}
	if self.listErr != nil {
		return nil, self.listErr
	}
	listing := &EvsListing{Path: args.Path}
	if self.offline {
		listing.Offline = &EvsOfflineRead{}
	}
	for _, path := range slices.Sorted(maps.Keys(self.paths)) {
		if name, found := strings.CutPrefix(path, args.Path+"/"); found {
			listing.Entries = append(listing.Entries, &EvsListEntry{Name: []byte(name), Kind: protocol.EvsEntryKind_EVS_ENTRY_FILE})
		}
	}
	if len(listing.Entries) == 0 && !self.offline {
		return nil, ErrEvsPathAbsent
	}
	return listing, nil
}

func (self *testUnshownVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if self.writeErr != nil {
		return nil, self.writeErr
	}
	for _, write := range args.Writes {
		_, stands := self.paths[write.Path]
		switch {
		case write.Remove && !stands:
			return nil, ErrEvsPathAbsent
		case write.Remove:
			*self.did = append(*self.did, "removed")
			delete(self.paths, write.Path)
			continue
		case write.IfVersion == nil || *write.IfVersion != 0 || stands:
			return nil, ErrEvsPathMoved
		}
		content := make([]byte, write.Content.Size())
		if _, err := write.Content.ReadAt(content, 0); err != nil {
			return nil, err
		}
		*self.did = append(*self.did, "noted")
		self.paths[write.Path] = string(content)
	}
	return &EvsWritePathsResult{}, nil
}

// What keeps the choice for a new repository, as this device's settings, its directory and api's tier have it. While
// members' requests are off a repository that isn't for the team needs no directory, and files none, also on the device
// of an administrator.
func TestGitRepositoryChoice(t *testing.T) {
	const team, personal = `{"tier":"team","limits":{"storage":1},"enforced":true}`, `{"tier":"free","limits":{"storage":1},"enforced":true}`
	for _, c := range []struct {
		name     string
		requests bool
		stands   bool
		tier     string
		choice   gitRepositoryChoice
		err      error
		// for one that the team is shown
		shownErr error
	}{
		{name: "off, a team", tier: team, choice: gitRepositoryNoted, shownErr: ErrDirectoryPrivateNeedsDirectory},
		{name: "off, api away", choice: gitRepositoryNoted, shownErr: ErrGitRepositoryNetwork},
		{name: "off, nobody else", tier: personal, choice: gitRepositoryShown, shownErr: ErrGitRepositoryNoTeam},
		{name: "off, a directory stands", stands: true, tier: team, choice: gitRepositoryMarked},
		{name: "on, a team without a directory", requests: true, tier: team, err: ErrDirectoryPrivateNeedsDirectory, shownErr: ErrDirectoryPrivateNeedsDirectory},
		{name: "on, api away", requests: true, err: ErrGitRepositoryNetwork, shownErr: ErrGitRepositoryNetwork},
		{name: "on, nobody else", requests: true, tier: personal, choice: gitRepositoryShown, shownErr: ErrGitRepositoryNoTeam},
		{name: "on, a directory stands", requests: true, stands: true, tier: team, choice: gitRepositoryMarked},
	} {
		t.Run(c.name, func(t *testing.T) {
			owner, _, _, _ := newTestApprovalHost(t)
			owner.settings.Directory.AccessRequests = c.requests
			status := http.StatusOK
			if c.tier == "" {
				status = http.StatusServiceUnavailable
			}
			owner.sidecarApi = newTestSidecarApi(t, answerWith(status, c.tier))
			if c.stands {
				client, err := owner.DirectoryClient()
				if err != nil {
					t.Fatal(err)
				}
				directory := NewDirectoryAuthTestNetwork(t)
				client.Bind(nil, func() DirectoryAuthView { return directory.View() })
			}
			network := &gitRepositorySidecarNetwork{sidecar: owner}
			if choice, err := network.private(t.Context(), false); !errors.Is(err, c.err) || (err == nil) != (c.err == nil) || err == nil && choice != c.choice {
				t.Errorf("not for the team: %d, %v", choice, err)
			}
			if choice, err := network.private(t.Context(), true); !errors.Is(err, c.shownErr) || (err == nil) != (c.shownErr == nil) || err == nil && choice != gitRepositoryShown {
				t.Errorf("for the team: %d, %v", choice, err)
			}
		})
	}
}

// The note is there before the repository is filed, and stays until that one is gone for good or was shown.
func TestGitRepositoryNotedBeforeItIsFiled(t *testing.T) {
	vault := newTestUnshownVault()
	nobody := func(Id) bool { return false }
	filed := errors.New("the connection went")
	create := func(ctx context.Context) error {
		*vault.did = append(*vault.did, "filed")
		return filed
	}
	repoId := NewId()
	// cut short, and gone on with: the note is the same one
	for range 2 {
		if err := createUnshownRepo(t.Context(), vault, repoId, nobody, create); !errors.Is(err, filed) {
			t.Fatal(err)
		}
	}
	filed = nil
	if err := createUnshownRepo(t.Context(), vault, repoId, nobody, create); err != nil {
		t.Fatal(err)
	}
	if want := []string{"noted", "filed", "filed", "filed"}; !slices.Equal(*vault.did, want) || len(vault.paths) != 1 {
		t.Fatalf("did %v, %d notes", *vault.did, len(vault.paths))
	}
	for path, content := range vault.paths {
		if !strings.HasPrefix(path, "harness/") || strings.Contains(path+content, "acquisition") || content != `{"format":1}` {
			t.Errorf("%s holds %q", path, content)
		}
		target := &harnessGuardTarget{Kind: harnessTargetRepo, RepoKind: protocol.RepoKind_REPO_KIND_VAULT, Operation: harnessRepoDelete, Path: path}
		if !harnessGuardRefusesVaultConfig(target) {
			t.Error("an agent may remove a note")
		}
	}

	// without a note nothing is filed
	*vault.did = nil
	vault.writeErr = ErrEvsHolderOffline
	if err := createUnshownRepo(t.Context(), vault, NewId(), nobody, create); !errors.Is(err, ErrEvsHolderOffline) || len(*vault.did) != 0 {
		t.Fatalf("did %v: %v", *vault.did, err)
	}
	vault.writeErr = nil

	// the next one takes along the note of a repository that can't come back
	second := NewId()
	if err := createUnshownRepo(t.Context(), vault, second, func(held Id) bool { return held == repoId }, create); err != nil {
		t.Fatal(err)
	}
	if noted, err := readUnshownRepos(t.Context(), vault); err != nil || len(noted) != 1 || !noted[second] {
		t.Fatalf("%v, %v", noted, err)
	}
	for range 2 {
		if err := dropUnshownRepo(t.Context(), vault, second); err != nil {
			t.Fatal(err)
		}
	}
	if noted, err := readUnshownRepos(t.Context(), vault); err != nil || len(noted) != 0 {
		t.Fatalf("%v, %v", noted, err)
	}
}

// What isn't the holder's own whole answer, or holds what this release doesn't know, is no reading.
func TestGitRepositoryNotesThatDoNotRead(t *testing.T) {
	away := errors.New("away")
	for name, change := range map[string]func(vault *testUnshownVault){
		"refused": func(vault *testUnshownVault) { vault.listErr = away },
		"cached":  func(vault *testUnshownVault) { vault.offline = true },
		"another release's": func(vault *testUnshownVault) {
			vault.paths[unshownRepoDirectory+"/index.json"] = "{}"
		},
		"not as it is written": func(vault *testUnshownVault) {
			vault.paths[unshownRepoDirectory+"/"+strings.Repeat("AB", len(Id{}))] = "{}"
		},
	} {
		vault := newTestUnshownVault()
		if err := noteUnshownRepo(t.Context(), vault, NewId()); err != nil {
			t.Fatal(err)
		}
		change(vault)
		if noted, err := readUnshownRepos(t.Context(), vault); err == nil {
			t.Errorf("%s: read as %v", name, noted)
		}
	}
	// a device whose vault isn't open reads none, and its directory client hears that
	owner, _, _, _ := newTestApprovalHost(t)
	client, err := owner.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	if noted, err := client.unshownRepos(t.Context()); err == nil {
		t.Errorf("without a vault: %v", noted)
	}
}

// A repository deleted for good loses its note, and one that can be restored keeps it, as does one that this device's
// state doesn't know.
func TestGitRepositoryNoteOfADeletedOne(t *testing.T) {
	for _, now := range []bool{false, true} {
		test := newTestRepoAccess(t)
		if test.sidecar.repoGoneForGood(test.repoId) || test.sidecar.repoGoneForGood(NewId()) {
			t.Fatal("a standing or an unknown repository is gone")
		}
		test.net.mustPost(test.net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
			Header: test.net.header(), RepoId: test.repoId.Bytes(), DeletionId: NewId().Bytes(), Now: now,
		})
		test.authority.setState(test.net.log.State())
		deletedMs := test.net.log.State().Repo(test.repoId).GetDeletion().GetDeletedTimeMs()
		window := DefaultAclAccessLogSettings().RepoRestoreWindow
		for _, c := range []struct {
			after time.Duration
			gone  bool
		}{{after: 0, gone: now}, {after: window, gone: now}, {after: window + time.Millisecond, gone: true}} {
			test.sidecar.clock = &testUnshownClock{Clock: RealClock{}, now: time.UnixMilli(deletedMs).Add(c.after)}
			if gone := test.sidecar.repoGoneForGood(test.repoId); gone != c.gone {
				t.Errorf("at once %t, %s after its deletion: gone %t", now, c.after, gone)
			}
		}
	}
}

// A clock that stands.
type testUnshownClock struct {
	Clock
	now time.Time
}

func (self *testUnshownClock) Now() time.Time { return self.now }

// The new repository of a noted choice is announced by nobody at its creation, though a directory stands by then.
func TestSidecarAnnouncesNoNotedRepo(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := &Sidecar{instance: instance, settings: validSidecarSettings()}
	sidecar.settings.Directory.AnnounceUnasked = true
	networkId := testNetworkId
	sidecar.networkId = &networkId
	sidecar.identity = &SidecarIdentity{NetworkId: networkId, SidecarId: NewId(), IdentityPublicKey: make([]byte, bridge.SigningPublicKeySize)}
	client, err := sidecar.DirectoryClient()
	if err != nil {
		t.Fatal(err)
	}
	directory := NewDirectoryAuthTestNetwork(t)
	client.Bind(nil, func() DirectoryAuthView { return directory.View() })
	created := &EvsRepoCreated{RepoId: NewId(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: "acquisition talks", Confirmed: true}
	if err := sidecar.announceCreatedRepo(t.Context(), created); err == nil {
		t.Fatal("this device could write no item, and says nothing")
	}
	created.unshown = true
	if err := sidecar.announceCreatedRepo(t.Context(), created); err != nil {
		t.Errorf("a noted one: %v", err)
	}
}
