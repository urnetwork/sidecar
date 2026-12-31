//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// SKL-19. A repository or a path that isn't there is answered with what is, and a folder with its list.
package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestEvsToolsAnswerWithWhatThereIs(t *testing.T) {
	network := newTestHarnessNamedNetwork("club", "family", "secret plans")
	world := newHarnessDesignTestWorld(t, network.harnessTestNetwork, nil, nil)
	world.harness.network = network
	network.policy(true, protocol.AclAction_ACL_ACTION_READ, network.repoNamed(t, "secret plans"), true)
	club := network.repos[network.repoNamed(t, "club")]
	for _, path := range []string{"2026/payments.csv", "2026/notes.md", "members.csv", ".ur-index/head"} {
		club.put(path, "x\n", network.identity.SidecarId, nil)
	}
	for _, c := range []struct {
		name, args, want string
		refusal          error
	}{
		{name: HarnessToolEvsList, args: `{"path":"/","repo":"ur"}`, refusal: ErrRepoNameUnknown,
			want: `no repository has this name or id: there are "club" and "family"`},
		{name: HarnessToolEvsRead, args: `{"path":"/evs/famly/visits.md"}`, refusal: ErrRepoNameUnknown,
			want: `no repository has this name or id: the nearest is "family"`},
		{name: HarnessToolEvsRead, args: `{"path":"visits.md"}`, refusal: ErrEvsPlaceRepo,
			want: `which repository? Give the path as /evs/<repository>/<path>: there are "club" and "family"`},
		{name: HarnessToolEvsRead, args: `{"path":"2026/payments","repo":"club"}`, refusal: errHarnessEvsAbsent,
			want: `nothing stands at that path: the nearest is "/evs/club/2026/payments.csv"`},
		{name: HarnessToolEvsHistory, args: `{"path":"trips/may/costs.csv","repo":"club"}`, refusal: errHarnessEvsAbsent,
			want: `nothing stands at that path: /evs/club holds "2026" and "members.csv"`},
		{name: HarnessToolEvsRead, args: `{"path":"members.csv","repo":"family"}`, refusal: errHarnessEvsAbsent,
			want: `nothing stands at that path: /evs/family is empty`},
		{name: HarnessToolEvsRead, args: `{"path":"2026/payments","repo":"club","version":2}`, refusal: errHarnessEvsNoVersion,
			want: errHarnessEvsNoVersion.Error()},
		{name: HarnessToolEvsHistory, args: `{"repo":"club","path":""}`, refusal: errHarnessEvsPath, want: errHarnessEvsPath.Error()},
	} {
		_, err := world.call(t, c.name, c.args)
		if !errors.Is(err, c.refusal) || err.Error() != c.want {
			t.Errorf("%s %s answered %v, not %q", c.name, c.args, err, c.want)
		}
	}
	// a read of a folder is its list, as the call without a path is the repository's
	for _, c := range []struct {
		args  string
		names []string
	}{
		{args: `{"repo":"club","version":0}`, names: []string{"2026", "members.csv"}},
		{args: `{"path":"2026/","repo":"club"}`, names: []string{"notes.md", "payments.csv"}},
		{args: `{}`, names: []string{"club", "family"}},
		{args: `{"path":"/","repo":""}`, names: []string{"club", "family"}},
	} {
		result, err := world.call(t, HarnessToolEvsRead, c.args)
		if err != nil {
			t.Errorf("evs_read %s: %v", c.args, err)
			continue
		}
		out := &harnessEvsListOut{}
		harnessDesignTestEnvelope(t, result, out)
		names := []string{}
		for _, entry := range out.Entries {
			names = append(names, entry.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, c.names) || out.Note != harnessEvsFolderNote {
			t.Errorf("evs_read %s lists %q, noting %q", c.args, names, out.Note)
		}
	}
}

// A name that holds a secret is no more told in a refusal than in a result, and that something isn't is.
func TestEvsRefusalsNameNoSecret(t *testing.T) {
	network := newTestHarnessNamedNetwork("club")
	world := newHarnessDesignTestWorld(t, network.harnessTestNetwork, nil, nil)
	world.harness.network = network
	network.secret = "plum-tree-47"
	network.repos[network.repoNamed(t, "club")].put("key-plum-tree-47.txt", "x\n", network.identity.SidecarId, nil)
	if _, err := world.call(t, HarnessToolEvsRead, `{"path":"/evs/club/key.txt"}`); !errors.Is(err, errHarnessEvsAbsent) || err.Error() != errHarnessEvsAbsent.Error()+" ("+secretTextUntold+")" {
		t.Errorf("a file beside one named by a secret answered %v", err)
	}
}

// One name for two repositories is answered with their ids, and a name that the caller can't read isn't told of.
func TestSharedNamesAreAnsweredWithTheirIds(t *testing.T) {
	network := newTestHarnessNamedNetwork("notes", "notes", "house")
	places := harnessPlacesOf(t.Context(), network, testHarnessTime)
	_, err := places.RepoId("notes")
	if !errors.Is(err, ErrRepoNameShared) || strings.Count(err.Error(), "id:") != 2 || !IsEvsPlaceError(err) {
		t.Errorf("a shared name answers %v", err)
	}
	for repoId, name := range network.names {
		network.policy(true, protocol.AclAction_ACL_ACTION_READ, repoId, true)
		if _, err := harnessPlacesOf(t.Context(), network, testHarnessTime).RepoId("garden"); strings.Contains(err.Error(), "house") != (name != "house") && name == "house" {
			t.Errorf("a repository that can't be read is named: %v", err)
		}
		network.policy(true, protocol.AclAction_ACL_ACTION_READ, repoId, false)
	}
}
