package cli

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// A daemon that knows one repository by its name, as evs.places answers.
func startTestPlacesDaemon(t *testing.T, repoId sidecar.Id, asked *[]string) *urCli {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodEvsPlaces, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEvsPlacesParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			*asked = append(*asked, params.Places...)
			places := sidecar.NewEvsPlaces(&sidecar.EvsPlacesArgs{Names: func() (map[sidecar.Id]string, error) { return map[sidecar.Id]string{repoId: "family"}, nil }})
			reply := &urEvsPlacesReply{}
			for _, text := range params.Places {
				place, err := places.PlaceWhole(text, "")
				if err != nil {
					return nil, err
				}
				reply.Places = append(reply.Places, &urEvsPlace{RepoId: place.RepoId, Ref: place.Ref, Path: place.Path})
			}
			return reply, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	return cli
}

// Where a command takes a repository's id it takes what any other writes for it, and goes on with the id. An id asks the
// daemon nothing.
func TestACommandTakesARepositoryAsEveryToolWritesIt(t *testing.T) {
	repoId := sidecar.NewId()
	asked := []string{}
	cli := startTestPlacesDaemon(t, repoId, &asked)
	id := repoId.String()
	bare := strings.ReplaceAll(id, "-", "")
	for _, text := range []string{id, "id:" + id, bare, strings.ToUpper(id)} {
		options := docopt.Opts{"<repo_id>": text}
		if err := cli.readRepoOptions(t.Context(), "evs", options); err != nil || options["<repo_id>"] != id || len(asked) != 0 {
			t.Errorf("%s: %v, %v, asked %q", text, options, err, asked)
		}
	}
	for _, one := range []struct {
		command string
		options docopt.Opts
		want    docopt.Opts
	}{
		{command: "evs", options: docopt.Opts{"<repo_id>": "family"}, want: docopt.Opts{"<repo_id>": id}},
		{command: "evs", options: docopt.Opts{"<repo_id>": "/evs/family/2026", "<path>": nil, "--ref": nil}, want: docopt.Opts{"<repo_id>": id, "<path>": "2026", "--ref": nil}},
		{command: "evs", options: docopt.Opts{"<repo_id>": "/evs/family@draft/2026", "<path>": []string{}, "--ref": nil}, want: docopt.Opts{"<repo_id>": id, "<path>": []string{"2026"}, "--ref": "draft"}},
		{command: "mount", options: docopt.Opts{"--repo": "family"}, want: docopt.Opts{"--repo": id}},
		{command: "storage", options: docopt.Opts{"<repo>": "/evs/family"}, want: docopt.Opts{"<repo>": id}},
		{command: "evs", options: docopt.Opts{"<repo_id>": nil}, want: docopt.Opts{"<repo_id>": nil}},
		// a command whose --repo is a folder of this computer
		{command: "threads", options: docopt.Opts{"--repo": "family"}, want: docopt.Opts{"--repo": "family"}},
	} {
		if err := cli.readRepoOptions(t.Context(), one.command, one.options); err != nil {
			t.Errorf("%s %v: %v", one.command, one.want, err)
			continue
		}
		for key, want := range one.want {
			got := one.options[key]
			list, isList := want.([]string)
			if gotList, ok := got.([]string); isList && (!ok || !slices.Equal(gotList, list)) || !isList && got != want {
				t.Errorf("%s has %s %v, want %v", one.command, key, got, want)
			}
		}
	}
	for _, options := range []docopt.Opts{
		{"<repo_id>": "zebra"}, {"<repo_id>": id[:8]}, {"<repo_id>": "/evs/family/a.md"}, {"<repo_id>": "/evs/family/a.md", "<path>": "b.md"}, {"<repo_id>": "/evs"},
	} {
		if err := cli.readRepoOptions(t.Context(), "evs", options); err == nil {
			t.Errorf("%v was taken", options)
		}
	}
	for argument, want := range map[string][2]string{
		"family:notes/a.md": {id, "notes/a.md"}, id + ":notes/a.md": {id, "notes/a.md"}, "id:" + id + ":notes/a.md": {id, "notes/a.md"}, "/evs/family/notes/a.md": {id, "notes/a.md"},
	} {
		if repo, path, err := cli.historyRepoPath(t.Context(), "", argument); err != nil || repo != want[0] || path != want[1] {
			t.Errorf("%s: %s, %s, %v", argument, repo, path, err)
		}
	}
	for _, argument := range []string{"family", "family:", "/evs/family", "/evs/family@draft/a.md"} {
		if repo, path, err := cli.historyRepoPath(t.Context(), "", argument); err == nil {
			t.Errorf("%s: %s, %s", argument, repo, path)
		}
	}
}
