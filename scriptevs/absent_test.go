package scriptevs

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A command that is to make something in a repository that isn't there says which, in its own line. What the script's caller
// can do about it stands beside the output, once for each name however often it fails.
func TestShellSaysWhatRepositoryIsMissing(t *testing.T) {
	for _, maker := range []sidecar.RepoMaker{sidecar.RepoMakerSelf, sidecar.RepoMakerAsked, sidecar.RepoMakerPerson} {
		run := &testRun{t: t, notesId: sidecar.NewId()}
		files := func(ctx context.Context, method string, params any, result any) error {
			if err := run.files(ctx, method, params, result); err != nil {
				return err
			}
			if reply, ok := result.(*sidecar.ScriptReposReply); ok {
				reply.Maker = maker
			}
			return nil
		}
		end, err := shell{}.RunScript(t.Context(), &sidecar.HarnessScript{
			Text: "mkdir /evs/attic; cp /evs/notes/a.txt /evs/attic/a.txt; echo x > /evs/notess/b.txt; cat /evs/attic/a.txt", Files: files,
			Now: func() time.Time { return time.UnixMilli(1800000000000) }, Timeout: 10 * time.Second, OutputByteCount: 5000,
		})
		if err != nil || end.Status != 1 || end.Stdout != "" {
			t.Fatalf("%q: %+v, %v", maker, end, err)
		}
		want := "[sidecar] " + sidecar.RepoAbsentNote("attic", maker, false) + "\n" +
			"mkdir: cannot create directory '/evs/attic': there is no repository \"attic\". There is one: notes\n" +
			"cp: cannot create regular file '/evs/attic/a.txt': there is no repository \"attic\". There is one: notes\n" +
			"[sidecar] " + sidecar.RepoAbsentNote("notess", maker, false) + "\n" +
			"bash: line 1: /evs/notess/b.txt: there is no repository \"notess\". There is one: notes\n" +
			"cat: /evs/attic/a.txt: No such file or directory\n"
		if end.Stderr != want {
			t.Errorf("for %q it says\n%s\nwant\n%s", maker, end.Stderr, want)
		}
		if len(run.saved) != 0 || strings.Contains(end.Stderr, "<") {
			t.Errorf("saved %q", run.saved)
		}
	}
}
