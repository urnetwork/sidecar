package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// api's answer to a call that it cannot answer yet, as in the second after it started: ask again in retryAfter.
func testUrComputeUnavailable(retryAfter time.Duration) *sidecar.DaemonComputeRefusalReply {
	return &sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: "unavailable", RetryAfterMs: uint32(retryAfter / time.Millisecond)}}
}

// Records the waits that ur would make, in place of making them.
func recordTestUrComputeWaits(t *testing.T) *[]time.Duration {
	waits, previous := &[]time.Duration{}, urComputeWait
	urComputeWait = func(ctx context.Context, timeout time.Duration) error {
		*waits = append(*waits, timeout)
		return ctx.Err()
	}
	t.Cleanup(func() { urComputeWait = previous })
	return waits
}

// A read that api cannot answer yet is asked again when api says, so a person who reads the balance or the storage of an api
// that has just started sees them. It ends within its bounds, and nothing that changes anything is asked twice.
func TestUrComputeAsksAReadAgainWhenApiSays(t *testing.T) {
	waits := recordTestUrComputeWaits(t)
	for _, c := range []struct {
		name    string
		args    []string
		method  string
		refusal time.Duration
		// how many refusals come before the answer
		refusals int
		waits    int
		refused  bool
	}{
		{name: "the balance", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusal: time.Second, refusals: 1, waits: 1},
		{name: "the balance, at last", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusal: time.Second, refusals: 5, waits: 5},
		{name: "the spend", args: []string{"compute", "spend"}, method: sidecar.DaemonMethodComputeSpend, refusal: time.Second, refusals: 2, waits: 2},
		{name: "never", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusal: time.Second, refusals: 9, waits: 5, refused: true},
		{name: "never, soon", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusal: time.Millisecond, refusals: 9, waits: 5, refused: true},
		{name: "in a minute", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusal: time.Minute, refusals: 1, refused: true},
		{name: "at no time", args: []string{"compute", "status"}, method: sidecar.DaemonMethodComputeBalance, refusals: 1, refused: true},
		{name: "a refund", args: []string{"compute", "refund", sidecar.NewId().String()}, method: sidecar.DaemonMethodComputeRefund, refusal: time.Second, refusals: 1, refused: true},
		{name: "a code", args: []string{"compute", "redeem", "SYNTHETIC"}, method: sidecar.DaemonMethodComputeRedeem, refusal: time.Second, refusals: 1, refused: true},
	} {
		*waits = nil
		stand := newTestUrComputeStand()
		answers := stand.replies[c.method]
		stand.replies[c.method] = nil
		for range c.refusals {
			stand.replies[c.method] = append(stand.replies[c.method], testUrComputeUnavailable(c.refusal))
		}
		if answers == nil {
			answers = []any{map[string]any{}}
		}
		stand.replies[c.method] = append(stand.replies[c.method], answers...)
		cli, output := testUrComputeCli(t, stand)
		code := cli.main(t.Context(), append([]string{"ur"}, c.args...))
		if (code != urExitOk) != c.refused || strings.Contains(output.stderr.String(), "refused: the server can't answer now") != c.refused {
			t.Errorf("%s: exit %d, %q", c.name, code, output.stderr.String())
		}
		if len(*waits) != c.waits || slices.ContainsFunc(*waits, func(wait time.Duration) bool { return wait != c.refusal }) {
			t.Errorf("%s: waited %v", c.name, *waits)
		}
		calls, _, _ := stand.recorded()
		if asked := len(slices.DeleteFunc(calls, func(method string) bool { return method != c.method })); asked != c.waits+1 {
			t.Errorf("%s: asked %d times", c.name, asked)
		}
	}
}

// ur storage status names what is set aside for a hosted store, though api could not say at first.
func TestUrStorageStatusAsksForTheReserveAgain(t *testing.T) {
	waits := recordTestUrComputeWaits(t)
	storage := &testUrStorage{reply: testUrStorageIsland()}
	storage.reply.Storage.Mode = "hosted"
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBalance] = slices.Insert(stand.replies[sidecar.DaemonMethodComputeBalance], 0, any(testUrComputeUnavailable(time.Second)))
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range slices.Concat(storage.methods(), stand.methods()) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "storage", "status"}); code != urExitOk || !strings.Contains(stdout.String(), "set aside for retention") ||
		strings.Contains(stdout.String(), "cannot be read now") || !slices.Equal(*waits, []time.Duration{time.Second}) {
		t.Fatalf("exit %d, waited %v: %s%s", code, *waits, stdout.String(), stderr.String())
	}
}
