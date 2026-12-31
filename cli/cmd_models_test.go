package cli

// ur models (cmd_models.go; INFER-M11-08): the list with its labels, efforts, file states and disclosure lines, its
// filters reaching the daemon, an unsigned name between the markers; a pull followed by chunks done, resumed where a cut
// left it, and stopping with download_corrupt naming its chunk; the models key shown and set, a set printed and taken
// on /dev/tty, refused without one and under a harness; on stand-ins of the daemon's methods.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Model RPCs and the daemon lifecycle use the same instance's pull coordinator.
func TestUrDaemonModelMethodsShareInstancePulls(t *testing.T) {
	pulls := sidecar.NewInferPulls(t.Context(), func(ctx context.Context, _ string, _ func(*sidecar.InferPullProgress)) error {
		<-ctx.Done()
		return ctx.Err()
	}, nil)
	local := &urLocalInference{pulls: pulls}
	t.Cleanup(local.closePulls)
	network := &urDaemonNetwork{localInference: local}
	methods := urModelsMethods(network)
	i := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool {
		return method.Name == sidecar.DaemonMethodModelsPull
	})
	if i < 0 {
		t.Fatal("models.pull is missing")
	}
	reply, err := methods[i].Handler(t.Context(), &sidecar.DaemonCall{
		Params:  json.RawMessage(`{"name":"synthetic-model"}`),
		Sidecar: &sidecar.Sidecar{},
	})
	status, ok := reply.(*sidecar.DaemonModelsPullReply)
	if err != nil || !ok || status == nil || status.State != sidecar.InferPullRunning || !local.pulling() {
		t.Fatalf("models.pull answered %+v, %v, pulling=%v", reply, err, local.pulling())
	}
	local.closePulls()
	if local.pulling() {
		t.Fatal("pull survived closing the instance coordinator")
	}
}

// Stand-ins of the daemon's model methods: what each was sent, and what each answers in turn.
type testUrModelsStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []json.RawMessage
	// by method, the replies in turn, the last again once they run out
	replies map[string][]any
	// by method, the notifications a call sends before its reply, in turn
	notifications map[string][][]any
}

func (self *testUrModelsStand) methods() []*sidecar.DaemonMethod {
	methods := []*sidecar.DaemonMethod{}
	for _, name := range []string{
		sidecar.DaemonMethodModelsList, sidecar.DaemonMethodModelsPull, sidecar.DaemonMethodModelsRemove,
		sidecar.DaemonMethodModelsSettings, sidecar.DaemonMethodModelsSet, sidecar.DaemonMethodModelsEgresses,
		sidecar.DaemonMethodInferRun,
		"runs.list", "runs.offers", "runs.start", "runs.steer", "runs.stop", "runs.answer",
	} {
		methods = append(methods, &sidecar.DaemonMethod{
			Name:    name,
			Confirm: name == sidecar.DaemonMethodModelsSet || name == "runs.answer",
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				reply, notifications := func() (any, []any) {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.calls = append(self.calls, name)
					self.confirmed = append(self.confirmed, call.Confirmed)
					self.params = append(self.params, append(json.RawMessage{}, call.Params...))
					var notifications []any
					if queued := self.notifications[name]; 0 < len(queued) {
						notifications = queued[0]
						self.notifications[name] = queued[1:]
					}
					replies := self.replies[name]
					if len(replies) == 0 {
						return map[string]any{}, notifications
					}
					reply := replies[0]
					if 1 < len(replies) {
						self.replies[name] = replies[1:]
					}
					return reply, notifications
				}()
				for _, notification := range notifications {
					method := sidecar.DaemonNotifyModelsPullProgress
					if name == sidecar.DaemonMethodInferRun {
						method = sidecar.DaemonNotifyInferEvent
					}
					if err := call.Notify(method, notification); err != nil {
						return nil, err
					}
				}
				if err, ok := reply.(error); ok {
					return nil, err
				}
				return reply, nil
			},
		})
	}
	return urModelsGuardMethods(methods)
}

func (self *testUrModelsStand) recorded() ([]string, []bool, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.confirmed), slices.Clone(self.params)
}

// A ur over a daemon serving stand's methods, with no terminal unless lines are given, and under no harness.
func testUrModelsCli(t *testing.T, stand *testUrModelsStand, ttyLines ...string) (*urCli, *testUrComputeOutput, *testTty) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	var tty *testTty
	if ttyLines != nil {
		tty = &testTty{lines: ttyLines}
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	underHarness := urModelsUnderHarness
	urModelsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return false }
	t.Cleanup(func() { urModelsUnderHarness = underHarness })
	return cli, &testUrComputeOutput{stdout: stdout, stderr: stderr}, tty
}

// A listing of a local model pulled and recommended, a TEE model with its disclosure line, a direct model the policy
// does not cover, whose name no signed source vouches for, and why no remote model of a kind is offered.
func testUrModelsListing() *sidecar.InferModelsListing {
	return &sidecar.InferModelsListing{
		Entries: []*sidecar.InferModelsEntry{
			{
				Name: "local-gemma-4-e4b-off", Provider: "local", Kind: sidecar.InferCatalogKindLocal, Label: sidecar.ComputeLabelLocal,
				Efforts: []sidecar.InferEffort{sidecar.InferEffortOff}, Signed: true, DisclosureId: "inference:local",
				DisclosureLine: "Runs on this device: nothing leaves it.",
				Local:          &sidecar.InferModelsLocal{File: "gemma-4-E4B-it.litertlm", ByteCount: 3_660_000_000, State: sidecar.InferPullFileWhole},
			},
			{
				Name: "chutes-qwen3.8-27b-tee-high", Provider: "chutes", Kind: sidecar.InferCatalogKindTee, Label: sidecar.ComputeLabelAp,
				Efforts: []sidecar.InferEffort{sidecar.InferEffortLow, sidecar.InferEffortHigh}, Signed: true,
				DisclosureId: "inference:chutes", DisclosureLine: "Chutes runs it in a TEE; its operator cannot read it.",
			},
			{
				Name: "engy-glm-5.2-high", Provider: "engy", Kind: sidecar.InferCatalogKindDirect, Label: sidecar.ComputeLabelNone,
				Efforts: []sidecar.InferEffort{sidecar.InferEffortHigh}, Signed: false, DisclosureId: "inference:engy",
				Unavailable: "the policy lists no direct provider engy, so the model is unusable",
			},
		},
		Recommended:       "local-gemma-4-e4b-off",
		RemoteUnavailable: "",
	}
}

// The list: each model with its label, efforts, file state and disclosure line, the recommendation, an unsigned name
// between the markers; --local, --tee and --provider reach the daemon as its filter.
func TestUrModelsListsLabelsAndLines(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {testUrModelsListing()}}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models"}); code != urExitOk {
		t.Fatalf("ur models: %d %s", code, output.stderr)
	}
	printed := output.stdout.String()
	for _, want := range []string{
		"local-gemma-4-e4b-off  local  off  3.66 GB, pulled  recommended here\n",
		"    Runs on this device: nothing leaves it.\n",
		"chutes-qwen3.8-27b-tee-high  AP  low|high\n",
		"    Chutes runs it in a TEE; its operator cannot read it.\n",
		sidecar.ComputeUntrustedBegin + " engy-glm-5.2-high " + sidecar.ComputeUntrustedEnd,
		"unavailable: the policy lists no direct provider engy",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("ur models printed no %q:\n%s", want, printed)
		}
	}
	for _, c := range []struct {
		args []string
		want sidecar.InferModelsFilter
	}{
		{args: []string{"--local"}, want: sidecar.InferModelsFilter{Local: true, Tuned: true}},
		{args: []string{"--harness"}, want: sidecar.InferModelsFilter{Harness: true, Tuned: true}},
		{args: []string{"--tee"}, want: sidecar.InferModelsFilter{Tee: true, Tuned: true}},
		{args: []string{"--provider=chutes"}, want: sidecar.InferModelsFilter{Provider: "chutes", Tuned: true}},
	} {
		if code := cli.main(context.Background(), append([]string{"ur", "models"}, c.args...)); code != urExitOk {
			t.Fatalf("ur models %v: %d", c.args, code)
		}
		_, _, params := stand.recorded()
		read := &sidecar.DaemonModelsListParams{}
		if err := json.Unmarshal(params[len(params)-1], read); err != nil || read.InferModelsFilter != c.want {
			t.Errorf("ur models %v sent %s", c.args, params[len(params)-1])
		}
	}
	// --json writes the listing as the daemon answered it
	if code := cli.main(context.Background(), []string{"ur", "models", "--json"}); code != urExitOk {
		t.Fatal("ur models --json failed")
	}
	lines := strings.Split(strings.TrimSpace(output.stdout.String()), "\n")
	listing := &sidecar.InferModelsListing{}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), listing); err != nil || len(listing.Entries) != 3 || listing.Recommended != "local-gemma-4-e4b-off" {
		t.Errorf("--json wrote %s (%v)", lines[len(lines)-1], err)
	}
}

// A pull's progress, chunk by chunk, as the daemon follows it.
func testUrModelsPullProgress(done int, count int) *sidecar.DaemonModelsPullReply {
	return &sidecar.DaemonModelsPullReply{Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullRunning, Progress: &sidecar.InferPullProgress{
		Name: "local-gemma-4-e2b-off", Phase: sidecar.InferPullPhaseModel, File: "gemma-4-E2B-it.litertlm", ChunkCount: count,
		DoneChunkCount: done, ByteCount: int64(count) * 16 * 1024 * 1024, DoneByteCount: int64(done) * 16 * 1024 * 1024,
		Source: "api", FileIndex: 1, FileCount: 1,
	}}
}

// A pull prints its progress by chunks done and ends saying the model is on this device; it follows the daemon's pull.
func TestUrModelsPullProgress(t *testing.T) {
	stand := &testUrModelsStand{
		replies: map[string][]any{sidecar.DaemonMethodModelsPull: {&sidecar.DaemonModelsPullReply{Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullDone}}},
		notifications: map[string][][]any{sidecar.DaemonMethodModelsPull: {{
			testUrModelsPullProgress(0, 3), testUrModelsPullProgress(1, 3), testUrModelsPullProgress(2, 3), testUrModelsPullProgress(3, 3),
		}}},
	}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "pull", "local-gemma-4-e2b-off"}); code != urExitOk {
		t.Fatalf("ur models pull: %d %s", code, output.stderr)
	}
	printed := output.stdout.String()
	for done := range 4 {
		want := "model gemma-4-E2B-it.litertlm: " + []string{"0", "1", "2", "3"}[done] + " of 3 chunks done"
		if !strings.Contains(printed, want) {
			t.Errorf("no %q in:\n%s", want, printed)
		}
	}
	if !strings.Contains(printed, "local-gemma-4-e2b-off is on this device") {
		t.Errorf("the end is not said:\n%s", printed)
	}
	_, _, params := stand.recorded()
	read := &sidecar.DaemonModelsPullParams{}
	if err := json.Unmarshal(params[0], read); err != nil || !read.Follow || read.Name != "local-gemma-4-e2b-off" {
		t.Errorf("the pull sent %s", params[0])
	}
}

// A pull cut mid-file says how to resume; the next starts where the cut left it, at the first chunk missing.
func TestUrModelsPullResumesAtFirstMissingChunk(t *testing.T) {
	cut := &sidecar.DaemonModelsPullReply{Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullFailed,
		Progress: testUrModelsPullProgress(2, 5).Progress,
		Error:    &sidecar.InferPullError{Code: string(sidecar.InferDownloadErrorUnavailable), Message: "the api stopped answering"}}
	stand := &testUrModelsStand{
		replies: map[string][]any{sidecar.DaemonMethodModelsPull: {cut, &sidecar.DaemonModelsPullReply{Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullDone}}},
		notifications: map[string][][]any{sidecar.DaemonMethodModelsPull: {
			{testUrModelsPullProgress(0, 5), testUrModelsPullProgress(1, 5), testUrModelsPullProgress(2, 5)},
			{testUrModelsPullProgress(2, 5), testUrModelsPullProgress(3, 5), testUrModelsPullProgress(4, 5), testUrModelsPullProgress(5, 5)},
		}},
	}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "pull", "local-gemma-4-e2b-off"}); code == urExitOk {
		t.Fatal("a cut pull succeeded")
	}
	if stderr := output.stderr.String(); !strings.Contains(stderr, "download_unavailable") || !strings.Contains(stderr, "resumes at the first chunk missing") {
		t.Errorf("the cut says %q", stderr)
	}
	before := len(output.stdout.String())
	if code := cli.main(context.Background(), []string{"ur", "models", "pull", "local-gemma-4-e2b-off"}); code != urExitOk {
		t.Fatalf("the resumed pull failed: %s", output.stderr)
	}
	resumed := output.stdout.String()[before:]
	if first := strings.SplitN(resumed, "\n", 2)[0]; !strings.Contains(first, "2 of 5 chunks done") {
		t.Errorf("the resumed pull began %q", first)
	}
}

// A file our api doesn't serve yet: ur says that the model isn't available and nothing of a resume, since asking
// again at once changes nothing. No line of a pull names a source.
func TestUrModelsPullSaysAnAbsentModel(t *testing.T) {
	stand := &testUrModelsStand{
		replies: map[string][]any{sidecar.DaemonMethodModelsPull: {&sidecar.DaemonModelsPullReply{
			Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullFailed,
			Error: &sidecar.InferPullError{Code: string(sidecar.InferDownloadErrorAbsent), Message: "the api holds no copy of it"},
		}}},
		notifications: map[string][][]any{sidecar.DaemonMethodModelsPull: {{testUrModelsPullProgress(0, 3)}}},
	}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "pull", "local-gemma-4-e2b-off"}); code == urExitOk {
		t.Fatal("a pull of an absent file succeeded")
	}
	stderr := output.stderr.String()
	if !strings.Contains(stderr, "the model isn't available right now") || strings.Contains(stderr, "resumes") {
		t.Errorf("the absent model says %q", stderr)
	}
	if stdout := output.stdout.String(); strings.Contains(stdout, "from the") {
		t.Errorf("a line names a source:\n%s", stdout)
	}
}

// A watch that ends before its pull says what became of the pull and how to come back to it: an interrupt leaves it to
// the daemon, and a daemon that stops keeps what passed.
func TestUrModelsPullSaysWhyTheWatchEnded(t *testing.T) {
	for name, want := range map[string]struct {
		code int
		says []string
	}{
		"interrupt": {code: urExitInterrupted, says: []string{"the daemon goes on with the pull", "ur models pull again shows it"}},
		"stop":      {code: urExitFailed, says: []string{"the daemon stopped", "ur models pull again resumes at the first chunk missing"}},
	} {
		ctx, interrupt := context.WithCancel(context.Background())
		returned := make(chan struct{})
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodModelsPull,
				Handler: func(_ context.Context, call *sidecar.DaemonCall) (any, error) {
					if err := call.Notify(sidecar.DaemonNotifyModelsPullProgress, testUrModelsPullProgress(2, 5)); err != nil {
						return nil, err
					}
					if name == "stop" {
						daemon.Close()
					} else {
						interrupt()
					}
					// no answer: the command ends by what happened, not by what the call says of it
					<-returned
					return nil, nil
				}}); err != nil {
				t.Fatal(err)
			}
		})
		cli, _, stderr := newTestUrCli(daemon.socketPath)
		code := cli.main(ctx, []string{"ur", "models", "pull", "local-gemma-4-e2b-off"})
		close(returned)
		interrupt()
		if code != want.code {
			t.Errorf("%s: ur models pull exited %d, not %d", name, code, want.code)
		}
		for _, text := range want.says {
			if !strings.Contains(stderr.String(), text) {
				t.Errorf("%s: ur models pull says %q, without %q", name, stderr.String(), text)
			}
		}
	}
}

// A chunk that fails its check every time stops the pull with download_corrupt naming the chunk.
func TestUrModelsPullReportsCorruptChunk(t *testing.T) {
	chunk := 37
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsPull: {&sidecar.DaemonModelsPullReply{
		Name: "local-gemma-4-e2b-off", State: sidecar.DaemonModelsPullFailed,
		Error: &sidecar.InferPullError{Code: string(sidecar.InferDownloadErrorCorrupt), Chunk: &chunk, Message: "it failed its check 3 times"},
	}}}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "pull", "local-gemma-4-e2b-off"}); code == urExitOk {
		t.Fatal("a corrupt pull succeeded")
	}
	if stderr := output.stderr.String(); !strings.Contains(stderr, "download_corrupt at chunk 37") {
		t.Errorf("the corrupt chunk says %q", stderr)
	}
}

// A set prints the change, and needs a yes on /dev/tty: without a terminal nothing is sent, and with one the Confirm
// method is sent confirmed.
func TestUrModelsSetNeedsTty(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{SignInMail: "withhold"}},
		sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{TeeOnly: true, SignInMail: "withhold"}},
	}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--tee-only=on"}); code == urExitOk {
		t.Fatal("a set without a terminal succeeded")
	}
	if !strings.Contains(output.stderr.String(), "terminal") {
		t.Errorf("no terminal says %q", output.stderr)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
		t.Error("models.set was sent without a terminal")
	}
	cli, output, tty := testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--tee-only=on", "--allow=local-*", "--allow=chutes-*"}); code != urExitOk {
		t.Fatalf("a confirmed set: %d %s", code, output.stderr)
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "privacy tier "+sidecar.ModelTierNotPrivate.Words()+": on -> off") || !strings.Contains(shown, "allow: every model -> local-* chutes-*") {
		t.Errorf("the change shown on /dev/tty: %q", shown)
	}
	calls, confirmed, params := stand.recorded()
	last := len(calls) - 1
	set := &sidecar.DaemonModelsSetParams{}
	if calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], set) != nil ||
		set.TeeOnly == nil || !*set.TeeOnly || set.Allow == nil || !slices.Equal(*set.Allow, []string{"local-*", "chutes-*"}) {
		t.Errorf("sent %s %v %s", calls[last], confirmed[last], params[last])
	}
	// a no at the terminal changes nothing
	cli, output, _ = testUrModelsCli(t, stand, "no")
	count := len(calls)
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--default=local-gemma-4-e2b-off"}); code != urExitOk ||
		!strings.Contains(output.stdout.String(), "nothing changed") {
		t.Errorf("a declined set: %s", output.stdout)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls[count:], sidecar.DaemonMethodModelsSet) {
		t.Error("a declined set was sent")
	}
	// a set that names nothing is refused before anything is asked
	if code := cli.main(context.Background(), []string{"ur", "models", "set"}); code == urExitOk {
		t.Error("an empty set succeeded")
	}
}

// --mcp-mail (QD-1658) is on or off, shown from what the key acts as to what it would be, and sent as a boolean; any
// other word is refused before anything is asked; and the settings name it.
func TestUrModelsSetMcpMail(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{SignInMail: "withhold", McpMail: true}},
		sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{SignInMail: "withhold"}},
	}}
	cli, output, tty := testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--mcp-mail=off"}); code != urExitOk {
		t.Fatalf("a confirmed set: %d %s", code, output.stderr)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "mcp_mail: on -> off") {
		t.Errorf("the change shown on /dev/tty: %q", shown)
	}
	calls, confirmed, params := stand.recorded()
	last := len(calls) - 1
	set := &sidecar.DaemonModelsSetParams{}
	if calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], set) != nil ||
		set.McpMail == nil || *set.McpMail || !strings.Contains(string(params[last]), `"mcp_mail":false`) {
		t.Errorf("sent %s %v %s", calls[last], confirmed[last], params[last])
	}
	count := len(calls)
	cli, output, _ = testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--mcp-mail=maybe"}); code == urExitOk ||
		!strings.Contains(output.stderr.String(), "--mcp-mail is on or off") {
		t.Errorf("a word not on or off: %d %s", code, output.stderr)
	}
	if calls, _, _ := stand.recorded(); len(calls) != count {
		t.Error("a refused word reached the daemon")
	}
	for _, c := range []struct {
		settings *sidecar.InferModelsSettings
		want     string
	}{
		{settings: &sidecar.InferModelsSettings{McpMail: true}, want: "mcp_mail: on\n"},
		{settings: &sidecar.InferModelsSettings{}, want: "mcp_mail: off\n"},
	} {
		lines := strings.Join(urModelsSettingsLines(c.settings), "\n") + "\n"
		if !strings.Contains(lines, c.want) {
			t.Errorf("no %q in %s", c.want, lines)
		}
	}
}

// The engine web searches may ask is confirmed on /dev/tty with what it means, sent as its word, and printed (decision
// 1498).
func TestUrModelsSetSearchEngine(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{SearchEngine: "auto"}},
		sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{SearchEngine: "parallel"}},
	}}
	cli, output, tty := testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--search-engine=parallel"}); code != urExitOk {
		t.Fatalf("a confirmed set: %d %s", code, output.stderr)
	}
	if shown := tty.written.String(); !strings.Contains(shown, "search_engine: auto (Brave, then Parallel) -> parallel (Parallel only)") {
		t.Errorf("the change shown on /dev/tty: %q", shown)
	}
	calls, confirmed, params := stand.recorded()
	last := len(calls) - 1
	set := &sidecar.DaemonModelsSetParams{}
	if calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], set) != nil ||
		set.SearchEngine == nil || *set.SearchEngine != "parallel" {
		t.Errorf("sent %s %v %s", calls[last], confirmed[last], params[last])
	}
	count := len(calls)
	cli, output, _ = testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--search-engine=other"}); code == urExitOk ||
		!strings.Contains(output.stderr.String(), "--search-engine is auto, brave or parallel") {
		t.Errorf("another engine: %d %s", code, output.stderr)
	}
	if calls, _, _ := stand.recorded(); len(calls) != count {
		t.Error("a refused word reached the daemon")
	}
	if lines := strings.Join(urModelsSettingsLines(&sidecar.InferModelsSettings{SearchEngine: "brave"}), "\n") + "\n"; !strings.Contains(lines, "search_engine: brave (Brave only)\n") {
		t.Errorf("printed %s", lines)
	}
}

// A search engine whose privacy tier is off is said with every choice and can't be chosen alone (decision 1557).
func TestUrModelsSearchEngineTierOff(t *testing.T) {
	const brave, parallel = sidecar.WebSearchEngineBrave, sidecar.WebSearchEngineParallel
	const light, open = sidecar.ModelTierLight, sidecar.ModelTierNotPrivate
	for _, c := range []struct {
		engine string
		off    map[string]sidecar.ModelTier
		want   string
	}{
		{engine: "auto", off: map[string]sidecar.ModelTier{parallel: open}, want: "auto (Brave only: Parallel is off while Not private is off)"},
		{engine: "auto", off: map[string]sidecar.ModelTier{brave: light}, want: "auto (Parallel only: Brave is off while Privacy light is off)"},
		{engine: "auto", off: map[string]sidecar.ModelTier{brave: light, parallel: open}, want: "auto (no web search: Brave is off while Privacy light is off, Parallel is off while Not private is off)"},
		{engine: parallel, off: map[string]sidecar.ModelTier{parallel: open}, want: "parallel (no web search: Parallel is off while Not private is off)"},
		{engine: brave, off: map[string]sidecar.ModelTier{parallel: open}, want: "brave (Brave only)"},
	} {
		if lines := urModelsSettingsLines(&sidecar.InferModelsSettings{SearchEngine: c.engine, SearchEnginesOff: c.off}); !slices.Contains(lines, "search_engine: "+c.want) {
			t.Errorf("%s with %v off is printed as %q", c.engine, c.off, lines)
		}
	}
	stand := &testUrModelsStand{replies: map[string][]any{
		sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{SearchEngine: "auto", SearchEnginesOff: map[string]sidecar.ModelTier{parallel: open}}},
	}}
	cli, output, _ := testUrModelsCli(t, stand, "yes")
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--search-engine=parallel"}); code == urExitOk || !strings.Contains(output.stderr.String(), "Parallel is off while Not private is off. ur models tiers turns it on") {
		t.Errorf("an engine whose tier is off: %d %s", code, output.stderr)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
		t.Error("it was set")
	}
}

// Under a harness the daemon refuses the set, confirmed or not, and the key's writer is never reached.
func TestUrModelsSetRefusedUnderHarness(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{}}}}
	cli, output, _ := testUrModelsCli(t, stand, "yes")
	urModelsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return true }
	if code := cli.main(context.Background(), []string{"ur", "models", "set", "--tee-only=on"}); code == urExitOk {
		t.Fatal("a set under a harness succeeded")
	}
	if !strings.Contains(output.stderr.String(), errUrModelsSetUnderHarness.Error()) {
		t.Errorf("under a harness says %q", output.stderr)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodModelsSet) {
		t.Error("the set's handler ran under a harness")
	}
}

// The settings print as the person reads them.
func TestUrModelsSettingsPrints(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{
		Default: "local-gemma-4-e4b-off", Allow: []string{}, Tiers: []sidecar.ModelTier{sidecar.ModelTierEnterprise}, TeeOnly: true, SignInMail: "withhold",
		Harness: map[string]map[string]string{"codex": {"model": "chutes-qwen3.8-27b-tee-high"}},
	}}}}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "models", "settings"}); code != urExitOk {
		t.Fatal("ur models settings failed")
	}
	for _, want := range []string{"default: local-gemma-4-e4b-off\n", "allow: no model\n", "privacy tiers on: " + sidecar.ModelTierEnterprise.Words() + "\n", "harness codex model: chutes-qwen3.8-27b-tee-high\n"} {
		if !strings.Contains(output.stdout.String(), want) {
			t.Errorf("no %q in %s", want, output.stdout)
		}
	}
	if strings.Contains(output.stdout.String(), "tee_only") {
		t.Errorf("the older word for the tier shows: %s", output.stdout)
	}
}

// A matching model name or a planted tools bit cannot turn an attached task
// into a mapping offered to the harness gateway.
func TestUrModelsAttachedOnly(t *testing.T) {
	session := &sidecar.AttachedModelChoice{Model: "Opus 5.5", Harness: "Claude Code", Device: "laptop", Project: "project", Path: "hook"}
	row := &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindAttached, Attached: session,
		Name: "harness/claude/opus", Names: []string{"harness/claude/opus"}, Efforts: []sidecar.InferEffort{"low", "high"}, Tools: true}
	listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{row}}
	printed := strings.Join(urModelsListingLines(listing), " ")
	if !strings.Contains(printed, "Opus 5.5 · Claude Code · project on laptop") || !strings.Contains(printed, "low|high") ||
		!strings.Contains(printed, "hook") || !strings.Contains(printed, sidecar.ComputeUntrustedBegin) {
		t.Fatal(printed)
	}
	if urGatewayCatalogEntry(listing, row.Name) != nil || len(urGatewayTierChoices(listing, &sidecar.InferModelsSettings{})) != 0 {
		t.Fatal("gateway adopted a session")
	}
	picker := &sidecar.InferPickerRow{Worker: row, Id: "attached+opaque", Disabled: "Not private is off"}
	shown := urPickerRowLine(picker)
	if !strings.Contains(shown, printed) || !strings.Contains(shown, picker.Disabled) || strings.Contains(shown, picker.Id) {
		t.Fatalf("picker lost session details or exposed a pick: %s", shown)
	}
	if len(urPickerDetail(picker)) != 1 {
		t.Fatal("repeated the session summary")
	}
}

// The device of an attached session has its id with dashes in the JSON (DESIGN-COMPUTE §31.5).
func TestUrModelsJsonWritesTheDeviceWithDashes(t *testing.T) {
	deviceId := strings.Repeat("ab", 16)
	listing := testUrModelsListing()
	listing.Entries = append(listing.Entries, &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindAttached, Name: "harness/claude/opus",
		Attached: &sidecar.AttachedModelChoice{Model: "Opus", Harness: "Claude Code", Device: "laptop", DeviceId: deviceId}})
	cli, output, _ := testUrModelsCli(t, &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {listing}}})
	if code := cli.main(t.Context(), []string{"ur", "models", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr)
	}
	if out := output.stdout.String(); !strings.Contains(out, `"device_id":"`+sidecar.ToolIdTextOf(deviceId)+`"`) || strings.Contains(out, deviceId) {
		t.Fatalf("the listing reads %s", out)
	}
}

// The person and the agent see the same signed strength and measurement status.
func TestUrModelsShowsHarnessStrength(t *testing.T) {
	catalog := testUrModelsListing()
	entry := catalog.Entries[1]
	entry.HarnessStrength = sidecar.HarnessStrengthWeak
	entry.Frontier = true
	entry.Alias = "chutes-qwen3.8-27b-tee"
	for _, test := range []struct {
		measured bool
		want     string
	}{
		{want: "harness: weak (frontier-class, not yet measured)"},
		{measured: true, want: "harness: strong (measured 2026-12-14)"},
	} {
		if test.measured {
			entry.Measured, entry.MeasuredOn = true, "2026-12-14"
			entry.HarnessStrength = sidecar.HarnessStrengthStrong
			entry.HarnessSettings = &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-16", Effort: sidecar.InferEffortHigh, ParseGates: sidecar.HarnessSwitchOff, CostStopNanoUsd: 2_100_000_000}
		}
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {catalog, catalog}}}
		cli, output, _ := testUrModelsCli(t, stand)
		code := cli.main(t.Context(), []string{"ur", "models", "show", entry.Alias})
		printed := output.stdout.String()
		if code != urExitOk || !strings.Contains(printed, test.want) || !strings.Contains(printed, urHarnessStrengthExplanation) ||
			strings.Contains(printed, "settings measured 2026-12-16: cost_stop_nano_usd=2100000000, effort=high, parse_gates=off") != test.measured ||
			strings.Contains(printed, catalog.Entries[0].Name) {
			t.Fatalf("model detail %d: %s %s", code, printed, output.stderr)
		}
		printedBytes := len(printed)
		code = cli.main(t.Context(), []string{"ur", "models", "--json"})
		var listing sidecar.InferModelsListing
		if code != urExitOk || json.Unmarshal([]byte(output.stdout.String()[printedBytes:]), &listing) != nil || len(listing.Entries) != len(catalog.Entries) ||
			listing.Entries[1].HarnessStrength != entry.HarnessStrength || listing.Entries[1].Measured != test.measured ||
			!strings.Contains(output.stdout.String(), `"measured":`) {
			t.Fatalf("model catalog %d: %s", code, output.stdout)
		}
	}
}

// A model that failed the Harness probe says so under its strength, with the day and what failed. One that passed, or that
// nobody probed, says nothing of it.
func TestUrModelsSaysWhyAModelGetsNoHarnessRun(t *testing.T) {
	const line = "    no harness runs: it failed the Harness probe there on 2026-12-20: "
	for _, test := range []struct {
		probe *sidecar.HarnessProbe
		want  bool
	}{
		{},
		{probe: &sidecar.HarnessProbe{ProbedOn: "2026-12-20", Quantization: "fp8"}},
		{probe: &sidecar.HarnessProbe{ProbedOn: "2026-12-20", Quantization: "fp8", Failed: []sidecar.HarnessProbeCheck{sidecar.HarnessProbeReasoning}}, want: true},
	} {
		catalog := testUrModelsListing()
		entry := catalog.Entries[1]
		entry.HarnessStrength, entry.Probe = sidecar.HarnessStrengthStrong, test.probe
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {catalog}}}
		cli, output, _ := testUrModelsCli(t, stand)
		code := cli.main(t.Context(), []string{"ur", "models", "show", entry.Name})
		if printed := output.stdout.String(); code != urExitOk || !strings.Contains(printed, urHarnessStrengthExplanation) || strings.Contains(printed, line) != test.want ||
			strings.Contains(printed, "no harness runs") != test.want {
			t.Errorf("ur models show answered %d for the probe %+v: %s %s", code, test.probe, printed, output.stderr)
		}
	}
}

// A plan's list is the company's own, so its rows are unsigned, and the terminal still names the strength of each: weak
// for a model the signed policy marks, strong for any other (HSTR-2).
func TestUrModelsShowsPlanStrength(t *testing.T) {
	entry := &sidecar.InferModelsEntry{Name: "chatgpt-plain-off", Names: []string{"chatgpt-plain-off"}, Provider: sidecar.PlanIdChatGpt, Kind: sidecar.InferCatalogKindPlan,
		Label: sidecar.ComputeLabelNone, PlanName: "your ChatGPT plan", HarnessStrength: sidecar.HarnessStrengthWeak, Frontier: true}
	for _, want := range []string{"harness: weak (frontier-class, not yet measured)", "harness: strong (not yet measured)"} {
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodModelsList: {&sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{entry}}}}}
		cli, output, _ := testUrModelsCli(t, stand)
		code := cli.main(t.Context(), []string{"ur", "models", "show", entry.Name})
		if printed := output.stdout.String(); code != urExitOk || !strings.Contains(printed, entry.Name) || !strings.Contains(printed, want+"\n    "+urHarnessStrengthExplanation) {
			t.Errorf("ur models show answered %d without %q: %s %s", code, want, printed, output.stderr)
		}
		entry.HarnessStrength, entry.Frontier = sidecar.HarnessStrengthStrong, false
	}
}

// The bare filter and the older tier setting share a spelling. Each
// form must still parse independently, including a space before the label.
func TestUrModelsAttachedFlagAndTier(t *testing.T) {
	for _, flag := range [][]string{{"--harness=codex"}, {"--harness", "codex"}} {
		stand := &testUrModelsStand{replies: map[string][]any{
			sidecar.DaemonMethodModelsSettings: {&sidecar.InferModelsSettings{}},
			sidecar.DaemonMethodModelsSet:      {&sidecar.InferModelsSettings{}},
		}}
		cli, out, _ := testUrModelsCli(t, stand, "yes")
		args := append([]string{"ur", "models", "set"}, flag...)
		args = append(args, "--tier=model", "local-gemma-4-e2b-off")
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v exited %d: %s", args, code, out.stderr)
		}
		calls, confirmed, params := stand.recorded()
		set := &sidecar.DaemonModelsSetParams{}
		last := len(calls) - 1
		if last < 0 || calls[last] != sidecar.DaemonMethodModelsSet || !confirmed[last] || json.Unmarshal(params[last], set) != nil || set.Harness != "codex" || set.Tier != "model" || set.Model != "local-gemma-4-e2b-off" {
			t.Fatalf("tier setting lost: %v %+v", calls, set)
		}
	}
	cli, out, _ := testUrModelsCli(t, &testUrModelsStand{})
	if code := cli.main(t.Context(), []string{"ur", "models", "--help"}); code != urExitOk || !strings.Contains(out.stdout.String(), " | --harness]") {
		t.Fatalf("missing public form %s", out.stdout)
	}
	if code := cli.main(t.Context(), []string{"ur", "models", "set", "--help"}); code != urExitOk || !strings.Contains(out.stdout.String(), "--harness=<h>") {
		t.Fatalf("missing public form %s", out.stdout)
	}
}

// The models of a person's own provider key are offered to a program that was turned on for the key on this computer, and
// to no other: neither to be chosen nor by a name the models key already has. The keys are read only where there are any.
func TestUrGatewayOffersKeyModels(t *testing.T) {
	const name = "anthropickey-claude-opus-5-5-high"
	app := func(change func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView)) []*sidecar.ProviderKeyView {
		view, app := testUrProviderKeyView(), &sidecar.ProviderKeyAppView{Harness: "codex", Allowed: true, Here: true}
		view.Apps = []*sidecar.ProviderKeyAppView{app}
		if change != nil {
			change(view, app)
		}
		return []*sidecar.ProviderKeyView{view}
	}
	for what, test := range map[string]struct {
		views   []*sidecar.ProviderKeyView
		offered bool
	}{
		"on here":             {app(nil), true},
		"off here":            {app(func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView) { app.Allowed = false }), false},
		"on another computer": {app(func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView) { app.Here = false }), false},
		"another program":     {app(func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView) { app.Harness = "claude" }), false},
		"another key":         {app(func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView) { view.Slug = "openaikey" }), false},
		"no limit any more":   {app(func(view *sidecar.ProviderKeyView, app *sidecar.ProviderKeyAppView) { view.NoLimit = true }), false},
		"no key":              {nil, false},
	} {
		local := &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindLocal, Name: "local", Names: []string{"local"}, Tools: true}
		row := &sidecar.InferModelsEntry{Kind: sidecar.InferCatalogKindKey, Provider: "anthropickey", Alias: "anthropickey-claude-opus-5-5",
			Name: name, Names: []string{name}, DefaultEffort: "high", Tools: true, ContextWindow: 1_000_000, MaxOutput: 32_000}
		listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{local, row}}
		if err := urGatewayKeyRows("codex", listing, func() ([]*sidecar.ProviderKeyView, error) { return test.views, nil }); err != nil {
			t.Fatal(err)
		}
		choices := urGatewayTierChoices(listing, &sidecar.InferModelsSettings{})
		tiers, _, _, err := urGatewayModels("codex", &sidecar.InferModelsSettings{Harness: map[string]map[string]string{"codex": {"model": name}}}, listing)
		if slices.Contains(choices, name) != test.offered || (err == nil) != test.offered || !slices.Contains(choices, "local") || test.offered && tiers["model"] != name {
			t.Errorf("%s: offered %q, %v", what, choices, err)
		}
		if !test.offered && (err == nil || !strings.Contains(err.Error(), "ur provider-key gateway anthropickey --harness=codex on")) {
			t.Errorf("%s: it doesn't say how: %v", what, err)
		}
	}
	unread := func() ([]*sidecar.ProviderKeyView, error) { return nil, errors.New("no store") }
	if err := urGatewayKeyRows("codex", &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{{Kind: sidecar.InferCatalogKindLocal}}}, unread); err != nil {
		t.Errorf("the keys were read for a list without them: %v", err)
	}
	if err := urGatewayKeyRows("codex", &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{{Kind: sidecar.InferCatalogKindKey}}}, unread); err == nil {
		t.Error("offered with keys that don't read")
	}
	if hint := urGatewayKeyHint("opencode", name); !strings.Contains(hint, "opencode can't use your own provider keys.") || urGatewayKeyHint("codex", "grok-plain-high") != "" {
		t.Errorf("the hints: %q", hint)
	}
}

// A person without a model reads why and the command for each way to one, and no error's words.
func TestModelsListSaysTheWaysOutWithoutAModel(t *testing.T) {
	lines := strings.Join(urModelsListingLines(&sidecar.InferModelsListing{RemoteUnavailable: "it is unavailable", NoModel: &sidecar.InferNoModel{Why: sidecar.InferNoModelNoneYet,
		Ways: []*sidecar.InferNoModelWay{{Way: sidecar.InferNoModelWayDownload, Model: "local-small", ByteCount: 3_000_000_000},
			{Way: sidecar.InferNoModelWayPlans}, {Way: sidecar.InferNoModelWayComputer}}}}), "\n")
	for _, want := range []string{"URnetwork offers no models of its own right now.", "ur models pull local-small\n", "ur plan connect chatgpt",
		"ur provider-key add <provider>", "ur harness ls"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the list leaves out %q:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "unavailable") || strings.Contains(lines, "no model is offered") {
		t.Errorf("the list speaks of an error:\n%s", lines)
	}
	// a Google AI plan is none here (owner decision 1599)
	if strings.Contains(lines, "google") {
		t.Errorf("the list names a plan that can't be connected:\n%s", lines)
	}
}
