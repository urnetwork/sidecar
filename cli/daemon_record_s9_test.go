//go:build sidecar_e2e && (darwin || linux)

package main

// S9 through ur hook and the daemon socket, with native EVS and GKM on enginenet. A scripted harness sends the
// same events in both runs after a project install. One daemon goes away after the prompt and is rebuilt over the
// persisted fixture device state. A second consented device reads the signed record and serves the MCP tools.

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The schedule with no restart, which the restart's schedule is read against: the same ordinary tool hook finds the
// daemon running, and the reader sees no downtime gap.
func TestDaemonS9VaultCoverageUninterrupted(t *testing.T) {
	testDaemonS9Recording(t, false)
}

// The reader sees one additional downtime gap when the same ordinary tool hook meets a stopped daemon.
func TestDaemonS9VaultCoverageAcrossRestart(t *testing.T) {
	testDaemonS9Recording(t, true)
}

// Runs both schedules against the same fixture shape, with two like-typed, writable vaults for one member.
func testDaemonS9Recording(t *testing.T, restart bool) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, false)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	writerId := writer.Identity().SidecarId
	member := world.networks[0].Owner().MemberId
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	// the one its devices made for the member, and a second filed after it
	vaultId := testUrMemberVault(t, world.ctx, world.net, engines, writer)
	alternateId, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ConfigFollower().Client().WaitFor(world.ctx, writer.ConfigFollower().Client().Pin().GetVersion()); err != nil {
		t.Fatal(err)
	}
	auth := sidecar.NewRecordAuthView(reader.ConfigFollower().VerifiedState())
	if selected, ok := auth.Vault(member); !ok || selected != vaultId || vaultId == alternateId {
		t.Fatalf("the verified config did not select the first of two distinct member vaults: %s", selected)
	}
	for _, id := range []sidecar.Id{vaultId, alternateId} {
		if !auth.Consented(id, writerId) || !auth.Writes(id, writerId) || !auth.Reads(id, reader.Identity().SidecarId) {
			t.Fatalf("vault %s did not give the writer and reader their expected access", id)
		}
		testDaemonGkmRepoReader(t, world, writer, reader, id)
	}
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	// A real file-mode write gives the alternate vault a nonempty head to compare independently of the recorder.
	const seed = "alternate vault baseline\n"
	seeded, err := writerEvs.Repo(alternateId).Write(world.ctx, &sidecar.EvsWriteArgs{
		Path: "baseline.txt", Content: strings.NewReader(seed), Size: int64(len(seed)),
	})
	if err != nil {
		t.Fatal(err)
	}
	readerEvs, err := urDaemonEvsClient(reader)
	if err != nil {
		t.Fatal(err)
	}
	alternate := readerEvs.Repo(alternateId)
	before, err := alternate.ListRefs(world.ctx, nil)
	if err != nil || len(before.Refs) != 1 || before.Refs[0].GetVersion() != seeded.Version ||
		!bytes.Equal(before.Refs[0].GetPushId(), seeded.PushId.Bytes()) || len(before.Refs[0].GetChain()) == 0 {
		t.Fatalf("the reader cannot see the alternate vault's baseline head: %+v, %v", before, err)
	}
	alternateHead := before.Refs[0]

	writerRecord, err := writer.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := writerRecord.PrepareDirectWrites(world.ctx); err != nil {
		t.Fatal(err)
	}
	readerRecord, err := reader.Record()
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	const session = "recording-fixture"
	const secret = "ur_sk_0123456789abcdef0123456789abcdef" // synthetic redaction input
	const prompt = "Review the shoreline survey"
	const transcriptText = "Fixture transcript"
	const recipient = "reader@example.test"
	transcripts := filepath.Join(project, ".transcripts")
	if err := os.Mkdir(transcripts, 0o700); err != nil {
		t.Fatal(err)
	}
	line := `{"type":"user","message":{"role":"user","content":"` + transcriptText + ` ` + secret + `"}}` + "\n"
	if err := os.WriteFile(filepath.Join(transcripts, session+".jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	clock := sidecartest.NewFakeClock(world.net.Clock().Now())
	processes, err := sidecartest.NewFakeProcessTableOfThisProcess()
	if err != nil {
		t.Fatal(err)
	}
	harness := sidecartest.NewFakeHarness(processes, 1, sidecartest.FakeHarnessClaudeCode, project, nil)
	processes.SpawnPid(os.Getpid(), harness.Process().Identity.Pid, "ur")
	directory := shortTestDirectory(t)
	// yes to the diff
	install, tty := newTestInstallHarnessCli(t, t.TempDir(), directory, "y")
	install.cwd = func() (string, error) { return project, nil }
	if code := install.main(world.ctx, []string{"ur", "install", sidecartest.FakeHarnessClaudeCode, "--project"}); code != urExitOk {
		t.Fatalf("the harness project install exited %d: %s", code, tty.written.String())
	}
	writerDaemon := startS9RecordingDaemon(t, directory, pair.networkId, writer, clock, processes, true)
	sendHook := func(event string, fields map[string]any, wantUnavailable bool) {
		t.Helper()
		cli, _, stderr := newTestHookCli(t, writerDaemon.socketPath)
		cli.cwd = func() (string, error) { return project, nil }
		cli.stdin = bytes.NewReader(harness.Payload(session, event, fields))
		if code := cli.main(world.ctx, []string{"ur", "hook", sidecartest.FakeHarnessClaudeCode}); code != urExitOk {
			t.Fatalf("%s exited %d", event, code)
		}
		if wantUnavailable {
			if !strings.Contains(stderr.String(), "no daemon answers and none could start") {
				t.Fatalf("%s did not observe the stopped listener: %q", event, stderr.String())
			}
		} else if stderr.Len() != 0 {
			t.Fatalf("%s was not acknowledged: %q", event, stderr.String())
		}
	}
	sendHook("SessionStart", map[string]any{"source": "startup", "model": "test-model"}, false)
	sendHook("UserPromptSubmit", map[string]any{"prompt": prompt}, false)
	if err := writerRecord.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}
	if err := readerRecord.Reader().Sync(world.ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	var runId sidecar.Id
	for _, entry := range readerRecord.Reader().Entries(vaultId) {
		if entry.Kind() == sidecar.RecordKindCoverage {
			t.Fatal("the run already had coverage before SessionEnd")
		}
		if entry.Kind() == sidecar.RecordKindContext {
			body := &protocol.ContextBody{}
			if err := proto.Unmarshal(entry.Body, body); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(body.GetPrompts(), prompt) {
				if runId, err = sidecar.IdFromBytes(entry.Header.Header.GetRunId()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if runId == (sidecar.Id{}) {
		t.Fatal("the independent reader could not find the prompt before the restart point")
	}

	clock.Advance(time.Second)
	if restart {
		writerDaemon.daemon.Close()
		select {
		case <-writerDaemon.done:
		case <-world.ctx.Done():
			t.Fatal("the writer daemon did not stop before the outage hook")
		}
	}
	sendHook("PostToolUse", map[string]any{
		"tool_name": "Bash", "tool_input": map[string]any{"command": "echo survey"},
		"tool_response": "survey", "tool_use_id": "toolu_survey",
	}, restart)
	if restart {
		if err := world.instance.Restart(); err != nil {
			t.Fatal(err)
		}
		writer = world.instance.Sidecar(pair.networkId)
		if writer == nil || writer == pair.writer || writer.Identity().SidecarId != writerId {
			t.Fatal("the replacement daemon did not reopen the persisted writer identity")
		}
		world.standing(writer, world.networks[0])
		writerRecord, err = writer.Record()
		if err != nil {
			t.Fatal(err)
		}
		if err := writerRecord.PrepareDirectWrites(world.ctx); err != nil {
			t.Fatal(err)
		}
		// The stopped ingest's timers belong to its clock. Resume with a fresh clock at the same instant.
		clock = sidecartest.NewFakeClock(clock.Now())
		writerDaemon = startS9RecordingDaemon(t, directory, pair.networkId, writer, clock, processes, true)
	}
	clock.Advance(time.Second)
	sendHook("PermissionRequest", map[string]any{
		"tool_name": "mcp__ur__mail_send", "tool_input": map[string]any{"to": recipient},
	}, false)
	sendHook("SessionEnd", map[string]any{"reason": "prompt_input_exit"}, false)
	if err := writerRecord.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}
	// The reply's push sequence and per-ref sequences come from Redis after the commit reply. Compare committed heads.
	after, err := alternate.ListRefs(world.ctx, nil)
	if err != nil || len(after.Refs) != 1 || after.Refs[0].GetVersion() != alternateHead.GetVersion() ||
		!bytes.Equal(after.Refs[0].GetRefId(), alternateHead.GetRefId()) || !bytes.Equal(after.Refs[0].GetPushId(), alternateHead.GetPushId()) ||
		!bytes.Equal(after.Refs[0].GetChain(), alternateHead.GetChain()) {
		t.Fatalf("the alternate vault's committed refs changed: before %+v, after %+v, err %v", before.Refs, after, err)
	}

	if err := readerRecord.Reader().Sync(world.ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	// The transcript's synthetic secret and the permission hook's address each count as one redaction.
	wantGaps := []string{"redaction:2"}
	if restart {
		wantGaps = []string{sidecar.RecordCoverageGapDowntime, "redaction:2"}
	}
	var coverage *protocol.Coverage
	var permissionId sidecar.Id
	var firstSeq, lastSeq uint64
	var toolCalls, transcriptsRead int
	for _, entry := range readerRecord.Reader().Entries(vaultId) {
		header := entry.Header.Header
		if !bytes.Equal(header.GetRunId(), runId.Bytes()) || !bytes.Equal(header.GetWriterSidecarId(), writerId.Bytes()) ||
			entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || len(entry.SignedBytes) == 0 || len(entry.Body) == 0 ||
			len(entry.Copies) != 1 || entry.Copies[0].StreamSidecarId != writerId {
			t.Fatalf("the reader did not verify the signed run entry %s (%s)", entry.EntryId, entry.Kind())
		}
		if bytes.Contains(entry.Body, []byte(secret)) || bytes.Contains(entry.Body, []byte(recipient)) {
			t.Fatalf("the signed %s entry held unredacted fixture data", entry.Kind())
		}
		if entry.Kind() != sidecar.RecordKindCoverage {
			seq := header.GetSeq()
			if firstSeq == 0 || seq < firstSeq {
				firstSeq = seq
			}
			lastSeq = max(lastSeq, seq)
		}
		switch entry.Kind() {
		case sidecar.RecordKindCoverage:
			if coverage != nil {
				t.Fatal("the run had more than one signed coverage entry")
			}
			coverage = &protocol.Coverage{}
			if err := proto.Unmarshal(entry.Body, coverage); err != nil {
				t.Fatal(err)
			}
		case sidecar.RecordKindPermission:
			if permissionId != (sidecar.Id{}) || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceHook {
				t.Fatal("the resumed permission request did not produce exactly one hook-sourced permission entry")
			}
			permissionId = entry.EntryId
		case sidecar.RecordKindToolCall:
			body := &protocol.ToolCallBody{}
			if err := proto.Unmarshal(entry.Body, body); err != nil || body.GetToolUseId() != "toolu_survey" || sidecar.RecordSource(header.GetSource()) != sidecar.RecordSourceHook {
				t.Fatalf("the control's tool call lost its hook identity: %v", err)
			}
			toolCalls++
		case sidecar.RecordKindTranscript:
			if !bytes.Contains(entry.Body, []byte(transcriptText)) || !bytes.Contains(entry.Body, []byte("[REDACTED:")) {
				t.Fatal("the transcript did not retain its surrounding text and redaction marker")
			}
			transcriptsRead++
		}
	}
	wantToolCalls := 1
	if restart {
		wantToolCalls = 0
	}
	if toolCalls != wantToolCalls || transcriptsRead != 1 || permissionId == (sidecar.Id{}) {
		t.Fatalf("the vault held %d tool calls, %d transcript entries, and permission present=%t", toolCalls, transcriptsRead, permissionId != (sidecar.Id{}))
	}
	wantSources := []string{sidecar.RecordCoverageSourceHooks, sidecar.RecordCoverageSourceTranscript}
	if coverage == nil || !bytes.Equal(coverage.GetRunId(), runId.Bytes()) || firstSeq == 0 || firstSeq >= lastSeq ||
		coverage.GetFirstSeq() != firstSeq || coverage.GetLastSeq() != lastSeq || !slices.Equal(coverage.GetSources(), wantSources) ||
		!slices.Equal(coverage.GetGaps(), wantGaps) {
		t.Fatalf("the reader's signed coverage did not match the recorded range, sources and gaps %v: %+v", wantGaps, coverage)
	}
	t.Logf("independent vault reader verified the signed run and gaps %v with the alternate head at version %d", wantGaps, seeded.Version)

	readerDaemon := startS9RecordingDaemon(t, shortTestDirectory(t), pair.networkId, reader, clock, nil, false)
	checkS9McpRecord(t, world, readerDaemon, runId, writerId, permissionId, coverage)
}

// Installs the production hook and MCP handlers on a local IPC daemon. The fixture controls the ingest lifetime.
func startS9RecordingDaemon(t *testing.T, directory string, networkId sidecar.Id, running *sidecar.Sidecar, clock sidecar.Clock, processes sidecar.ProcessTable, recordHooks bool) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, directory, func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		settings := sidecar.DefaultSidecarSettings()
		settings.Clock = clock
		serverSettings := mcp.NewMcpServerSettings(settings, sidecar.Version)
		serverSettings.Processes = processes
		// the entries are read as soon as the hooks answer
		serverSettings.Ingest.HookAnswersFirst = false
		server := mcp.NewMcpServer(mcp.DaemonOf(daemon), serverSettings)
		if err := daemon.RegisterMode(sidecar.DaemonModeMcp, server.Serve); err != nil {
			t.Fatal(err)
		}
		if recordHooks {
			hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
				StateDirectory: directory, Executable: urHarnessExecutable, Ingest: settings.Ingest,
			})
			server.Binder().SetConfigCheck(hashes.Check)
			ingest := mcp.NewIngest(&mcp.IngestArgs{Server: server, Record: settings.Record})
			mcp.NewDaemonMcpCatalog(server, ingest).Install(server)
			mcp.NewHarnessEvidenceStore(settings.Ingest, clock).Install(server)
			for _, method := range server.DaemonMethods() {
				if err := daemon.RegisterMethod(method); err != nil {
					t.Fatal(err)
				}
			}
		} else {
			mcp.NewDaemonMcpCatalog(server, nil).Install(server)
		}
	})
}

// Opens the second device's normal MCP session and compares its visible gap and evidence label to the signed rows.
func checkS9McpRecord(t *testing.T, world *testUrFollowWorld, daemon *testUrDaemon, runId, writerId, permissionId sidecar.Id, signedCoverage *protocol.Coverage) {
	t.Helper()
	cli, _, _ := newTestUrCli(daemon.socketPath)
	hello := cli.hello(sidecar.DaemonModeMcp)
	hello.Cwd = t.TempDir()
	client, err := sidecar.DialDaemon(world.ctx, daemon.socketPath, hello)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const version = "2025-11-25"
	var initialized struct{ ProtocolVersion string }
	if err := client.Call(world.ctx, "initialize", map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{},
		"clientInfo": map[string]string{"name": "vault recording fixture", "version": "1"},
	}, false, &initialized); err != nil || initialized.ProtocolVersion != version {
		t.Fatalf("MCP initialization: %+v, %v", initialized, err)
	}
	if _, err := io.WriteString(client.Stream(), "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"); err != nil {
		t.Fatal(err)
	}
	type coverageRow struct {
		RunId    string `json:"run_id"`
		Log      string
		Harness  string
		Sources  []string
		Gaps     []string
		FirstSeq uint64 `json:"first_seq"`
		LastSeq  uint64 `json:"last_seq"`
		Ended    bool
		Open     bool
		Stub     bool
		Trust    string
	}
	var coverage struct {
		Rows       []coverageRow
		NextCursor string `json:"next_cursor"`
		Stale      bool
	}
	run := sidecar.EvsKeyId(runId)
	callDaemonVaultClaimTool(t, world.ctx, client, "run_coverage", map[string]any{"run": run, "gaps_only": true}, &coverage)
	if coverage.Stale || coverage.NextCursor != "" || len(coverage.Rows) != 1 {
		t.Fatalf("run_coverage did not return exactly one current row: %+v", coverage)
	}
	row := coverage.Rows[0]
	if row.RunId != run || row.Log != "vault" || row.Harness != sidecartest.FakeHarnessClaudeCode || row.Trust != "own" ||
		!row.Ended || row.Open || row.Stub || !slices.Equal(row.Gaps, signedCoverage.GetGaps()) || !slices.Equal(row.Sources, signedCoverage.GetSources()) ||
		row.FirstSeq != signedCoverage.GetFirstSeq() || row.LastSeq != signedCoverage.GetLastSeq() {
		t.Fatalf("run_coverage did not show the independently read signed coverage: %+v", row)
	}
	type permissionRow struct {
		EntryId string `json:"entry_id"`
		RunId   string `json:"run_id"`
		Writer  string
		Kind    string
		Source  string
		Trust   string
		State   string
		Stub    bool
		Body    struct {
			Decision  uint32
			DecidedBy uint32 `json:"decided_by"`
			ToolName  string `json:"tool_name"`
		}
	}
	var permission struct {
		Rows  []permissionRow
		Stale bool
	}
	callDaemonVaultClaimTool(t, world.ctx, client, "record_query", map[string]any{"log": "vault", "entry": sidecar.EvsKeyId(permissionId)}, &permission)
	if permission.Stale || len(permission.Rows) != 1 {
		t.Fatalf("record_query did not return the current permission entry: %+v", permission)
	}
	evidence := permission.Rows[0]
	if evidence.EntryId != sidecar.EvsKeyId(permissionId) || evidence.RunId != run || evidence.Writer != sidecar.EvsKeyId(writerId) ||
		evidence.Kind != "permission" || evidence.Source != "hook" || evidence.Trust != "own" || evidence.State != "live" || evidence.Stub ||
		evidence.Body.Decision != 1 || evidence.Body.DecidedBy != 0 || evidence.Body.ToolName != "mail_send" {
		t.Fatalf("the requested-permission evidence lost its hook label or body: %+v", evidence)
	}
}
