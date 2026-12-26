//go:build sidecar_e2e

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
	"google.golang.org/protobuf/proto"
)

// The named-vault path of F11/S11. Another consented device finds an active
// signed claim and opens it with the same MCP session's search hit.
func TestDaemonMcpSearchAgentsOpensAnotherDevicesVaultClaim(t *testing.T) {
	world, engines, devices := newDaemonSearchReaderWorld(t, 1, false)
	pair := devices[0]
	writer, reader := pair.writer, pair.reader
	writerId, readerId := writer.Identity().SidecarId, reader.Identity().SidecarId
	member := world.networks[0].Owner().MemberId

	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
	})
	if err != nil {
		t.Fatal(err)
	}
	writerPin := writer.ConfigFollower().Client().Pin()
	if _, err := reader.ConfigFollower().Client().WaitFor(world.ctx, writerPin.GetVersion()); err != nil {
		t.Fatal(err)
	}
	state := reader.ConfigFollower().VerifiedState()
	if state == nil {
		t.Fatal("the reader has no verified config state")
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	row := acl.Repo(vault)
	now := world.net.Clock().Now()
	rights := acl.EvsAccess(sidecar.AclSidecarSubject(readerId), vault, sidecar.AclTokenAudienceEvs, now).Rights
	if row.GetKind() != protocol.RepoKind_REPO_KIND_VAULT || !bytes.Equal(row.GetOwnerMemberId(), member.Bytes()) ||
		!acl.ConsentedFor(readerId, member) || !rights.Has(sidecar.AclEvsRead|sidecar.AclEvsWrite) {
		t.Fatal("the signed config did not give the second consented device member access to the vault")
	}
	readerRepo := testDaemonGkmRepoReader(t, world, writer, reader, vault).Repo(vault)

	runs, err := writer.Runs()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := writer.ResolveAgentId("survey-agent")
	if err != nil || agent == (sidecar.Id{}) {
		t.Fatalf("resolving the writer's agent identity: %v", err)
	}
	agentText := sidecar.EvsKeyId(agent)
	run := sidecar.NewId()
	if err := runs.Create(world.ctx, &sidecar.RunFile{RunId: run, Harness: "claude"}); err != nil {
		t.Fatal(err)
	}
	record, err := writer.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(world.ctx); err != nil {
		t.Fatal(err)
	}
	projection, err := writer.RecordProjection()
	if err != nil {
		t.Fatal(err)
	}
	const claimText = "Survey sandpiper nesting areas"
	targets := []string{"survey/"}
	expires := now.Add(5 * time.Minute).Truncate(time.Second)
	claim, err := projection.Append(world.ctx, &sidecar.RecordAppendArgs{
		Kind: sidecar.RecordKindClaim, RunId: &run, AgentId: &agent, Text: claimText, Targets: targets, ExpiresMillis: expires.UnixMilli(),
	})
	if err != nil || claim == nil || claim.Spooled || claim.EntryId == (sidecar.Id{}) || claim.LogId != vault {
		t.Fatalf("writer's signed claim: %+v, %v", claim, err)
	}
	if err := record.Flush(world.ctx); err != nil {
		t.Fatal(err)
	}

	// The second device acquires the verified record from its own EVS connection.
	replica, err := reader.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.Reader().Sync(world.ctx, vault); err != nil {
		t.Fatal(err)
	}
	held, ok := replica.Reader().Entry(vault, claim.EntryId)
	if !ok || held == nil || held.Header == nil || held.State != sidecar.RecordEntryLive ||
		held.BodyInvalid || held.Kind() != sidecar.RecordKindClaim || len(held.Copies) != 1 || len(held.SignedBytes) == 0 {
		t.Fatalf("the other device did not verify the signed claim: %+v", held)
	}
	header := held.Header.Header
	copy := held.Copies[0]
	if copy.StreamSidecarId != writerId || copy.Path == "" || copy.Version == 0 || !bytes.Equal(header.GetWriterSidecarId(), writerId.Bytes()) ||
		!bytes.Equal(header.GetRunId(), run.Bytes()) || !bytes.Equal(header.GetAgentId(), agent.Bytes()) || header.GetTainted() {
		t.Fatal("the verified claim lost the writer, agent, run or trust binding")
	}
	body := &protocol.CoordinationBody{}
	if err := proto.Unmarshal(held.Body, body); err != nil || body.GetText() != claimText ||
		!slices.Equal(body.GetTargets(), targets) || body.GetExpiresMillis() != expires.UnixMilli() || body.GetClaimState() != 1 {
		t.Fatalf("the signed claim body did not retain its text, targets and expiry: %v", err)
	}
	stream, err := readerRepo.RefIdOf(world.ctx, sidecar.RecordStreamRefName(writerId))
	if err != nil {
		t.Fatal(err)
	}

	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(pair.networkId, reader); err != nil {
			t.Fatal(err)
		}
		settings := mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
		server := mcp.NewMcpServer(mcp.DaemonOf(daemon), settings)
		mcp.NewDaemonMcpCatalog(server, nil).Install(server)
		if err := daemon.RegisterMode(sidecar.DaemonModeMcp, server.Serve); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	hello := cli.hello(sidecar.DaemonModeMcp)
	hello.Cwd = t.TempDir()
	client, err := sidecar.DialDaemon(world.ctx, daemon.socketPath, hello)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const version = "2025-11-25"
	var initialized struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := client.Call(world.ctx, "initialize", map[string]any{
		"protocolVersion": version, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "vault claim fixture", "version": "1"},
	}, false, &initialized); err != nil || initialized.ProtocolVersion != version {
		t.Fatalf("MCP initialization: %+v, %v", initialized, err)
	}
	if _, err := io.WriteString(client.Stream(), "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"); err != nil {
		t.Fatal(err)
	}

	wait := 0
	args := &sidecar.SearchAgentsToolArgs{Task: "sandpiper", Repos: []string{vault.String()}, WaitMs: &wait}
	var result sidecar.SearchAgentsToolResult
	callDaemonVaultClaimTool(t, world.ctx, client, "search_agents", args, &result)
	if len(result.Groups) != 1 || result.Trust != "own" || result.Tainted || result.Counts.Confirmed != 1 {
		t.Fatalf("the claim query did not return one trusted group: %+v", result)
	}
	group := result.Groups[0]
	wantGroup := pair.networkId.String() + "/" + writerId.String() + "/id:" + agentText
	if group.Key != wantGroup || group.Device != writerId.String() || group.Member != member.String() ||
		group.AgentId != agentText || !group.Active || group.Stub ||
		len(group.Claims) != 1 || group.Claims[0].ClaimId != copy.Path || group.Claims[0].Text != claimText || group.Claims[0].State != "active" ||
		group.Claims[0].Expires != expires.UTC().Format(time.RFC3339) || len(group.Top) != 1 {
		t.Fatalf("the group did not attribute the active claim to the other device's agent: %+v", group)
	}
	hit := group.Top[0]

	// search proves the claim's document id to the answer's secret check. search_agents has no such proof, so its hit
	// names exactly that document, or leaves the id out exactly where the check takes it for a secret (QD-2160).
	var found sidecar.SearchToolResult
	callDaemonVaultClaimTool(t, world.ctx, client, "search", &sidecar.SearchToolArgs{Query: "sandpiper", Repos: []string{vault.String()}, WaitMs: &wait}, &found)
	if len(found.Hits) != 1 || found.Hits[0].Kind != "claim" || found.Hits[0].RepoId != vault.String() || found.Hits[0].Ref != stream.String() ||
		found.Hits[0].Version != copy.Version || found.Hits[0].Doc.Type != "entry" || len(found.Hits[0].Doc.Key) != 32 {
		t.Fatalf("search did not name the signed claim's document: %+v", found)
	}
	wantDoc := found.Hits[0].Doc
	matcher, err := reader.SecretMatcher()
	if err != nil {
		t.Fatal(err)
	}
	if doc, err := json.Marshal(wantDoc); err != nil {
		t.Fatal(err)
	} else if matcher.Matches(doc) {
		wantDoc.Key = ""
	}
	if hit.Kind != "claim" || hit.Match != "confirmed" || hit.Stub || hit.Trust != "own" || hit.Doc != wantDoc ||
		hit.RepoId != vault.String() || hit.Network != pair.networkId.String() ||
		hit.Ref != stream.String() || hit.Version != copy.Version || (hit.Source != "content" && hit.Source != "index") ||
		hit.Open == nil || hit.HitId == "" || hit.Open.Tool != "record_query" || hit.Open.Arguments["hit"] != hit.HitId {
		t.Fatalf("the returned hit did not identify the signed claim copy, its document %+v: %+v", wantDoc, hit)
	}

	var opened struct {
		Stale bool `json:"stale"`
		Rows  []struct {
			EntryId string `json:"entry_id"`
			Writer  string `json:"writer"`
			AgentId string `json:"agent_id"`
			RunId   string `json:"run_id"`
			Kind    string `json:"kind"`
			State   string `json:"state"`
			Trust   string `json:"trust"`
			Stub    bool   `json:"stub"`
			Body    struct {
				Text    string   `json:"text"`
				Targets []string `json:"targets"`
			} `json:"body"`
		} `json:"rows"`
	}
	callDaemonVaultClaimTool(t, world.ctx, client, hit.Open.Tool, hit.Open.Arguments, &opened)
	if opened.Stale || len(opened.Rows) != 1 {
		t.Fatalf("opening the claim did not return exactly one current row: %+v", opened)
	}
	rowRead := opened.Rows[0]
	if rowRead.EntryId != sidecar.EvsKeyId(claim.EntryId) || rowRead.Writer != sidecar.EvsKeyId(writerId) ||
		rowRead.AgentId != agentText || rowRead.RunId != sidecar.EvsKeyId(run) || rowRead.Kind != "claim" || rowRead.State != "live" ||
		rowRead.Trust != "own" || rowRead.Stub ||
		rowRead.Body.Text != claimText || !slices.Equal(rowRead.Body.Targets, targets) {
		t.Fatalf("opening the hit did not return the original signed claim: %+v", rowRead)
	}
	args.Task = "irrelevant"
	var misses sidecar.SearchAgentsToolResult
	callDaemonVaultClaimTool(t, world.ctx, client, "search_agents", args, &misses)
	if !misses.Complete || len(misses.Groups) != 0 || misses.Counts.Confirmed != 0 {
		t.Fatalf("the unrelated query did not finish with zero matches: %+v", misses)
	}
	t.Logf("the reader found the other device's agent and active vault claim from %s and opened its signed entry in the same MCP session", hit.Source)
}

func callDaemonVaultClaimTool(t *testing.T, ctx context.Context, client *sidecar.DaemonClient, name string, args, result any) {
	t.Helper()
	var reply struct {
		IsError           bool `json:"isError"`
		StructuredContent struct {
			Data      json.RawMessage `json:"data"`
			Truncated bool            `json:"truncated"`
		} `json:"structuredContent"`
	}
	if err := client.Call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, false, &reply); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if reply.IsError || reply.StructuredContent.Truncated || len(reply.StructuredContent.Data) == 0 {
		t.Fatalf("%s did not return complete structured data: %+v", name, reply)
	}
	if err := json.Unmarshal(reply.StructuredContent.Data, result); err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
}
