//go:build sidecar_e2e && sidecar_testhooks

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
	"google.golang.org/protobuf/proto"
)

// RECORD.md §5.4 and DESIGN.md D-MCP-25. A reader with an ordinary vault
// lease ingests a signed erasure from the push path while a named search is
// suspended. This exercises the verified record cache and its search cursor.
func TestDaemonSearchCursorExpiresAfterPassiveVaultErase(t *testing.T) {
	settings := func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		return settings
	}
	world := newTestUrFollowWorldWithSettings(t, 1, settings)
	ctx := world.ctx
	net := world.net
	clock := net.Clock()
	push, err := net.HintWriter()
	if err != nil {
		t.Fatal(err)
	}
	host := net.Fakes().ServiceHost()
	host.Push = push
	net.AddEngines(host)
	engines := enginenet.NewEngines(t, net, testUrHostedEnginesSettings())
	network := world.networks[0]
	networkId, member := network.NetworkId(), network.Owner().MemberId
	engines.OpenNetwork(networkId)
	// The lease route reads these two limits from the network's quota policy.
	net.Fakes().Quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{
		Tier: "pro",
		Limits: map[string]int64{
			"evs_repos_per_client":     8,
			"evs_subscribers_per_repo": 8,
		},
	})
	if err := net.Fakes().Gates.Set(fmt.Sprintf(
		"sidecar:\n  evs: {enabled: true, networks: [%q]}\n  gkm: {enabled: true, networks: [%q]}\n",
		networkId.String(), networkId.String())); err != nil {
		t.Fatal(err)
	}

	// Both devices stand before the writer's vault is read, whose key the
	// reader gets with the first generation or by a late delivery.
	instance, err := net.StartInstance("passive-vault-reader", &sidecartest.TestInstanceArgs{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	reader, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	readerIdentity := reader.Identity()
	network.AdmitSidecar(network.Owner(), readerIdentity, member, 0)
	readerKeys, err := urDaemonGkmClient(reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.FollowConfig(&sidecar.SidecarConfigFollowerArgs{
		Heads: urDaemonConfigHeads(reader), Gkm: readerKeys, Settings: urConfigFollowerSettings(),
	}); err != nil {
		t.Fatal(err)
	}
	world.standing(reader, network)
	writer := world.host(network, nil)
	world.standing(writer, network)
	writerId := writer.Identity().SidecarId
	if readerIdentity.SidecarId == writerId || readerIdentity.ClientId == writer.Identity().ClientId {
		t.Fatal("the reader is not an independent enrolled device")
	}
	readerClients := testUrClientsOf(reader)
	if _, err := readerClients.groupClient(); err != nil {
		t.Fatal(err)
	}
	readerClients.stateLock.Lock()
	upkeep := readerClients.upkeep
	readerClients.stateLock.Unlock()
	if upkeep == nil {
		t.Fatal("the reader has no GKM key upkeep")
	}
	upkeep.Refresh()
	awaitPassiveVault(t, ctx, "the enrolled reader's uploaded ReaderKey", func(context.Context) (bool, error) {
		return len(upkeep.CurrentReaderKeySha256()) != 0, nil
	})

	vault := world.awaitVault(engines, writer)
	writerEvs, err := urDaemonEvsClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	writerRepo := writerEvs.Repo(vault)
	writerRefName := sidecar.RecordStreamRefName(writerId)
	record, err := writer.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	file := func(text string) *sidecar.RecordEntryRef {
		t.Helper()
		refs, err := record.Writer().Append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindNote, Source: sidecar.RecordSourceAgent, NoSession: true,
			Body: &protocol.CoordinationBody{Text: text},
		})
		if err != nil || len(refs) != 1 || refs[0] == nil || refs[0].Spooled ||
			refs[0].LogId != vault || refs[0].EntryId == (sidecar.Id{}) {
			t.Fatalf("filing the synthetic note: %v", err)
		}
		if err := record.Land(ctx, refs); err != nil {
			t.Fatal(err)
		}
		return refs[0]
	}
	const targetText, controlText = "Redshank survey by the marsh", "Redshank survey by the inlet"
	target := file(targetText)
	writerRef, err := writerRepo.RefIdOf(ctx, writerRefName)
	if err != nil || writerRef == (sidecar.Id{}) {
		t.Fatalf("deriving the writer's vault ref: %v", err)
	}

	world.standing(reader, network)
	state := reader.ConfigFollower().VerifiedState()
	if state == nil {
		t.Fatal("the reader has no verified config")
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	rights := acl.EvsAccess(sidecar.AclSidecarSubject(readerIdentity.SidecarId), vault, sidecar.AclTokenAudienceEvs, clock.Now()).Rights
	if !acl.ConsentedFor(readerIdentity.SidecarId, member) || !rights.Has(sidecar.AclEvsRead|sidecar.AclEvsWrite) {
		t.Fatal("the reader lacks signed consented vault access")
	}
	readerEvs := testDaemonGkmRepoReader(t, world, writer, reader, vault)
	t.Log("the independently enrolled reader has consent and opened the vault generation")
	// Record.Run registers its subscriptions at startup. Bind the already
	// verified config and vault key before attaching the stock component.
	replica, err := reader.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := replica.BindMemberReplica(reader.ConfigFollower().Client(), readerEvs); err != nil {
		t.Fatal(err)
	}

	clientId := connect.Id(readerIdentity.ClientId)
	resident, err := net.AddResident(clientId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resident.Close)
	// The normal resident coalesces on real time, while the application clock
	// remains fixed during the cut so expiry and timed resync cannot explain it.
	if _, err := resident.StartPublisher(nil, sidecar.RealClock{}); err != nil {
		t.Fatal(err)
	}
	resetCtx, cancelReset := context.WithTimeout(ctx, urTestTimeout)
	err = resident.AwaitAcked(resetCtx, 1)
	cancelReset()
	if err != nil {
		t.Fatalf("waiting for the resident's initial reset: %v", err)
	}
	changes := make(chan sidecar.EvsRepoChange, 16)
	remove := readerEvs.AddRepoChangeListener(&vault, func(change *sidecar.EvsRepoChange) {
		select {
		case changes <- *change:
		default:
		}
	})
	t.Cleanup(remove)
	removeRecord, err := reader.AddComponent(sidecar.NewRecordComponent(replica))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeRecord)

	awaitPassiveVault(t, ctx, "the Record component's live whole-vault lease", func(ctx context.Context) (bool, error) {
		leases, err := engines.EvsLeases(ctx, vault)
		held := false
		for _, lease := range leases {
			held = held || lease.SidecarId == readerIdentity.SidecarId && lease.ClientId == readerIdentity.ClientId &&
				lease.EveryRef && len(lease.Prefix) == 0 && clock.Now().Before(lease.ExpiresAt)
		}
		return held, err
	})
	read := replica.Reader()
	awaitLive := func(ref *sidecar.RecordEntryRef) {
		t.Helper()
		awaitPassiveVault(t, ctx, "a signed note in the reader's held cache", func(context.Context) (bool, error) {
			entry, ok := read.Entry(vault, ref.EntryId)
			_, complete := read.Streams(vault)
			return complete && ok && entry != nil && entry.State == sidecar.RecordEntryLive && len(entry.Body) != 0, nil
		})
	}
	live := func(ref *sidecar.RecordEntryRef, text string) *sidecar.RecordEntryCopy {
		t.Helper()
		entry, ok := read.Entry(vault, ref.EntryId)
		body := &protocol.CoordinationBody{}
		if !ok || entry == nil || entry.Header == nil || entry.Kind() != sidecar.RecordKindNote ||
			entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || entry.Header.Header.GetTainted() ||
			!bytes.Equal(entry.Header.Header.GetWriterSidecarId(), writerId.Bytes()) || len(entry.Salt) == 0 ||
			proto.Unmarshal(entry.Body, body) != nil || body.GetText() != text || entry.Leaf != ref.Leaf ||
			len(entry.Copies) != 1 || entry.Copies[0] == nil {
			t.Fatal("the independent reader did not hold the exact signed note and opened body")
		}
		copy := entry.Copies[0]
		if copy.StreamSidecarId != writerId || copy.Path == "" || copy.Version == 0 || copy.SlotId == (sidecar.Id{}) {
			t.Fatal("the held copy did not bind the writer's stream, version and body slot")
		}
		return copy
	}
	awaitChange := func(ref sidecar.Id, version uint64, pushId sidecar.Id) {
		t.Helper()
		wait, cancel := context.WithTimeout(ctx, urTestTimeout)
		defer cancel()
		for {
			select {
			case change := <-changes:
				if change.RefId != ref || change.Version != version {
					continue
				}
				if change.RepoId != vault || !change.WholeRef || change.Gap || change.SignerSidecarId != writerId ||
					change.PushId != pushId {
					t.Fatal("the subscriber did not verify the expected signed ref change")
				}
				return
			case <-wait.Done():
				t.Fatalf("waiting for verified ref %s version %d: %v", ref, version, wait.Err())
			}
		}
	}
	awaitLive(target)
	topic := sidecar.PushTopicEvs(vault)
	topicVersion := func() uint64 {
		t.Helper()
		versions, err := net.HintVersions(ctx, clientId)
		if err != nil {
			t.Fatal(err)
		}
		return versions[topic]
	}
	initialHint := topicVersion()
	hintInterval := engines.EvsHintPerRepoInterval()
	clock.Advance(hintInterval)
	control := file(controlText)
	awaitLive(control)
	targetCopy, controlCopy := live(target, targetText), live(control, controlText)
	if target.EntryId == control.EntryId || targetCopy.Path == controlCopy.Path ||
		(targetCopy.SlotId == controlCopy.SlotId && targetCopy.KeyIndex == controlCopy.KeyIndex) {
		t.Fatal("the two notes do not have independently held body keys")
	}
	history, err := writerRepo.History(ctx, &sidecar.EvsReadArgs{
		RefId: &writerRef, Path: controlCopy.Path, Version: controlCopy.Version, Fresh: true,
	})
	if err != nil || history == nil || len(history.Versions) != 1 || history.Versions[0] == nil ||
		history.Versions[0].Version != controlCopy.Version || history.Versions[0].CommitVersion == 0 ||
		history.Versions[0].SignerSidecarId != writerId || history.Versions[0].PushId == (sidecar.Id{}) {
		t.Fatalf("verifying the control note's committed push: %v", err)
	}
	awaitChange(writerRef, history.Versions[0].CommitVersion, history.Versions[0].PushId)
	// The topic is the whole vault's, and the writer pushes the vault's search index in commits of its own beside the
	// notes. Within the interval a hint of one waits for its end. All of them reach the reader here, so that from now
	// on nothing but the erasure can move the topic.
	if err := record.FlushIndex(ctx); err != nil {
		t.Fatalf("pushing the notes' index files: %v", err)
	}
	if _, err := engines.SettledEvsPushSequence(ctx, vault); err != nil {
		t.Fatal(err)
	}
	clock.Advance(hintInterval)
	awaitPassiveVault(t, ctx, "the hint of the vault's newest commit", func(ctx context.Context) (bool, error) {
		sequence, err := engines.SettledEvsPushSequence(ctx, vault)
		return err == nil && topicVersion() == sequence, err
	})
	controlHint := topicVersion()
	// which refs of the vault a commit moved since, for a failure to say
	heads := func() map[sidecar.Id]uint64 {
		t.Helper()
		listing, err := writerRepo.ListRefs(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		versions := map[sidecar.Id]uint64{}
		for _, head := range listing.Refs {
			refId, err := sidecar.IdFromBytes(head.GetRefId())
			if err != nil {
				t.Fatal(err)
			}
			versions[refId] = head.GetVersion()
		}
		return versions
	}
	controlHeads := heads()
	moved := func() string {
		t.Helper()
		indexRef, err := writerRepo.RefIdOf(ctx, []byte("ur/index"))
		if err != nil {
			t.Fatal(err)
		}
		names := map[sidecar.Id]string{
			writerRef: "the writer's log", sidecar.EvsErasureRefId(vault): "the erasures", indexRef: "the search index",
		}
		refs := []string{}
		for refId, version := range heads() {
			if version != controlHeads[refId] {
				name := names[refId]
				if name == "" {
					name = refId.String()
				}
				refs = append(refs, fmt.Sprintf("%s from %d to %d", name, controlHeads[refId], version))
			}
		}
		slices.Sort(refs)
		return strings.Join(refs, ", ")
	}
	if controlHint <= initialHint {
		t.Fatal("the ordinary control push did not advance the reader's actual hint topic")
	}
	t.Log("the enrolled reader ingested the ordinary control push through its live lease")
	clock.Advance(hintInterval)
	now := clock.Now()

	client := dialDaemonSearchReaders(t, world, []daemonSearchReaderDevices{{networkId: networkId, writer: writer, reader: reader}})
	defer client.Close()
	call := func(args sidecar.SearchToolArgs) (*sidecar.SearchToolResult, error) {
		result := &sidecar.SearchToolResult{}
		err := client.Call(ctx, sidecar.DaemonMethodSearch, &urSearchParams{Network: networkId.String(), SearchToolArgs: args}, false, result)
		return result, err
	}
	wait := 0
	request := sidecar.SearchToolArgs{
		Query: "redshank", Scope: "repo", Repos: []string{vault.String()}, Ref: string(writerRefName), Verify: "local", WaitMs: &wait,
	}
	documents := map[string]*sidecar.RecordEntryCopy{targetText: targetCopy, controlText: controlCopy}
	// a hit comes from the reader's own copy of the log until its background sync of the vault's index has ended, and
	// from that index after it: either way it is the signed note that the copy above names
	checkHit := func(hit *sidecar.SearchToolHit) string {
		t.Helper()
		if hit == nil {
			t.Fatal("the reader returned an empty hit")
		}
		title := hit.Fields["title"]
		copy := documents[title]
		if copy == nil || hit.Network != networkId.String() || hit.RepoId != vault.String() || hit.Ref != writerRef.String() ||
			hit.Version != copy.Version || hit.Doc.Type != "entry" || len(hit.Doc.Key) != 32 || hit.Kind != "note" ||
			hit.Fields["writer"] != writerId.String() || hit.Match != "confirmed" || hit.Trust != "own" || hit.Stub ||
			(hit.Source != "content" && hit.Source != "index") || hit.Open == nil || hit.Open.Tool != "record_query" ||
			hit.HitId == "" || hit.Open.Arguments["hit"] != hit.HitId {
			t.Fatal("search did not return the expected authenticated record hit")
		}
		return title
	}
	full, err := call(request)
	if err != nil || !full.Status.Complete || len(full.Hits) != 2 {
		t.Fatalf("the named search did not find both held notes: %v", err)
	}
	docKeys := map[string]string{}
	for _, hit := range full.Hits {
		docKeys[checkHit(hit)] = hit.Doc.Key
	}
	if len(docKeys) != 2 || docKeys[targetText] == docKeys[controlText] {
		t.Fatal("the search did not return two distinct document keys")
	}
	one := request
	one.Limit = 1
	firstPage := func() (string, string) {
		t.Helper()
		page, err := call(one)
		if err != nil || page.Status.Complete || page.Status.NextCursor == "" || len(page.Hits) != 1 {
			t.Fatalf("opening a cursor over both signed notes: %v", err)
		}
		title := checkHit(page.Hits[0])
		if page.Hits[0].Doc.Key != docKeys[title] {
			t.Fatal("the first page changed the signed document's identity")
		}
		return page.Status.NextCursor, title
	}
	open, first := firstPage()
	probe, probeFirst := firstPage()
	if open == probe || first != probeFirst {
		t.Fatal("the two cursors do not hold equivalent independent searches")
	}

	if topicVersion() != controlHint {
		t.Fatalf("the reader's topic advanced before the erasure began; moved: %s", moved())
	}

	eraseRef := sidecar.EvsErasureRefId(vault)
	barriers := net.Barriers()
	beforeHint := sidecartest.BarrierSite(enginenet.EvsPushStep8BeforeBarrier, sidecar.EvsKeyId(vault)+":"+sidecar.EvsKeyId(eraseRef))
	beforeRecord := sidecartest.BarrierSite("record.erase.after", sidecar.EvsKeyId(vault))
	for _, site := range []string{beforeHint, beforeRecord} {
		if err := barriers.Arm(site, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	eraseCtx, cancelErase := context.WithCancel(ctx)
	eraseDone := make(chan struct{})
	defer func() {
		cancelErase()
		select {
		case <-eraseDone:
			return
		default:
		}
		barriers.Close()
		select {
		case <-eraseDone:
		case <-time.After(urTestTimeout):
			t.Error("the erasure worker did not stop")
		}
	}()
	var eraseResult *sidecar.RecordEraseResult
	var eraseErr error
	go func() {
		defer close(eraseDone)
		eraseResult, eraseErr = record.Eraser().Erase(eraseCtx, &sidecar.RecordEraseArgs{
			LogId: vault, EntryIds: []sidecar.Id{target.EntryId}, Reason: sidecar.RecordErasureReasonPerson, Confirmed: true,
		})
	}()
	held, cancelHeld := context.WithTimeout(ctx, urTestTimeout)
	defer cancelHeld()
	for _, site := range []string{beforeHint, beforeRecord} {
		if err := barriers.AwaitHeld(held, site, ""); err != nil {
			t.Fatalf("waiting for the signed erasure before delivery: %v", err)
		}
	}

	// Read the committed erasure through the writer's EVS client. The reader
	// only exposes held entries and the continuation of an already-open scan.
	erasures, err := writerRepo.ReadErasures(ctx, 0)
	if err != nil || len(erasures) != 1 || erasures[0] == nil {
		t.Fatalf("reading the sole durable erasure before hint delivery: %v", err)
	}
	erase := erasures[0]
	// it destroys the note's key, and the erasure goes on into the vault's search index before an ERASE ends it
	if erase.Version == 0 || erase.PushId == (sidecar.Id{}) || erase.ErasureId == (sidecar.Id{}) ||
		erase.EraserSidecarId != writerId || erase.Completion || len(erase.Keys) != 1 ||
		erase.Keys[0] == nil || erase.Keys[0].SlotId != targetCopy.SlotId || uint32(erase.Keys[0].KeyIndex) != targetCopy.KeyIndex {
		t.Fatal("the sole signed erasure did not destroy only the requested note's key")
	}
	if erase.Complete {
		// the search index's part of it is still to come (DESIGN-DETAILS 15.2.10)
		t.Fatal("the erasure says complete before the index was cut")
	}
	live(target, targetText)
	live(control, controlText)
	if topicVersion() != controlHint {
		t.Fatalf("the reader's topic advanced before the erasure's hint was released; moved: %s", moved())
	}
	// The cursor's one-hit internal page fills before it can report EOF. The
	// normal wait lets this continuation collect the terminal empty page too.
	stillOpen, err := call(sidecar.SearchToolArgs{Cursor: probe})
	if err != nil || !stillOpen.Status.Complete || len(stillOpen.Hits) != 1 {
		t.Fatalf("control cursor before delivery returned complete=%t with %d hits: %v", stillOpen.Status.Complete, len(stillOpen.Hits), err)
	}
	title := checkHit(stillOpen.Hits[0])
	if title == probeFirst || stillOpen.Hits[0].Doc.Key != docKeys[title] {
		t.Fatal("the control cursor did not retain the other original hit")
	}
	t.Log("the target erasure committed while both the cached body and control cursor remained live")
	if err := barriers.Release(beforeHint); err != nil {
		t.Fatal(err)
	}

	// The writer remains held before its later record publication. Observe
	// the verified commit and cached removal without a fresh reader query.
	awaitChange(eraseRef, erase.Version, erase.PushId)
	if topicVersion() <= controlHint {
		t.Fatal("the signed erasure did not advance the reader's actual hint topic")
	}
	awaitPassiveVault(t, ctx, "passive erasure in the record cache", func(context.Context) (bool, error) {
		entry, ok := read.Entry(vault, target.EntryId)
		_, complete := read.Streams(vault)
		return complete && ok && entry != nil && entry.State == sidecar.RecordEntryErased, nil
	})
	erased, _ := read.Entry(vault, target.EntryId)
	if erased.Leaf != target.Leaf || erased.Header == nil || len(erased.SignedBytes) == 0 ||
		len(erased.Body) != 0 || len(erased.Salt) != 0 || len(erased.Sealed) != 0 || !read.Erased(vault, target.EntryId) {
		t.Fatal("the reader did not keep the signed header and discard the erased body material")
	}
	live(control, controlText)
	if !clock.Now().Equal(now) {
		t.Fatal("application time changed during the passive update")
	}
	stale, err := call(sidecar.SearchToolArgs{Cursor: open, WaitMs: &wait})
	var rpcErr *sidecar.DaemonRpcError
	if !errors.As(err, &rpcErr) || rpcErr.Code != sidecar.DaemonRpcFailed ||
		rpcErr.Message != sidecar.ErrSearchCursorExpired.Error() || len(stale.Hits) != 0 {
		t.Fatalf("continuing the cursor after passive erasure: %v", err)
	}
	fresh, err := call(request)
	if err != nil || !fresh.Status.Complete || len(fresh.Hits) != 1 ||
		checkHit(fresh.Hits[0]) != controlText || fresh.Hits[0].Doc.Key != docKeys[controlText] {
		t.Fatalf("a new search did not retain exactly the unaffected note: %v", err)
	}

	if err := barriers.Release(beforeRecord); err != nil {
		t.Fatal(err)
	}
	select {
	case <-eraseDone:
	case <-ctx.Done():
		t.Fatalf("waiting for the writer's finished erasure: %v", ctx.Err())
	}
	if eraseErr != nil || eraseResult == nil || eraseResult.LogId != vault || eraseResult.ErasureId != erase.ErasureId ||
		!slices.Equal(eraseResult.Erased, []sidecar.Id{target.EntryId}) || len(eraseResult.Missing) != 0 {
		t.Fatalf("the writer did not finish the same erasure: %+v, %v", eraseResult, eraseErr)
	}
	if index := eraseResult.Index; index == nil || index.DocumentCount != 1 || !index.Fenced || !index.Completed || index.Unproven || index.Waiting {
		t.Fatalf("the erasure did not end in the search index: %+v", index)
	}
	erasures, err = writerRepo.ReadErasures(ctx, 0)
	if err != nil || len(erasures) < 2 {
		t.Fatalf("reading the finished erasure's %d parts: %v", len(erasures), err)
	}
	if last := erasures[len(erasures)-1]; last.ErasureId != erase.ErasureId || !last.Complete {
		t.Fatalf("the erasure's last part does not say complete: %+v", last)
	}
	t.Log("verified the passive signed ERASE, old cursor expiry, and the surviving signed note")
}

// Checks until what holds, and fails the test at urTestTimeout if it never does. No timer paces the loop: each pass
// reads the in-process state again and yields before the next, as awaitLinuxMdnsPacketsFor's passes do, so the state
// ends the wait as soon as it holds, and the context's deadline fails a run that never gets there.
func awaitPassiveVault(t *testing.T, parent context.Context, what string, check func(context.Context) (bool, error)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, urTestTimeout)
	defer cancel()
	for {
		ok, err := check(ctx)
		if err != nil {
			t.Fatalf("checking %s: %v", what, err)
		}
		if ok {
			return
		}
		if err := ctx.Err(); err != nil {
			t.Fatalf("waiting for %s: %v", what, err)
		}
		runtime.Gosched()
	}
}
