// A part's way through the engine (proof_stream.go; owner decision 1214): what can refuse it runs before its proof is
// read or checked, its octets are charged to its network's day first and to no mail allowance, a part the edge can't
// take or check now holds the mail and is no cut, a sender that leaves ends its check, and a hundred sends side by
// side keep the edge's limits (EDGE-1).

package smtpedgeservice_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/smtpedgeservice"
)

// Holds past the handshake, MAIL the fifth record, as the connection tests' honest send is.
func testProofScript() *sidecartest.FakeSmtpProofScript {
	return &sidecartest.FakeSmtpProofScript{HoldAfterClientRecords: 3, MailForwardedAtClientRecord: 5}
}

// The parts of kind method the world's one session took, by index.
func (self *edgeWorld) partCalls(method string) []uint32 {
	self.t.Helper()
	sessions := self.verifier.Sessions()
	if len(sessions) != 1 {
		self.t.Fatalf("%d sessions", len(sessions))
	}
	indexes := []uint32{}
	for _, call := range sessions[0].Calls() {
		if call.Method == method {
			indexes = append(indexes, call.Part.Index)
		}
	}
	return indexes
}

// The one send's record in the log ended as result, and no halt stands.
func (self *edgeWorld) expectEnded(result string) {
	self.t.Helper()
	sends := self.loggedSends()
	if len(sends) != 1 || sends[0].Result != result {
		self.t.Fatalf("sends %+v, want one that %s", sends, result)
	}
	if halts := self.store.Halts(); len(halts) != 0 {
		self.t.Fatalf("halts %+v", halts)
	}
}

func (self *edgeWorld) partsAnswered(why string) float64 {
	return self.host.Metrics.Value("urnetwork_smtpedge_proof_parts_total", why)
}

// A proof of megabytes reaches its check whole; its octets count toward the network's proof day and toward neither the
// send's octets nor smtp_bytes_per_day.
func TestProofOctetsCountTowardTheProofDayAlone(t *testing.T) {
	const proofByteCount = 3*1024*1024 + 17
	w := newEdgeWorld(t, nil)
	script := testProofScript()
	var checkedByteCount atomic.Int64
	script.Check = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		if !bytes.Equal(part.Proof, bytes.Repeat([]byte{0x5a}, proofByteCount)) {
			return errors.New("not the prover's proof")
		}
		checkedByteCount.Add(int64(len(part.Proof)))
		return nil
	}
	w.verifier.SetScript(script)
	proverSettings := sidecartest.DefaultFakeSmtpProverSettings()
	proverSettings.ProofByteCount = proofByteCount
	prover := sidecartest.NewFakeSmtpProver(proverSettings)
	splice := w.splice(prover, testSpliceMessage("x"), nil)
	if splice.err != nil || !splice.proofResult.Accepted {
		t.Fatalf("%+v, %v", splice.proofResult, splice.err)
	}
	partCount := int64(len(prover.Sends()[0].Parts))
	if partCount == 0 || checkedByteCount.Load() != partCount*proofByteCount {
		t.Fatalf("%d parts, %d octets checked", partCount, checkedByteCount.Load())
	}
	if charged := w.quotaField("v:"); charged != strconv.FormatInt(partCount*proofByteCount, 10) {
		t.Fatalf("%q proof octets charged for %d parts", charged, partCount)
	}
	sends := w.loggedSends()
	if len(sends) != 1 || proofByteCount <= sends[0].ByteCount || w.quotaField("b:") != strconv.FormatUint(sends[0].ByteCount, 10) {
		t.Fatalf("sends %+v, %q octets of the day", sends, w.quotaField("b:"))
	}
	if held, running, waiting := w.service.ProofLoadForTest(); held != 0 || running != 0 || waiting != 0 {
		t.Fatalf("%d octets, %d checks and %d waits are left", held, running, waiting)
	}
	if ok := w.partsAnswered("ok"); ok != float64(partCount) {
		t.Fatalf("%v parts answered ok", ok)
	}
}

// What a head shows to be wrong is refused with no octet of its proof read: nothing is charged and nothing checked.
func TestPartIsRefusedBeforeItCosts(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(part *sidecar.SmtpProofPart)
		script func(script *sidecartest.FakeSmtpProofScript)
		why    string
		// the proof day's octets after it: part 1's alone, or part 2's too
		charged int
	}{
		{name: "a head past its bound", change: func(part *sidecar.SmtpProofPart) { part.Carry = make([]byte, 70*1024) }, why: "malformed", charged: 1},
		{name: "a part out of order", script: func(script *sidecartest.FakeSmtpProofScript) {
			script.RefuseOpen = map[uint32]error{2: errors.New("out of order")}
		}, why: "refused", charged: 1},
		{name: "a proof past the edge's bound", change: func(part *sidecar.SmtpProofPart) {
			part.Proof = make([]byte, 40*1024)
		}, why: "too_large", charged: 1},
		{name: "a part without a proof", change: func(part *sidecar.SmtpProofPart) { part.Proof = nil }, why: "malformed", charged: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newEdgeWorld(t, func(world *edgeWorld) { world.settings.ProofPartMaxByteCount = 32 * 1024 })
			script := testProofScript()
			if c.script != nil {
				c.script(script)
			}
			w.verifier.SetScript(script)
			splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), &testProofChannel{change: func(part *sidecar.SmtpProofPart) {
				if c.change != nil && part.Index == 2 {
					c.change(part)
				}
			}})
			if !errors.Is(splice.err, sidecar.ErrSmtpProofRefused) {
				t.Fatalf("the part answered %v", splice.err)
			}
			if checked := w.partCalls("VerifyPart"); !slices.Equal(checked, []uint32{1}) {
				t.Fatalf("parts %v were checked", checked)
			}
			if charged := w.quotaField("v:"); charged != strconv.Itoa(c.charged*sidecartest.FakeSmtpProofByteCount) {
				t.Fatalf("%q proof octets charged", charged)
			}
			if w.partsAnswered(c.why) != 1 || w.quotaField("c:") != "" {
				t.Fatalf("%v parts %s, %q connections charged", w.partsAnswered(c.why), c.why, w.quotaField("c:"))
			}
			w.expectEnded("ended")
		})
	}
}

// Records no sender has a reason to send end the connection: another send's part or SHTS, an answer, a version of its
// own, and a second part before the first one's answer.
func TestProofRecordsOutsideTheProtocolEndTheConnection(t *testing.T) {
	encode := func(recordType uint8, payload []byte) []byte {
		record, err := sidecar.EncodeSmtpProofRecord(recordType, payload)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	otherSend, err := sidecar.EncodeSmtpProofPartHead(make([]byte, smtpedgeservice.SmtpSendIdByteCount), &sidecar.SmtpProofPart{Index: 1})
	if err != nil {
		t.Fatal(err)
	}
	for name, record := range map[string][]byte{
		"another send's part": encode(sidecar.SmtpProofRecordPart, otherSend),
		"another send's SHTS": encode(sidecar.SmtpProofRecordHandshake, append([]byte{0x0a, 12}, make([]byte, 12)...)),
		"an answer":           encode(sidecar.SmtpProofRecordPartResult, nil),
		"a TLS version":       {sidecar.SmtpProofRecordPart, 3, 3, 0, 1, 0},
	} {
		w := newEdgeWorld(t, nil)
		w.verifier.SetScript(testProofScript())
		channel := &testProofChannel{}
		channel.before = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
			if _, err := channel.conn.Write(record); err != nil {
				return err
			}
			// the edge ends the stream, so nothing more is read from it
			_, err := io.Copy(io.Discard, channel.stream)
			return errors.Join(errors.New("the stream ended"), err)
		}
		if splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), channel); splice.err == nil {
			t.Fatalf("%s: the send went on", name)
		}
		if opened := w.partCalls("OpenPart"); len(opened) != 0 {
			t.Fatalf("%s: parts %v reached the session", name, opened)
		}
		w.expectEnded("ended")
	}

	// a second part while the first is checked
	w := newEdgeWorld(t, nil)
	script := testProofScript()
	checking := make(chan struct{})
	var once sync.Once
	script.Check = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		once.Do(func() { close(checking) })
		<-ctx.Done()
		return ctx.Err()
	}
	w.verifier.SetScript(script)
	channel := &testProofChannel{}
	channel.before = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		go func() {
			<-checking
			channel.conn.Write(encode(sidecar.SmtpProofRecordPart, []byte{0}))
		}()
		return nil
	}
	if splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), channel); splice.err == nil {
		t.Fatal("the send went on past a second part")
	}
	w.expectEnded("ended")
}

// A day whose proof octets are spent answers QUOTA with the time until it ends, before the proof is read; nothing of
// that part is charged, no unit goes and nothing is a cut.
func TestProofDaySpentHoldsTheMail(t *testing.T) {
	w := newEdgeWorld(t, func(world *edgeWorld) {
		// Pro's 200 connections at an octet each: a day of 200 octets, which one part of 164 leaves no room in
		world.settings.ProofConnectionByteCount = 1
	})
	w.verifier.SetScript(testProofScript())
	splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), nil)
	var hold *sidecar.SmtpProofHold
	if !errors.As(splice.err, &hold) || !hold.Quota || hold.PartIndex != 2 || hold.RetryAfter <= 0 || 24*time.Hour < hold.RetryAfter {
		t.Fatalf("the part answered %v", splice.err)
	}
	if checked := w.partCalls("VerifyPart"); !slices.Equal(checked, []uint32{1}) {
		t.Fatalf("parts %v were checked", checked)
	}
	if w.quotaField("v:") != strconv.Itoa(sidecartest.FakeSmtpProofByteCount) || w.quotaField("c:") != "" {
		t.Fatalf("%q proof octets and %q connections charged", w.quotaField("v:"), w.quotaField("c:"))
	}
	w.expectEnded("ended")
}

// With Redis not answering, the proof day counts in this process's memory under the same limit.
func TestProofDayHoldsWithoutRedis(t *testing.T) {
	w := newQuotaWorld(t)
	reservation := w.reserve(w.request(communityLimits(), 1), protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK, "").Reservation
	if _, err := w.faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: "{smq_", Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
		t.Fatal(err)
	}
	day := 5 * int64(w.settings.ProofConnectionByteCount)
	for _, step := range []struct {
		byteCount int64
		charged   bool
	}{{day - 10, true}, {11, false}, {10, true}, {1, false}} {
		charged, retryAfter := w.quota.ChargeProof(w.ctx, reservation, step.byteCount)
		if charged != step.charged || !charged && (retryAfter <= 0 || 24*time.Hour < retryAfter) {
			t.Fatalf("%d octets: %v, again in %v", step.byteCount, charged, retryAfter)
		}
	}
}

// A connection that outlives its day charges its proofs without starting over what the network's new day has counted.
func TestProofOfTheDayBeforeKeepsTheDaysCount(t *testing.T) {
	w := newQuotaWorld(t)
	before := w.reserve(w.request(communityLimits(), 1), protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK, "").Reservation
	if _, err := w.faults.Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: "{smq_", Result: sidecartest.FailBeforeApply, Repeat: -1}); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(w.untilTomorrow())
	for range 5 {
		w.send(communityLimits())
	}
	if charged, _ := w.quota.ChargeProof(w.ctx, before, 1000); !charged {
		t.Fatal("the day had room for the proof")
	}
	w.reserve(w.request(communityLimits(), 1), protocol.SmtpPreambleCode_SMTP_PREAMBLE_QUOTA, "fail_open_day")
}

// A check that could not run says nothing of the proof: the mail is held, and two in a day halt nobody.
func TestPartNotCheckedIsNoCut(t *testing.T) {
	w := newEdgeWorld(t, nil)
	script := testProofScript()
	script.Check = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		return errors.Join(sidecar.ErrSmtpPartUnchecked, errors.New("the process was ended"))
	}
	w.verifier.SetScript(script)
	for range 2 {
		splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), nil)
		var hold *sidecar.SmtpProofHold
		if !errors.As(splice.err, &hold) || hold.Quota || hold.RetryAfter != w.settings.ProofRetryTimeout {
			t.Fatalf("the part answered %v", splice.err)
		}
	}
	sends := w.loggedSends()
	if len(sends) != 2 || sends[0].Result != "ended" || sends[1].Result != "ended" || len(w.store.Halts()) != 0 || w.partsAnswered("unchecked") != 2 {
		t.Fatalf("sends %+v, halts %+v", sends, w.store.Halts())
	}
}

// A part that stops coming ends its connection once its time is up, on the fake clock, with an answer that holds the
// mail: its memory goes back and nothing was checked.
func TestSlowPartEndsAtItsLimit(t *testing.T) {
	const proofByteCount = 640 * 1024
	w := newEdgeWorld(t, func(world *edgeWorld) {
		world.settings.ProofPartTimeout = 31 * time.Second
		world.settings.ProofPartByteRate = 64 * 1024
		world.settings.QuotaMemberTimeout = 2 * time.Hour
		world.settings.QuotaMemberRenewInterval = time.Hour
	})
	script := testProofScript()
	w.verifier.SetScript(script)
	// 640 KiB at 64 KiB a second, on top of the grace
	deadline := w.clock.Now().Add(41 * time.Second)
	advanced := make(chan struct{})
	go func() {
		defer close(advanced)
		for {
			pending, added := w.clock.WatchTimers()
			if slices.ContainsFunc(pending, func(at time.Time) bool { return at.Equal(deadline) }) {
				break
			}
			select {
			case <-added:
			case <-w.ctx.Done():
				return
			}
		}
		if held, _, _ := w.service.ProofLoadForTest(); held != proofByteCount {
			t.Errorf("%d octets held while the part comes", held)
		}
		w.clock.Advance(41 * time.Second)
	}()
	settings := sidecartest.DefaultFakeSmtpProverSettings()
	settings.ProofByteCount = proofByteCount
	splice := w.splice(sidecartest.NewFakeSmtpProver(settings), testSpliceMessage("x"), &testProofChannel{partRecordByteCount: proofByteCount / 2})
	<-advanced
	var hold *sidecar.SmtpProofHold
	if !errors.As(splice.err, &hold) || hold.Quota || hold.PartIndex != 1 {
		t.Fatalf("the part answered %v", splice.err)
	}
	if held, _, _ := w.service.ProofLoadForTest(); held != 0 || len(w.partCalls("VerifyPart")) != 0 || w.partsAnswered("slow") != 1 {
		t.Fatalf("%d octets held, parts %v checked", held, w.partCalls("VerifyPart"))
	}
	w.expectEnded("ended")
}

// A sender that leaves while its part is checked ends the check, and the turn and the memory go back.
func TestSenderLeavingEndsItsCheck(t *testing.T) {
	w := newEdgeWorld(t, nil)
	script := testProofScript()
	channel := &testProofChannel{}
	checkEnded := make(chan error, 1)
	script.Check = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		// half a record, then the stream's end: a break, as an app killed in the background leaves
		channel.conn.Write([]byte{23, 3, 3, 4})
		channel.conn.Close()
		<-ctx.Done()
		checkEnded <- ctx.Err()
		return ctx.Err()
	}
	w.verifier.SetScript(script)
	if splice := w.splice(sidecartest.NewFakeSmtpProver(nil), testSpliceMessage("x"), channel); splice.err == nil {
		t.Fatal("a send that left was sent")
	}
	if err := <-checkEnded; !errors.Is(err, context.Canceled) {
		t.Fatalf("the check ended with %v", err)
	}
	if held, running, waiting := w.service.ProofLoadForTest(); held != 0 || running != 0 || waiting != 0 {
		t.Fatalf("%d octets, %d checks and %d waits are left", held, running, waiting)
	}
	w.expectEnded("ended")
}

// EDGE-1: a hundred sends side by side, from ten networks, with parts of 200 KB and an edge that checks four parts at
// once, two of one network, and holds sixteen proofs. Every mail arrives once; the edge never runs or holds more than
// its settings allow, and no network's sends wait behind another's.
func TestHundredSendsSideBySideKeepTheLimits(t *testing.T) {
	const networkCount, sendCount, proofByteCount = 10, 10, 200 * 1024
	w := newEdgeWorld(t, func(world *edgeWorld) {
		world.settings.ProofVerifyCount = 4
		world.settings.ProofVerifyNetworkCount = 2
		world.settings.ProofMemoryMaxByteCount = 16 * proofByteCount
		world.settings.ProofPartMaxByteCount = proofByteCount
	})
	var stateLock sync.Mutex
	runningCount, runningPeak, heldPeak := 0, 0, int64(0)
	script := testProofScript()
	script.Check = func(ctx context.Context, part *sidecar.SmtpProofPart) error {
		held, _, _ := w.service.ProofLoadForTest()
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			runningCount += 1
			runningPeak = max(runningPeak, runningCount)
			heldPeak = max(heldPeak, held)
		}()
		// long enough for others to start beside it, were the limit not kept
		time.Sleep(2 * time.Millisecond)
		stateLock.Lock()
		defer stateLock.Unlock()
		runningCount -= 1
		return nil
	}
	w.verifier.SetScript(script)
	type sender struct {
		networkId sidecar.Id
		clientId  sidecar.Id
		sidecarId sidecar.Id
	}
	senders := []*sender{}
	for range networkCount {
		one := &sender{networkId: sidecar.NewId(), clientId: sidecar.NewId(), sidecarId: sidecar.NewId()}
		limits := proLimits()
		limits.Limits[smtpedgeservice.SmtpLimitConcurrentConnections] = sendCount
		limits.Limits[smtpedgeservice.SmtpLimitDestinationConcurrency] = -1
		w.host.Abuse.Set(connect.Id(one.networkId), sidecar.AbuseStandingStandard, true)
		w.gate.SetFacts(one.networkId, &smtpedgeservice.SmtpGateFacts{
			MailEnableTime: w.clock.Now().Add(-48 * time.Hour),
			Label:          testLabel,
			ReportToken:    testReportToken,
			Limits:         limits,
		})
		w.gate.SetMailSend(one.networkId, one.sidecarId, true)
		w.host.Quota.SetLimits(connect.Id(one.networkId), haltLimits("pro"))
		w.host.Gates.AddServiceNetworks(sidecar.ServiceGateSmtpedge, connect.Id(one.networkId))
		w.host.Quota.SetBalance(connect.Id(one.networkId), 1024*1024*1024)
		senders = append(senders, one)
	}
	splices := make([]*testSplice, networkCount*sendCount)
	var sending sync.WaitGroup
	for i := range splices {
		sending.Add(1)
		go func() {
			defer sending.Done()
			settings := sidecartest.DefaultFakeSmtpProverSettings()
			settings.ProofByteCount = proofByteCount
			one := senders[i%networkCount]
			splices[i] = w.spliceFrom(one.networkId, one.clientId, one.sidecarId, sidecartest.NewFakeSmtpProver(settings), testSpliceMessage("mail-"+strconv.Itoa(i)+"-end"), nil)
		}()
	}
	sending.Wait()
	w.world.Wait()
	for i, splice := range splices {
		if splice.err != nil || splice.proofResult == nil || !splice.proofResult.Accepted {
			t.Fatalf("send %d: preamble %v, %+v, %v", i, splice.result, splice.proofResult, splice.err)
		}
	}
	transactions := w.mx.Transactions()
	for i := range splices {
		count := 0
		for _, transaction := range transactions {
			if bytes.Contains(transaction.Message, []byte("mail-"+strconv.Itoa(i)+"-end")) {
				count += 1
			}
		}
		if count != 1 {
			t.Fatalf("mail %d arrived %d times", i, count)
		}
	}
	if len(transactions) != len(splices) {
		t.Fatalf("%d mails arrived", len(transactions))
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if w.settings.ProofVerifyCount < runningPeak || int64(w.settings.ProofMemoryMaxByteCount) < heldPeak {
		t.Fatalf("%d checks ran and %d octets were held at once", runningPeak, heldPeak)
	}
	t.Logf("%d checks ran and %d octets were held at once at most", runningPeak, heldPeak)
	if held, running, waiting := w.service.ProofLoadForTest(); held != 0 || running != 0 || waiting != 0 {
		t.Fatalf("%d octets, %d checks and %d waits are left", held, running, waiting)
	}
}
