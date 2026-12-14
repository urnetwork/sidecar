package evsservice

// Owner decision 821's sizes at evs: §11.8's log page bound against the statement bound, and what the identity key's
// double signature adds to a push's drive writes, priced by §11.13's rows against §19.9's figures.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log page's bytes holding statements, with its page number and every length at their widest.
func testLogPageByteCount(statements [][]byte) int {
	return proto.Size(&protocol.EvsLogPage{
		Page: math.MaxUint64, FirstChain: make([]byte, sha256.Size), LastChain: make([]byte, sha256.Size),
		Window: make([]byte, EvsLogPageVersionCount*sidecar.EvsWindowEntryByteCount), Statements: statements,
	})
}

// A page's statements, each statement.
func testLogPageStatements(statement []byte) [][]byte {
	statements := make([][]byte, EvsLogPageVersionCount)
	for i := range statements {
		statements[i] = statement
	}
	return statements
}

// TestLogPageHoldsSixtyFourStatementsAtTheirBound: §11.8's page bound takes 64 versions whose statements each take
// StatementMaxByteCount, with their window entries and the chains at both ends, so every page a writer builds fits;
// 64 statements at §11.6's 5 KiB would not, which is why the statement bound is 4,334 B and not 5 KiB. A page past
// the bound is refused before it parses, and evs's admission prices a page at the bound.
func TestLogPageHoldsSixtyFourStatementsAtTheirBound(t *testing.T) {
	format := sidecar.DefaultEvsFormatSettings()
	if full := testLogPageByteCount(testLogPageStatements(make([]byte, format.StatementMaxByteCount))); format.LogPageMaxByteCount < int64(full) {
		t.Errorf("64 statements of %d B make a page of %d B, past %d", format.StatementMaxByteCount, full, format.LogPageMaxByteCount)
	}
	if past := testLogPageByteCount(testLogPageStatements(make([]byte, 5*1024))); int64(past) <= format.LogPageMaxByteCount {
		t.Errorf("64 statements of 5 KiB make a page of %d B, within %d", past, format.LogPageMaxByteCount)
	}
	// past the bound the size refuses it; at the bound it is parsed, and zeros do not parse
	if _, err := ParseLogPage(testId("page repo"), testId("page ref"), 0, make([]byte, format.LogPageMaxByteCount+1)); !errors.Is(err, ErrEvsLogPageInvalid) || !strings.Contains(err.Error(), "past") {
		t.Errorf("a page one byte past its bound: %v", err)
	}
	if _, err := ParseLogPage(testId("page repo"), testId("page ref"), 0, make([]byte, format.LogPageMaxByteCount)); !errors.Is(err, ErrEvsLogPageInvalid) || !strings.Contains(err.Error(), "does not parse") {
		t.Errorf("zeros at the page's bound: %v", err)
	}
}

// A full GET .../log page with the widest version numbers exceeds the buffered reply limit. Only the
// streaming reader takes that many bytes on the wire. The catch-up limit stays at §11.9's 4 MiB.
func TestLogReplyAtItsBoundsFitsTheClient(t *testing.T) {
	format := sidecar.DefaultEvsFormatSettings()
	reply := &protocol.EvsLogReply{NextVersion: math.MaxUint64}
	for range DefaultEvsSettings().LogReplyStatementCount {
		reply.Statements = append(reply.Statements, &protocol.EvsReadStatement{Version: math.MaxUint64, Statement: make([]byte, format.StatementMaxByteCount)})
	}
	size := int64(proto.Size(reply))
	client := sidecar.DefaultEvsSettings()
	if len(reply.GetStatements()) != 1000 || size != 4351011 || size > client.LogReplyMaxByteCount {
		t.Errorf("a log answer of %d statements of %d B is %d B, stream limit %d", len(reply.Statements), format.StatementMaxByteCount, size, client.LogReplyMaxByteCount)
	}
	if client.ReplyMaxByteCount != 4*1024*1024 || client.CatchUpByteCount != 4*1024*1024 {
		t.Errorf("buffered reply limit %d, catch-up allowance %d", client.ReplyMaxByteCount, client.CatchUpByteCount)
	}
	t.Logf("a log answer of %d statements of %d B: %d B", len(reply.Statements), format.StatementMaxByteCount, size)
}

// What a drive writes a day per byte written a second: §19.9's DWPD on the PM9A3 set's 1.92 TB drives.
func testDwpd(pushesPerSecond float64, kibPerPush float64) float64 {
	return pushesPerSecond * kibPerPush * 1024 * 24 * 60 * 60 / 1.92e12
}

// TestDoubleSignatureWritesAgainstSection19s9: a push of k = 3 entry writes, its statement signed by the identity key's
// double signature as Sidecar.Sign signs it, grows by exactly 3,310 B, which §11.13's rows add to their record and to
// each of a log page's 64 statements (DefaultPriceRowSettings). What that adds a push, priced on 4 KiB and 1 KiB
// blocks at one record a batch and at five, is set against §11.13's ~43 KiB a push (~33 on 1 KiB blocks, ~35 at five
// records a batch) and §19.9's DWPD at year one's 200 pushes/s and year two's 2,000: year one stays under the next
// cluster's 0.5 DWPD trigger (owner decision 136) and owner decision 140's 0.8. The figures are logged for §19.9.
func TestDoubleSignatureWritesAgainstSection19s9(t *testing.T) {
	fixture := newCheckFixture(t)
	plan := fixture.plan()
	for i := range 3 {
		plan.Changes = append(plan.Changes, fixture.change(plan, checkTestPath("src", fmt.Sprintf("file-%d.go", i)), 0, 1))
	}
	built, err := sidecar.NewEvsStatementBuilder(checkTestSign(fixture.signingKey, fixture.signerId)).Build(plan)
	if err != nil {
		t.Fatal(err)
	}
	statement := built.Statement.Bytes
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(statement, signed); err != nil {
		t.Fatal(err)
	}
	format := sidecar.DefaultEvsFormatSettings()
	if len(signed.GetSignature()) != bridge.SigningSignatureSize || len(statement) <= 1024 || format.StatementMaxByteCount < len(statement) {
		t.Fatalf("a statement of %d B, its signature %d B", len(statement), len(signed.GetSignature()))
	}
	// the same statement under format 1's 64-byte signature
	single := proto.Clone(signed).(*bridge.Signed)
	single.Signature = make([]byte, ed25519.SignatureSize)
	singleBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(single)
	if err != nil {
		t.Fatal(err)
	}
	growth := int64(len(statement) - len(singleBytes))
	if growth != 3310 {
		t.Fatalf("the double signature grows a statement by %d B", growth)
	}
	rows := DefaultPriceRowSettings()
	if rows.PushRecordByteCount != 4*1024+growth || rows.LogPageByteCount != 16*1024+EvsLogPageVersionCount*growth {
		t.Errorf("the rows' record of %d B and page of %d B, not format 1's 4 KiB and 16 KiB grown by %d B a statement", rows.PushRecordByteCount, rows.LogPageByteCount, growth)
	}
	recordByteCount := sidecar.EvsBatchRecordHeaderByteCount + len(sidecar.EvsPushRecordBody(statement, built.Payload))
	pageByteCount := testLogPageByteCount(testLogPageStatements(statement))
	if format.LogPageMaxByteCount < int64(pageByteCount) {
		t.Errorf("a page of 64 such statements is %d B, past %d", pageByteCount, format.LogPageMaxByteCount)
	}
	t.Logf("a push of k = 3: its statement %d B (%d B under a 64-byte signature), its record %d B, a page of 64 such %d B", len(statement), len(singleBytes), recordByteCount, pageByteCount)

	create := func(table *PriceTable, byteCount int64) float64 {
		price, err := table.Price(WriteOperation{Kind: WriteOperationCreate, ObjectByteCount: byteCount, Count: 1})
		if err != nil {
			t.Fatal(err)
		}
		return float64(price) / 1024
	}
	// what the double signature adds a push, in KiB a drive: its share of a log page, and of its batch's create at
	// recordsPerBatch records a batch
	added := func(table *PriceTable, recordsPerBatch int64) float64 {
		page := (create(table, rows.LogPageByteCount) - create(table, rows.LogPageByteCount-EvsLogPageVersionCount*growth)) * rows.PushLogPageShare
		batch := create(table, recordsPerBatch*rows.PushRecordByteCount) - create(table, recordsPerBatch*(rows.PushRecordByteCount-growth))
		return page + batch/float64(recordsPerBatch)
	}
	fourKiB, oneKiB := DefaultPriceTable4KiB(), DefaultPriceTable1KiB()
	for _, figure := range []struct {
		name            string
		table           *PriceTable
		recordsPerBatch int64
		pushesPerSecond float64
		// §11.13's KiB a push a drive, §19.9's DWPD from it, and what the double signature may add at most
		kib      float64
		dwpd     float64
		addedKib float64
	}{
		{name: "year one, 4 KiB blocks", table: fourKiB, recordsPerBatch: 1, pushesPerSecond: 200, kib: 43, dwpd: 0.40, addedKib: 1},
		{name: "year one, 1 KiB blocks", table: oneKiB, recordsPerBatch: 1, pushesPerSecond: 200, kib: 33, dwpd: 0.31, addedKib: 1},
		{name: "year two at five records a batch, 4 KiB blocks", table: fourKiB, recordsPerBatch: 5, pushesPerSecond: 2000, kib: 35, dwpd: 3.3, addedKib: 2},
		{name: "year two near capacity, 4 KiB blocks", table: fourKiB, recordsPerBatch: 1, pushesPerSecond: 2000, kib: 43, dwpd: 4.0, addedKib: 1},
		{name: "year two near capacity, 1 KiB blocks", table: oneKiB, recordsPerBatch: 1, pushesPerSecond: 2000, kib: 33, dwpd: 3.0, addedKib: 1},
	} {
		if dwpd := testDwpd(figure.pushesPerSecond, figure.kib); math.Abs(dwpd-figure.dwpd) > figure.dwpd/20 {
			t.Fatalf("%s: %.1f KiB a push is %.3f DWPD, not §19.9's %.2f", figure.name, figure.kib, dwpd, figure.dwpd)
		}
		kib := added(figure.table, figure.recordsPerBatch)
		if kib < 0 || figure.addedKib < kib {
			t.Errorf("%s: the double signature adds %.2f KiB a push", figure.name, kib)
		}
		dwpd := testDwpd(figure.pushesPerSecond, figure.kib+kib)
		if figure.pushesPerSecond == 200 && 0.5 <= dwpd {
			t.Errorf("%s: %.3f DWPD, at the next cluster's 0.5 trigger", figure.name, dwpd)
		}
		t.Logf("%s: +%.2f KiB a push, %.1f to %.2f KiB; §19.9's %.2f DWPD, %.3f by this count, to %.3f", figure.name, kib, figure.kib, figure.kib+kib, figure.dwpd, testDwpd(figure.pushesPerSecond, figure.kib), dwpd)
	}
	// At twice year one the 4 KiB estimate exceeds both D-TEST-11 limits. The 1 KiB estimate fits.
	// These are projections. The PM9A3 run still has to measure drive bytes, IOPS and refused pushes.
	for _, estimate := range []struct {
		table *PriceTable
		base  float64
		fits  bool
	}{
		{table: fourKiB, base: 43, fits: false},
		{table: oneKiB, base: 33, fits: true},
	} {
		kib := estimate.base + added(estimate.table, 1)
		dwpd := testDwpd(400, kib)
		if (kib <= 43) != estimate.fits || (dwpd <= 0.8) != estimate.fits {
			t.Errorf("D-TEST-11 estimate for %d B blocks at 400 pushes/s is %.3f KiB per push and %.4f DWPD, expected each limit to fit = %t", estimate.table.BlockByteCount, kib, dwpd, estimate.fits)
		}
		t.Logf("D-TEST-11 estimate for %d B blocks at 400 pushes/s is %.3f KiB per push and %.4f DWPD", estimate.table.BlockByteCount, kib, dwpd)
	}
	// evs's admission prices a page at its bound (push_commit.go's cost): its share a push, against format 1's 70 KiB
	t.Logf("admission's page share a push on 4 KiB blocks: %.2f KiB at %d B, %.2f at 70 KiB", create(fourKiB, format.LogPageMaxByteCount)/EvsLogPageVersionCount, format.LogPageMaxByteCount, create(fourKiB, 70*1024)/EvsLogPageVersionCount)
}
