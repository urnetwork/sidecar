// Measure on a fake clock: the proving backend moves the clock by what each suite's part costs, so
// the limits it sets are exact and nothing waits on real time.

package smtpproof

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A clock that only moves when told.
type testClock struct {
	stateLock sync.Mutex
	now       time.Time
}

func (self *testClock) read() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testClock) advance(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(by)
}

// Proves nothing, and moves the clock by what a part of each suite costs. A suite with no cost ends in an error.
type testClockedBackend struct {
	clock *testClock
	costs map[uint16]time.Duration
	// When set, the error a statement's proof ends in, as a host short of memory would see.
	refuse func(statement *partStatement) error
	// The statements it was asked to prove.
	statements []*partStatement
}

func (self *testClockedBackend) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	cost, ok := self.costs[statement.session.suite]
	if !ok {
		return nil, errors.New("no cost given for the suite")
	}
	self.statements = append(self.statements, statement)
	if self.refuse != nil {
		if err := self.refuse(statement); err != nil {
			return nil, err
		}
	}
	self.clock.advance(cost)
	return []byte("measured"), nil
}

// A prover over a clocked backend, which offers the suites costs names, or the default ones when it names none.
func testMeasuringProver(costs map[uint16]time.Duration) (*Prover, *testClockedBackend) {
	clock := &testClock{now: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)}
	backend := &testClockedBackend{clock: clock, costs: costs}
	settings := DefaultProverSettings()
	if 0 < len(costs) {
		settings.SuiteOrder = slices.DeleteFunc(settings.SuiteOrder, func(suite uint16) bool {
			_, ok := costs[suite]
			return !ok
		})
	}
	return &Prover{settings: settings, backend: backend, clock: clock.read}, backend
}

func TestMeasurePartsSatisfyTheRelationAndTheEdgesLimits(t *testing.T) {
	// a measuring part is a real body part of the size the planner cuts DATA at, so its cost is a send's unit: its
	// canonical statement names a send, and the edge would take a proof of it
	proof := DefaultProofSettings()
	contentBytes := partBodyRecordBytes(DefaultProverSettings())
	for _, suite := range []uint16{tlsSuiteAes128GcmSha256, tlsSuiteChacha20Poly1305Sha256} {
		statement, witness, err := newMeasureBodyPart(proof, suite, contentBytes)
		if err != nil {
			t.Fatal(err)
		}
		if failures := relationCheckPart(statement, witness); len(failures) != 0 {
			t.Errorf("suite %#x: %v", suite, failures)
		}
		encoded, err := encodePartStatement(statement)
		if err != nil {
			t.Fatalf("suite %#x: no canonical statement: %v", suite, err)
		}
		witnessBits, _, _, err := partCost(context.Background(), DefaultPartVerifySettings(), encoded)
		if err != nil {
			t.Errorf("suite %#x: the edge would take no proof of it: %v", suite, err)
		}
		if bound := partBitBound(statement); bound < witnessBits || partWitnessBitMaxCount < bound {
			t.Errorf("suite %#x: %d witness bits, the planner's bound %d, the part limit %d", suite, witnessBits, bound, partWitnessBitMaxCount)
		}
		if len(statement.keyCommitment) != hashCommitmentBytes || len(statement.carryIn) != hashCommitmentBytes || len(statement.carryOut) != hashCommitmentBytes {
			t.Errorf("suite %#x: commitments of %d, %d and %d octets, want %d", suite, len(statement.keyCommitment), len(statement.carryIn), len(statement.carryOut), hashCommitmentBytes)
		}
	}
}

func TestMeasureHoldsDataToTheDevicesCeiling(t *testing.T) {
	// whatever the host measured, a DATA mail is held to the most its kind of device may prove (decision
	// 1215): 100 KiB by default; 0 or less is no DATA at all
	if ceiling := DefaultProverSettings().DataProofMaxByteCount; ceiling != 100*1024 {
		t.Errorf("default ceiling %d, want decision 1215's 100 KiB", ceiling)
	}
	capacity := partBodyRecordBytes(DefaultProverSettings())
	measured := uint64(capacity * 2 * 60 * 60)
	for _, ceiling := range []int{100 * 1024, 1000, 1, 0, -1, math.MaxInt} {
		prover, _ := testMeasuringProver(map[uint16]time.Duration{
			tlsSuiteAes128GcmSha256:        time.Second,
			tlsSuiteChacha20Poly1305Sha256: time.Second,
		})
		prover.settings.DataProofMaxByteCount = ceiling
		measure, err := prover.Measure(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want := uint64(0)
		if 0 < ceiling {
			want = min(measured, uint64(ceiling))
		}
		if measure.DataProofBytes != want {
			t.Errorf("ceiling %d: cap %d, want %d of the %d measured", ceiling, measure.DataProofBytes, want, measured)
		}
		if settings := prover.sendSettings(); uint64(settings.DataProofBytes) != want {
			t.Errorf("ceiling %d: a send would run with cap %d", ceiling, settings.DataProofBytes)
		}
		// the rate is the host's whatever the ceiling
		if measure.DataBytesPerSecond != uint64(capacity) || measure.UnitTime != time.Second {
			t.Errorf("ceiling %d: rate %d, unit %v", ceiling, measure.DataBytesPerSecond, measure.UnitTime)
		}
	}
	if measured <= 100*1024 {
		t.Errorf("the measured %d doesn't reach the default ceiling, so the test doesn't show it holds", measured)
	}
}

func TestMeasureProvesOneBodyUnitPerKeystream(t *testing.T) {
	// a body unit of each keystream offered stands for the rest: TLS 1.2's AES-128-GCM costs 1.3's alike
	prover, backend := testMeasuringProver(nil)
	backend.costs = map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        10 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 5 * time.Second,
	}
	if _, err := prover.Measure(context.Background()); err != nil {
		t.Fatal(err)
	}
	var suites []uint16
	for _, statement := range backend.statements {
		if kind := newF2PartCircuit(statement).kind; kind != partKindBody || statement.mode != partModeData || statement.index != 4 {
			t.Errorf("part %d mode %d of kind %d", statement.index, statement.mode, kind)
		}
		suites = append(suites, statement.session.suite)
	}
	if !slices.Equal(suites, []uint16{tlsSuiteAes128GcmSha256, tlsSuiteChacha20Poly1305Sha256}) {
		t.Errorf("proved units of the suites %#x", suites)
	}
}

func TestMeasureRecordsNothingWhereAUnitCannotProve(t *testing.T) {
	// a host that cannot prove a unit records no p/ and only queues (QD-483); a host out of memory dies in
	// the attempt, and any other failure ends Measure with no result
	prover, backend := testMeasuringProver(map[uint16]time.Duration{tlsSuiteAes128GcmSha256: time.Second})
	backend.refuse = func(statement *partStatement) error {
		return errors.New("out of memory")
	}
	if measure, err := prover.Measure(context.Background()); err == nil {
		t.Fatalf("measured %+v", measure)
	}
	if len(backend.statements) != 1 {
		t.Errorf("proved %d parts after the first failed", len(backend.statements))
	}
	if settings := prover.sendSettings(); settings != nil {
		t.Fatal("a failed measure admitted a send")
	}
}

func TestMeasureSetsTheLimitsAndThePriceByTheSlowerKeystream(t *testing.T) {
	prover, backend := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        20 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 5 * time.Second,
	})
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// one body record, and the slower keystream's 20 s for it
	capacity := partBodyRecordBytes(DefaultProverSettings())
	if measure.DataBytesPerSecond != uint64(capacity/20) {
		t.Errorf("rate %d", measure.DataBytesPerSecond)
	}
	// 2 hours at that rate, under the device's ceiling (TestMeasureHoldsDataToTheDevicesCeiling)
	if measure.DataProofBytes != min(uint64(capacity/20*2*60*60), uint64(DefaultProverSettings().DataProofMaxByteCount)) {
		t.Errorf("cap %d", measure.DataProofBytes)
	}
	if !measure.MeasureTime.Equal(backend.clock.read()) {
		t.Errorf("measured at %v", measure.MeasureTime)
	}
	// a send is priced in the slower keystream's units: the header octets one covers, by the planner's bounds, and 64
	// commands a group
	headerBytes := func(suite uint16) uint64 {
		statement, _, err := newMeasureBodyPart(DefaultProofSettings(), suite, capacity)
		if err != nil {
			t.Fatal(err)
		}
		return uint64(partBitBound(statement) / partHeaderOctetBound(suite))
	}
	if want := headerBytes(tlsSuiteAes128GcmSha256); measure.UnitTime != 20*time.Second || measure.HeadByteCount != want ||
		measure.HeaderRecordByteCount != want || measure.EnvelopeGroupCount != 64 {
		t.Errorf("unit %v, head %d, rest %d, group %d, want %d header octets a unit", measure.UnitTime, measure.HeadByteCount, measure.HeaderRecordByteCount, measure.EnvelopeGroupCount, want)
	}
	settings := prover.sendSettings()
	if uint64(settings.DataProofBytes) != measure.DataProofBytes {
		t.Errorf("a send would run with cap %d", settings.DataProofBytes)
	}
	// the Prover's own settings are untouched: only its sends see the measure
	if prover.settings.DataProofBytes != DefaultProverSettings().DataProofBytes {
		t.Error("Measure wrote into the settings it was given")
	}

	// where ChaCha20's unit is the slower, a send is priced in its
	prover, _ = testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        5 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 8 * time.Second,
	})
	if measure, err = prover.Measure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := headerBytes(tlsSuiteChacha20Poly1305Sha256); measure.UnitTime != 8*time.Second || measure.HeadByteCount != want || measure.HeaderRecordByteCount != want {
		t.Errorf("unit %v, head %d, rest %d, want %d header octets a unit", measure.UnitTime, measure.HeadByteCount, measure.HeaderRecordByteCount, want)
	}
}

func TestMeasureClosesDataWhereAUnitCannotProveInTime(t *testing.T) {
	// a part past 2 minutes would outlast the MX's timeout, so this host sends no DATA at all, and a
	// message to an MX without CHUNKING is too_large before MAIL, naming the cap it passed
	prover, _ := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        3 * time.Minute,
		tlsSuiteChacha20Poly1305Sha256: time.Second,
	})
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if measure.DataProofBytes != 0 {
		t.Errorf("cap %d", measure.DataProofBytes)
	}
	settings := prover.sendSettings()
	if settings.DataProofBytes != 0 {
		t.Fatalf("cap %d", settings.DataProofBytes)
	}
	mxSettings := testMxDefaults()
	mxSettings.keywords = []string{"PIPELINING"}
	job := testJob("a small body\r\n", "bob")
	backend := newTestWitnessBackend()
	send := testRunSendThrough(t, testTlsLegs()[0], mxSettings, settings, job, backend, backend, nil, measure)
	if send.err != nil || send.result == nil || !send.result.TooLarge || send.result.DataProofByteCount != 0 {
		t.Fatalf("result %+v, %v", send.result, send.err)
	}
	if commands := send.mx.seen(); len(commands) != 1 {
		t.Errorf("the MX saw %q, want EHLO alone", commands)
	}
	backend = newTestWitnessBackend()
	send = testRunSendThrough(t, testTlsLegs()[0], testMxDefaults(), settings, job, backend, backend, nil, measure)
	testExpectOneTransaction(t, testTlsLegs()[0], send, job)
}

// A device started again sends with the measure its record holds, and no record opens more DATA than this release allows
// its kind of device.
func TestAProverStartedAgainTakesItsRecordedMeasure(t *testing.T) {
	for _, vector := range []struct {
		ceiling, recorded, cap uint64
	}{
		{ceiling: 100 * 1024, recorded: 9000, cap: 9000},
		{ceiling: 100 * 1024, recorded: math.MaxUint64, cap: 100 * 1024},
		{ceiling: 100 * 1024, recorded: 0, cap: 0},
		{ceiling: 0, recorded: 9000, cap: 0},
	} {
		prover, _ := testMeasuringProver(nil)
		prover.settings.DataProofMaxByteCount = int(vector.ceiling)
		if prover.sendSettings() != nil {
			t.Fatal("a prover that has measured nothing would send")
		}
		prover.TakeMeasure(&sidecar.SmtpProverMeasure{DataProofBytes: vector.recorded, UnitTime: time.Second})
		if settings := prover.sendSettings(); settings == nil || uint64(settings.DataProofBytes) != vector.cap {
			t.Errorf("a record of %d under a ceiling of %d: %+v", vector.recorded, vector.ceiling, settings)
		}
	}
}

func TestMeasuredPositiveDataLimitIsAppliedBeforeMail(t *testing.T) {
	prover, _ := testMeasuringProver(map[uint16]time.Duration{tlsSuiteAes128GcmSha256: 10 * time.Second})
	mx := testMxDefaults()
	mx.keywords = []string{"PIPELINING"}
	leg := testTlsLegs()[0]
	// longer than what a second proves, 819 octets, and far under an hour's
	job := testJob(strings.Repeat("a small body\r\n", 100), "bob")
	for _, window := range []time.Duration{time.Second, time.Hour} {
		prover.settings.DataConnectionTime = window
		measure, err := prover.Measure(context.Background())
		if err != nil || measure.DataProofBytes == 0 {
			t.Fatalf("measure for %v: %+v, %v", window, measure, err)
		}
		backend := newTestWitnessBackend()
		send := testRunSendThrough(t, leg, mx, prover.sendSettings(), job, backend, backend, nil, measure)
		if window == time.Hour {
			testExpectOneTransaction(t, leg, send, job)
			continue
		}
		if send.err != nil || send.result == nil || !send.result.TooLarge || send.result.DataProofByteCount != measure.DataProofBytes ||
			len(send.mx.seen()) != 1 {
			t.Fatalf("cap %d: %+v, %v; commands %v", measure.DataProofBytes, send.result, send.err, send.mx.seen())
		}
	}
}

func TestMeasureTimesOnlyTheKeystreamsOffered(t *testing.T) {
	prover, backend := testMeasuringProver(map[uint16]time.Duration{tlsSuiteChacha20Poly1305Sha256: 4 * time.Second})
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(backend.statements) != 1 || measure.DataBytesPerSecond != uint64(partBodyRecordBytes(prover.settings)/4) {
		t.Errorf("%d parts, rate %d", len(backend.statements), measure.DataBytesPerSecond)
	}

	// a prover that offers no suite measures nothing, and this host stays queued
	prover, _ = testMeasuringProver(nil)
	prover.settings.SuiteOrder = nil
	if _, err := prover.Measure(context.Background()); err == nil {
		t.Error("measured with no suite")
	}
	if settings := prover.sendSettings(); settings != nil {
		t.Fatal("a prover without a measurement admitted a send")
	}
}
