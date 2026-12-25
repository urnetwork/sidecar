// Measure on a fake clock: the proving backend moves the clock by what each suite's part costs, so
// the limits it sets are exact and nothing waits on real time.

package smtpproof

import (
	"context"
	"errors"
	"fmt"
	"math"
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

// Proves nothing, and moves the clock by what a part of each suite costs. A suite with no cost has no
// keys.
type testClockedBackend struct {
	clock *testClock
	costs map[uint16]time.Duration
	// When set, the error a statement's proof ends in, as a host short of memory or keys would see.
	refuse func(statement *partStatement) error
	// The statements it was asked to prove.
	statements []*partStatement
}

func (self *testClockedBackend) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	cost, ok := self.costs[statement.session.suite]
	if !ok {
		return nil, errNoKeys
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

// A clocked backend that proves over the F2 circuits' hash commitments, as the new proof's does.
type testClockedHashBackend struct {
	*testClockedBackend
}

func (self *testClockedHashBackend) hashCommitments() bool {
	return true
}

func testMeasuringProver(costs map[uint16]time.Duration) (*Prover, *testClockedBackend) {
	clock := &testClock{now: time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)}
	backend := &testClockedBackend{clock: clock, costs: costs}
	return &Prover{settings: DefaultProverSettings(), backend: backend, clock: clock.read}, backend
}

// What one body record of a family's body shape carries under 1.3, which Measure rates a part by.
func testMeasureCapacity(family ShapeFamily) int {
	shape := DefaultProofSettings().shape(ShapeKindBody, family, 0)
	return shape.recordContentBytes(shape.BodyBlocks, tlsVersion13)
}

func TestMeasurePartsFillTheirShapesAndSatisfyTheRelation(t *testing.T) {
	// a measuring part is a real body part of its shape, so its cost is that shape's unit
	// under the new proof, its key commitment and carries are the hash commitments the F2 circuits open, and
	// its canonical statement names a send, and the edge would take a proof of it: the old catalog's shapes are the
	// Pedersen circuits', so a part of the new proof is held to the part limit instead
	proof := DefaultProofSettings()
	for _, hashCommitments := range []bool{false, true} {
		for _, shape := range partShapes(proof) {
			if shape.kind != partKindBody {
				continue
			}
			name := fmt.Sprintf("%s, hash commitments %t", partShapeName(shape), hashCommitments)
			statement, witness, err := newMeasurePart(proof, shape, hashCommitments)
			if err != nil {
				t.Fatal(err)
			}
			if failures := relationCheckPart(statement, witness); len(failures) != 0 {
				t.Errorf("%s: %v", name, failures)
			}
			commitmentBytes := 2 * 32
			if hashCommitments {
				commitmentBytes = hashCommitmentBytes
				encoded, err := encodePartStatement(statement)
				if err != nil {
					t.Errorf("%s: no canonical statement: %v", name, err)
					continue
				}
				witnessBits, _, _, err := partCost(context.Background(), DefaultPartVerifySettings(), encoded)
				if err != nil {
					t.Errorf("%s: the edge would take no proof of it: %v", name, err)
				}
				if bound := partBitBound(statement); bound < witnessBits || partWitnessBitMaxCount < bound {
					t.Errorf("%s: %d witness bits, the planner's bound %d, the part limit %d", name, witnessBits, bound, partWitnessBitMaxCount)
				}
				t.Logf("%s: %d witness bits", name, witnessBits)
			} else {
				found, err := partShapeFor(proof, statement)
				if err != nil || *found != *shape {
					t.Errorf("%s: found %+v, %v", name, found, err)
				}
			}
			if len(statement.keyCommitment) != commitmentBytes || len(statement.carryIn) != commitmentBytes || len(statement.carryOut) != commitmentBytes {
				t.Errorf("%s: commitments of %d, %d and %d octets, want %d", name, len(statement.keyCommitment), len(statement.carryIn), len(statement.carryOut), commitmentBytes)
			}
		}
	}
}

func TestMeasureProvesWithTheBackendsCommitments(t *testing.T) {
	// a backend of the new proof is measured on parts it can prove: hash commitments, not Pedersen ones
	prover, backend := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        10 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 5 * time.Second,
	})
	prover.backend = &testClockedHashBackend{testClockedBackend: backend}
	if _, err := prover.Measure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(backend.statements) != 2 {
		t.Fatalf("proved %d parts, want one body unit a family", len(backend.statements))
	}
	for _, statement := range backend.statements {
		if len(statement.keyCommitment) != hashCommitmentBytes || len(statement.carryIn) != hashCommitmentBytes || len(statement.carryOut) != hashCommitmentBytes {
			t.Errorf("suite %#x: commitments of %d, %d and %d octets, want the hash commitments' %d", statement.session.suite, len(statement.keyCommitment), len(statement.carryIn), len(statement.carryOut), hashCommitmentBytes)
		}
	}
}

func TestMeasureHoldsDataToTheDevicesCeiling(t *testing.T) {
	// whatever the host measured, a DATA mail is held to the most its kind of device may prove (decision
	// 1215): 100 KiB by default; 0 or less is no DATA at all
	if ceiling := DefaultProverSettings().DataProofMaxByteCount; ceiling != 100*1024 {
		t.Errorf("default ceiling %d, want decision 1215's 100 KiB", ceiling)
	}
	capacity := min(testMeasureCapacity(ShapeFamilyAes128Gcm), testMeasureCapacity(ShapeFamilyChacha20))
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

func TestMeasureProvesOneBodyUnitPerFamily(t *testing.T) {
	// every shape fills one domain, so a body unit of each family stands for the rest (DESIGN-DETAILS 3.2.6)
	prover, backend := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        10 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 5 * time.Second,
	})
	if _, err := prover.Measure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(backend.statements) != 2 {
		t.Fatalf("proved %d parts, want one body unit a family", len(backend.statements))
	}
	families := map[ShapeFamily]bool{}
	for _, statement := range backend.statements {
		shape, err := partShapeFor(DefaultProofSettings(), statement)
		if err != nil || shape.kind != partKindBody || statement.mode != partModeData || statement.index != 4 {
			t.Errorf("part %d mode %d: %v", statement.index, statement.mode, err)
			continue
		}
		families[shape.family] = true
	}
	if !families[ShapeFamilyAes128Gcm] || !families[ShapeFamilyChacha20] {
		t.Errorf("families %v", families)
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

func TestMeasureSetsTheLimitsAndThePriceByTheSlowestFamily(t *testing.T) {
	prover, backend := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        20 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 5 * time.Second,
	})
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// the smaller family's body record, AES-128-GCM's, and the slowest family's 20 s for one
	capacity := min(testMeasureCapacity(ShapeFamilyAes128Gcm), testMeasureCapacity(ShapeFamilyChacha20))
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
	// a send is priced in AES-128-GCM's units: 3.2.6's head and rest, and 13 commands a group after the first
	proof := DefaultProofSettings()
	message := proof.shape(ShapeKindMessage, ShapeFamilyAes128Gcm, 0)
	header := proof.shape(ShapeKindHeader, ShapeFamilyAes128Gcm, 0)
	if measure.UnitTime != 20*time.Second || measure.HeadByteCount != uint64(message.recordContentBytes(message.HeadBlocks, tlsVersion13)) ||
		measure.HeaderRecordByteCount != uint64(header.recordContentBytes(header.RestBlocks, tlsVersion13)) || measure.EnvelopeGroupCount != 13 {
		t.Errorf("unit %v, head %d, rest %d, group %d", measure.UnitTime, measure.HeadByteCount, measure.HeaderRecordByteCount, measure.EnvelopeGroupCount)
	}
	if measure.HeadByteCount != 831 {
		t.Errorf("head %d, want 3.2.6's 831", measure.HeadByteCount)
	}
	settings := prover.sendSettings()
	if uint64(settings.DataProofBytes) != measure.DataProofBytes {
		t.Errorf("a send would run with cap %d", settings.DataProofBytes)
	}
	// the Prover's own settings are untouched: only its sends see the measure
	if prover.settings.DataProofBytes != DefaultProverSettings().DataProofBytes {
		t.Error("Measure wrote into the settings it was given")
	}

	// where ChaCha20's unit is the slower, a send is priced in its: 19 commands a group
	prover, _ = testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        5 * time.Second,
		tlsSuiteChacha20Poly1305Sha256: 8 * time.Second,
	})
	if measure, err = prover.Measure(context.Background()); err != nil {
		t.Fatal(err)
	}
	if measure.UnitTime != 8*time.Second || measure.HeadByteCount != 1215 || measure.HeaderRecordByteCount != 2239 || measure.EnvelopeGroupCount != 19 {
		t.Errorf("unit %v, head %d, rest %d, group %d", measure.UnitTime, measure.HeadByteCount, measure.HeaderRecordByteCount, measure.EnvelopeGroupCount)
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
	job := testJob("a small body\r\n", "bob")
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

func TestMeasureSkipsFamiliesWithoutKeysAndFailsWithNone(t *testing.T) {
	prover, backend := testMeasuringProver(map[uint16]time.Duration{tlsSuiteChacha20Poly1305Sha256: 4 * time.Second})
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(backend.statements) != 1 || measure.DataBytesPerSecond != uint64(testMeasureCapacity(ShapeFamilyChacha20)/4) {
		t.Errorf("%d parts, rate %d", len(backend.statements), measure.DataBytesPerSecond)
	}

	// Before keys load, a failed measure keeps this host queued.
	unloaded := NewProver(DefaultProverSettings(), DefaultKeySettings(), nil, t.TempDir())
	if _, err := unloaded.Measure(context.Background()); !errors.Is(err, errNoKeys) {
		t.Errorf("err %v", err)
	}
	if settings := unloaded.sendSettings(); settings != nil {
		t.Fatal("a prover without a measurement admitted a send")
	}
}

func TestMeasureTakesOnlyTheCurrentSetsReadyFamilies(t *testing.T) {
	// a host with keys measures the families ready in the set it would prove under, and no other
	circuits := testFamilyKeySetCircuits(t)
	made := testMakeKeySet(t, testFamilyOf(circuits, ShapeFamilyChacha20))
	prover := testProverOver(t, circuits, made)
	if proof, families := prover.measureFamilies(); len(families) != 0 || proof != prover.settings.Proof {
		t.Errorf("before any check: %v", families)
	}
	testPrepareAll(t, prover)
	proof, families := prover.measureFamilies()
	if len(families) != 1 || families[0] != ShapeFamilyChacha20 {
		t.Errorf("families %v", families)
	}
	if proof.shape(ShapeKindBody, ShapeFamilyChacha20, 0) == nil {
		t.Error("the set's catalog holds no body shape")
	}
}
