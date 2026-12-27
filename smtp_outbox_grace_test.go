//go:build !sidecar_http && !ios_extension && !js

// D-SMTP-24's last sentence on a prover host (STORAGE-814 T76; D-MAIL-20, D-MAIL-21; owner decision 816): while a
// chosen downgrade's or a lapse's grace holds the member's hosted mail repos read-only, the outbox takes no writes, so
// the runner's pass reads, sends, writes and removes nothing, and the prover host measures but writes no p/ record;
// once the grace ends the runner sends the waiting entry, and the host writes the measure it took meanwhile at its
// next idle step, once. On testSenderWorld's MX world, as smtp_outbox_test.go's runs.

package sidecar_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A phone's entry while the grace holds: no pass lists o/, sends or writes; the grace over, the next pass sends it.
func TestSmtpOutboxTakesNoWriteInAGrace(t *testing.T) {
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true})
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	host := world.addHost(member, 1024*1024, nil)
	phone := newTestOutboxDevice()
	member.admit(phone)
	world.queue(phone, world.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n"))
	var grace atomic.Bool
	grace.Store(true)
	runner, err := sidecar.NewSmtpOutboxRunner(&sidecar.SmtpOutboxRunnerArgs{
		Sender: host.sender, Mailbox: world.mailbox, SidecarId: host.device.sidecarId, MemberDeviceKey: member.key,
		Consented: func() bool { return true }, OwnCap: host.host.Cap, Waits: grace.Load, Settings: world.settings, Clock: world.tls.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ops := []string{"ListOutbox", "ReadOutbox", "WriteOutcomes", "RemoveOutbox", "ListProverRecords"}
	before := map[string]int{}
	for _, op := range ops {
		before[op] = world.mailbox.OpCount(op)
	}
	for range 2 {
		pass, err := runner.RunOnce(context.Background())
		if err != nil || !pass.Waits || pass.Sent != 0 || pass.Left != 0 || pass.Removed != 0 {
			t.Fatalf("a pass in a grace: %+v, %v", pass, err)
		}
		world.tls.clock.Advance(time.Hour)
	}
	for _, op := range ops {
		if count := world.mailbox.OpCount(op) - before[op]; count != 0 {
			t.Errorf("%d %s calls in a grace", count, op)
		}
	}
	if transactions := world.mx.Transactions(); len(transactions) != 0 {
		t.Fatalf("%d sends in a grace", len(transactions))
	}

	grace.Store(false)
	pass, err := runner.RunOnce(context.Background())
	if err != nil || pass.Waits || pass.Sent != 1 || len(world.mx.Transactions()) != 1 {
		t.Fatalf("the pass after the grace: %+v, %v", pass, err)
	}
}

// The prover host in a grace measures and writes no p/; once the grace ends, its next idle step writes the measure
// it took, once, and a later step with nothing new writes nothing.
func TestSmtpProverHostWritesNoRecordInAGrace(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	mailbox := sidecartest.NewFakeSmtpMailbox(nil)
	proverSettings := sidecartest.DefaultFakeSmtpProverSettings()
	proverSettings.Measure = &sidecar.SmtpProverMeasure{
		DataProofBytes: 3 * 1024 * 1024, DataBytesPerSecond: 400, MeasureTime: clock.Now(), UnitTime: 4 * time.Second,
		HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
	}
	prover := &testSteeredProver{FakeSmtpProver: sidecartest.NewFakeSmtpProver(proverSettings)}
	prover.set(&sidecar.SmtpProverReadiness{KeySets: []*sidecar.SmtpProverKeySet{testReadyKeySet(0x61)}, Done: true}, false)
	var grace atomic.Bool
	grace.Store(true)
	sidecarId := sidecar.NewId()
	host, err := sidecar.NewSmtpProverHost(&sidecar.SmtpProverHostArgs{
		Prover: prover, Mailbox: mailbox, SidecarId: sidecarId, MailEnabled: func() bool { return true }, Waits: grace.Load,
		Settings: sidecar.DefaultSmtpSenderSettings(), Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := host.Idle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if _, measureCount := prover.counts(); measureCount != 1 || host.Measure() == nil || host.Cap() != 3*1024*1024 {
		t.Fatalf("%d measures in a grace, measure %+v", measureCount, host.Measure())
	}
	if count := mailbox.OpCount("WriteProverRecord"); count != 0 {
		t.Fatalf("%d p/ writes in a grace", count)
	}

	grace.Store(false)
	for range 2 {
		if err := host.Idle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if _, measureCount := prover.counts(); measureCount != 1 {
		t.Errorf("%d measures, the grace's measure not taken again", measureCount)
	}
	if count := mailbox.OpCount("WriteProverRecord"); count != 1 {
		t.Fatalf("%d p/ writes after the grace", count)
	}
	records, err := mailbox.ListProverRecords(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if record := records[sidecarId]; record == nil || record.Measure.DataProofBytes != 3*1024*1024 {
		t.Errorf("p/ holds %+v", record)
	}
}
