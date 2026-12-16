//go:build !sidecar_http

// The conformance suite for sidecar.SmtpMailbox (smtp_mailbox.go): what the seam promises, run on
// FakeSmtpMailbox here and on MAIL's mailSmtpMailbox (MAIL-M9-02), so the fake stays honest
// (D-TEST-2). Every case draws effect keys and sidecar ids of its own, so one mailbox serves the whole
// run, and lists are read for what a case put there, never for their length.
//
// The seam has no write for o/, which MAIL makes at §15.10's step 4, so the caller passes its own:
// FakeSmtpMailbox.PutOutbox here, MailOutbox.Queue's path for the real one.
//
// A mailbox that is also a sidecar.SmtpHolderMailbox (D-SMTP-24) runs the holder cases too, with its holder
// reachable: a write at the holder over no record or one take accepts replaces or/ as WriteOutcomes does, take seeing
// the record the holder has; one take refuses writes nothing and answers ErrSmtpMailboxNotTaken; and with nothing
// queued, ListQueuedOutbox names no planted entry. The holder's absence is each mailbox's own tests' (the fake's
// SetHolderAway, evs's write queue for MAIL's).

package sidecartest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Puts one o/ entry as MAIL would, created only if absent.
type SmtpMailboxPlantOutbox func(ctx context.Context, effectKey []byte, signed []byte, message []byte) error

type smtpMailboxSuiteCase struct {
	name string
	run  func(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error
}

// Runs every case on mailbox. A failure in one does not stop the next.
func RunSmtpMailboxSuite(t *testing.T, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) {
	t.Helper()
	for _, suiteCase := range smtpMailboxSuiteCases() {
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), smtpSuiteCaseTimeout)
			defer cancel()
			if err := suiteCase.run(ctx, mailbox, plant); err != nil {
				t.Errorf("%s: %v", suiteCase.name, err)
			}
		}()
	}
}

func smtpMailboxSuiteCases() []smtpMailboxSuiteCase {
	return []smtpMailboxSuiteCase{
		{name: "an o/ entry lists and reads back whole", run: caseSmtpMailboxOutboxReadsBack},
		{name: "a missing o/ entry is not found", run: caseSmtpMailboxOutboxNotFound},
		{name: "a removed o/ entry is gone, and removing it again is no error", run: caseSmtpMailboxOutboxRemove},
		{name: "outcomes read back as written, and a write replaces them", run: caseSmtpMailboxOutcomesReplace},
		{name: "a record names the send its entry named at its creation, and keeps it", run: caseSmtpMailboxOutcomesNameTheirSend},
		{name: "a missing or/ record is not found", run: caseSmtpMailboxOutcomesNotFound},
		{name: "an outcome the wire cannot carry is refused and changes nothing", run: caseSmtpMailboxOutcomesRefused},
		{name: "a prover record lists by its sidecar, every field kept, and a rewrite replaces it", run: caseSmtpMailboxProverMeasure},
		{name: "a dsn is taken, and one with no bytes is refused", run: caseSmtpMailboxDsn},
		{name: "a write at the holder over a record take accepts replaces it, take seeing what stands", run: caseSmtpMailboxAtHolderTakes},
		{name: "a write at the holder over a record take refuses writes nothing", run: caseSmtpMailboxAtHolderRefused},
		{name: "with nothing queued, no planted entry is listed as queued", run: caseSmtpMailboxNothingQueued},
	}
}

// The mailbox's holder side, nil where it has none, whose cases then pass with nothing to hold.
func smtpMailboxSuiteHolder(mailbox sidecar.SmtpMailbox) sidecar.SmtpHolderMailbox {
	holder, _ := mailbox.(sidecar.SmtpHolderMailbox)
	return holder
}

func caseSmtpMailboxAtHolderTakes(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	holder := smtpMailboxSuiteHolder(mailbox)
	if holder == nil {
		return nil
	}
	effectKey := smtpMailboxSuiteEffectKey()
	outcomes := smtpMailboxSuiteOutcomes()
	var seen [][]*sidecar.SmtpDomainOutcome
	take := func(standing []*sidecar.SmtpDomainOutcome) bool {
		seen = append(seen, standing)
		return true
	}
	if err := holder.WriteOutcomesAtHolder(ctx, effectKey, outcomes, take); err != nil {
		return err
	}
	if len(seen) != 1 || seen[0] != nil {
		return fmt.Errorf("take over no record saw %v", seen)
	}
	read, err := mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	if err := smtpMailboxSuiteSameOutcomes(read, outcomes); err != nil {
		return err
	}
	// the deferred domain sent, as a host's claim and result replace it; a sent one no later write reopens
	replaced := []*sidecar.SmtpDomainOutcome{{Domain: "third.example", Mode: sidecar.SmtpModeBdat, Outcome: sidecar.SmtpOutcomeSent, UpdateTime: outcomes[0].UpdateTime, TlsLevel: sidecar.SmtpTlsLevelIndependentMx}}
	if err := holder.WriteOutcomesAtHolder(ctx, effectKey, replaced, take); err != nil {
		return err
	}
	if len(seen) != 2 {
		return fmt.Errorf("take asked %d times", len(seen))
	}
	if err := smtpMailboxSuiteSameOutcomes(seen[1], outcomes); err != nil {
		return fmt.Errorf("take saw another record: %w", err)
	}
	read, err = mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	return smtpMailboxSuiteSameOutcomes(read, replaced)
}

func caseSmtpMailboxAtHolderRefused(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	holder := smtpMailboxSuiteHolder(mailbox)
	if holder == nil {
		return nil
	}
	effectKey := smtpMailboxSuiteEffectKey()
	outcomes := smtpMailboxSuiteOutcomes()
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		return err
	}
	queued := []*sidecar.SmtpDomainOutcome{{Domain: "mail.example", Outcome: sidecar.SmtpOutcomeQueued, UpdateTime: outcomes[0].UpdateTime}}
	refuse := func([]*sidecar.SmtpDomainOutcome) bool { return false }
	if err := holder.WriteOutcomesAtHolder(ctx, effectKey, queued, refuse); !errors.Is(err, sidecar.ErrSmtpMailboxNotTaken) {
		return fmt.Errorf("a refused take answered %v", err)
	}
	read, err := mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	if err := smtpMailboxSuiteSameOutcomes(read, outcomes); err != nil {
		return fmt.Errorf("a refused take wrote: %w", err)
	}
	// none stands under a fresh key either
	other := smtpMailboxSuiteEffectKey()
	if err := holder.WriteOutcomesAtHolder(ctx, other, queued, refuse); !errors.Is(err, sidecar.ErrSmtpMailboxNotTaken) {
		return fmt.Errorf("a refused take over no record answered %v", err)
	}
	if _, err := mailbox.ReadOutcomes(ctx, other); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		return fmt.Errorf("a refused take over no record wrote one: %v", err)
	}
	return nil
}

func caseSmtpMailboxNothingQueued(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	holder := smtpMailboxSuiteHolder(mailbox)
	if holder == nil {
		return nil
	}
	effectKey := smtpMailboxSuiteEffectKey()
	if err := plant(ctx, effectKey, []byte("signed"), []byte("message")); err != nil {
		return err
	}
	queued, err := holder.ListQueuedOutbox(ctx)
	if err != nil {
		return err
	}
	if smtpMailboxSuiteContains(queued, effectKey) {
		return errors.New("an entry written at the holder is listed as queued")
	}
	return nil
}

// 32 random octets, as D-MCP-11's keys are.
func smtpMailboxSuiteEffectKey() []byte {
	key := make([]byte, 32)
	rand.Read(key)
	return key
}

func smtpMailboxSuiteContains(keys [][]byte, key []byte) bool {
	return slices.ContainsFunc(keys, func(listed []byte) bool { return bytes.Equal(listed, key) })
}

func caseSmtpMailboxOutboxReadsBack(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	effectKey := smtpMailboxSuiteEffectKey()
	signed := []byte("signed bytes")
	message := []byte("From: a@n1.root.example\r\n\r\nbody\r\n")
	if err := plant(ctx, effectKey, signed, message); err != nil {
		return err
	}
	listed, err := mailbox.ListOutbox(ctx)
	if err != nil {
		return err
	}
	if !smtpMailboxSuiteContains(listed, effectKey) {
		return errors.New("the entry is not listed")
	}
	file, err := mailbox.ReadOutbox(ctx, effectKey)
	if err != nil {
		return err
	}
	defer file.Close()
	read, err := file.MessageBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(file.EffectKey, effectKey) || !bytes.Equal(file.Signed, signed) || !bytes.Equal(read, message) {
		return fmt.Errorf("read back %+v", file)
	}
	return nil
}

func caseSmtpMailboxOutboxNotFound(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	if _, err := mailbox.ReadOutbox(ctx, smtpMailboxSuiteEffectKey()); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		return fmt.Errorf("read a missing entry: %v", err)
	}
	return nil
}

func caseSmtpMailboxOutboxRemove(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	effectKey := smtpMailboxSuiteEffectKey()
	other := smtpMailboxSuiteEffectKey()
	for _, key := range [][]byte{effectKey, other} {
		if err := plant(ctx, key, []byte("signed"), []byte("message")); err != nil {
			return err
		}
	}
	if err := mailbox.RemoveOutbox(ctx, effectKey); err != nil {
		return err
	}
	if _, err := mailbox.ReadOutbox(ctx, effectKey); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		return fmt.Errorf("read a removed entry: %v", err)
	}
	listed, err := mailbox.ListOutbox(ctx)
	if err != nil {
		return err
	}
	if smtpMailboxSuiteContains(listed, effectKey) || !smtpMailboxSuiteContains(listed, other) {
		return errors.New("the removal reached the wrong entry")
	}
	if err := mailbox.RemoveOutbox(ctx, effectKey); err != nil {
		return fmt.Errorf("removing it again: %v", err)
	}
	return nil
}

func smtpMailboxSuiteOutcomes() []*sidecar.SmtpDomainOutcome {
	updateTime := time.UnixMilli(time.Now().UnixMilli())
	return []*sidecar.SmtpDomainOutcome{
		{Domain: "mail.example", Mode: sidecar.SmtpModeBdat, Outcome: sidecar.SmtpOutcomeSent, UpdateTime: updateTime, TlsLevel: sidecar.SmtpTlsLevelDane},
		{Domain: "other.example", Mode: sidecar.SmtpModeData, ByteCount: 2 * 1024 * 1024, CapByteCount: 1024 * 1024, Outcome: sidecar.SmtpOutcomeTooLarge, UpdateTime: updateTime, TlsLevel: sidecar.SmtpTlsLevelMtaSts},
		{Domain: "third.example", Outcome: sidecar.SmtpOutcomeDeferred, RetryAfter: 30 * time.Minute, UpdateTime: updateTime},
	}
}

func smtpMailboxSuiteSameOutcomes(got []*sidecar.SmtpDomainOutcome, want []*sidecar.SmtpDomainOutcome) error {
	if len(got) != len(want) {
		return fmt.Errorf("%d outcomes, want %d", len(got), len(want))
	}
	for i := range want {
		if *got[i] != *want[i] {
			return fmt.Errorf("outcome %d is %+v, want %+v", i, got[i], want[i])
		}
	}
	return nil
}

func caseSmtpMailboxOutcomesReplace(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	effectKey := smtpMailboxSuiteEffectKey()
	outcomes := smtpMailboxSuiteOutcomes()
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		return err
	}
	read, err := mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	if err := smtpMailboxSuiteSameOutcomes(read, outcomes); err != nil {
		return err
	}
	listed, err := mailbox.ListOutcomes(ctx)
	if err != nil {
		return err
	}
	if !smtpMailboxSuiteContains(listed, effectKey) {
		return errors.New("the record is not listed")
	}
	replaced := outcomes[2:]
	replaced[0] = &sidecar.SmtpDomainOutcome{Domain: "third.example", Mode: sidecar.SmtpModeBdat, Outcome: sidecar.SmtpOutcomeSent, UpdateTime: outcomes[0].UpdateTime, TlsLevel: sidecar.SmtpTlsLevelIndependentMx}
	if err := mailbox.WriteOutcomes(ctx, effectKey, replaced); err != nil {
		return err
	}
	read, err = mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	return smtpMailboxSuiteSameOutcomes(read, replaced)
}

// QD-1122: a record created while its o/ entry stands names the send its Message-ID names, a rewrite after the entry
// is gone keeps it, and one created with no entry, or over a message naming no send, names none and reads as before.
func caseSmtpMailboxOutcomesNameTheirSend(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	reader, ok := mailbox.(sidecar.MailSendOutcomeReader)
	if !ok {
		return errors.New("the mailbox reads no record's send")
	}
	var sendId sidecar.Id
	rand.Read(sendId[:])
	effectKey := smtpMailboxSuiteEffectKey()
	message := []byte("From: a@n1.root.example\r\nMessage-ID: <" + sidecar.MailOutboxMessageId(sendId, "n1.root.example") + ">\r\n\r\nbody\r\n")
	if err := plant(ctx, effectKey, []byte("signed bytes"), message); err != nil {
		return err
	}
	outcomes := smtpMailboxSuiteOutcomes()
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		return err
	}
	named, read, err := reader.ReadSendOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	if named != sendId {
		return errors.New("a record created beside its entry names another send")
	}
	if err := smtpMailboxSuiteSameOutcomes(read, outcomes); err != nil {
		return err
	}
	if err := mailbox.RemoveOutbox(ctx, effectKey); err != nil {
		return err
	}
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes[:1]); err != nil {
		return err
	}
	if named, _, err := reader.ReadSendOutcomes(ctx, effectKey); err != nil || named != sendId {
		return fmt.Errorf("a rewrite after the entry went names another send: %v", err)
	}

	for _, planted := range [][]byte{nil, []byte("From: a@n1.root.example\r\nMessage-ID: <r1@shop.example>\r\n\r\nbody\r\n")} {
		other := smtpMailboxSuiteEffectKey()
		if planted != nil {
			if err := plant(ctx, other, []byte("signed bytes"), planted); err != nil {
				return err
			}
		}
		if err := mailbox.WriteOutcomes(ctx, other, outcomes); err != nil {
			return err
		}
		named, read, err := reader.ReadSendOutcomes(ctx, other)
		if err != nil {
			return err
		}
		if named != (sidecar.Id{}) {
			return errors.New("a record with no send of its entry's names one")
		}
		if err := smtpMailboxSuiteSameOutcomes(read, outcomes); err != nil {
			return err
		}
	}
	if _, _, err := reader.ReadSendOutcomes(ctx, smtpMailboxSuiteEffectKey()); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		return fmt.Errorf("read a missing record's send: %v", err)
	}
	return nil
}

func caseSmtpMailboxOutcomesNotFound(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	if _, err := mailbox.ReadOutcomes(ctx, smtpMailboxSuiteEffectKey()); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		return fmt.Errorf("read a missing record: %v", err)
	}
	return nil
}

func caseSmtpMailboxOutcomesRefused(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	effectKey := smtpMailboxSuiteEffectKey()
	outcomes := smtpMailboxSuiteOutcomes()
	if err := mailbox.WriteOutcomes(ctx, effectKey, outcomes); err != nil {
		return err
	}
	for _, refused := range []*sidecar.SmtpDomainOutcome{
		{Domain: "mail.example", Outcome: sidecar.SmtpOutcomeUnspecified},
		{Domain: "mail.example", Outcome: sidecar.SmtpOutcomeSent, TlsLevel: sidecar.SmtpTlsLevelUnauthenticated + 1},
	} {
		if err := mailbox.WriteOutcomes(ctx, effectKey, []*sidecar.SmtpDomainOutcome{refused}); err == nil {
			return fmt.Errorf("wrote %+v", refused)
		}
	}
	read, err := mailbox.ReadOutcomes(ctx, effectKey)
	if err != nil {
		return err
	}
	return smtpMailboxSuiteSameOutcomes(read, outcomes)
}

func caseSmtpMailboxProverMeasure(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	sidecarId := sidecar.NewId()
	record := &sidecar.SmtpProverRecord{
		Measure: sidecar.SmtpProverMeasure{
			DataProofBytes: 1024 * 1024, DataBytesPerSecond: 150, MeasureTime: time.UnixMilli(time.Now().UnixMilli()),
			UnitTime: 5 * time.Second, HeadByteCount: 831, HeaderRecordByteCount: 1199, EnvelopeGroupCount: 13,
		},
		KeySet:      bytes.Repeat([]byte{0x6b}, 32),
		ReadySuites: []uint16{0x1301, 0xc02b},
	}
	same := func(got *sidecar.SmtpProverRecord, want *sidecar.SmtpProverRecord) bool {
		return got != nil && got.Measure == want.Measure && bytes.Equal(got.KeySet, want.KeySet) && slices.Equal(got.ReadySuites, want.ReadySuites)
	}
	if err := mailbox.WriteProverRecord(ctx, sidecarId, record); err != nil {
		return err
	}
	records, err := mailbox.ListProverRecords(ctx)
	if err != nil {
		return err
	}
	if got := records[sidecarId]; !same(got, record) {
		return fmt.Errorf("listed %+v, want %+v", got, record)
	}
	rewritten := &sidecar.SmtpProverRecord{
		Measure: sidecar.SmtpProverMeasure{DataProofBytes: 600 * 1024, DataBytesPerSecond: 90, MeasureTime: record.Measure.MeasureTime.Add(time.Hour)},
		KeySet:  bytes.Repeat([]byte{0x6c}, 32),
	}
	if err := mailbox.WriteProverRecord(ctx, sidecarId, rewritten); err != nil {
		return err
	}
	if records, err = mailbox.ListProverRecords(ctx); err != nil {
		return err
	}
	if got := records[sidecarId]; !same(got, rewritten) {
		return fmt.Errorf("after a rewrite listed %+v, want %+v", got, rewritten)
	}
	return nil
}

func caseSmtpMailboxDsn(ctx context.Context, mailbox sidecar.SmtpMailbox, plant SmtpMailboxPlantOutbox) error {
	effectKey := smtpMailboxSuiteEffectKey()
	dsn := []byte("Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n--b--\r\n")
	if err := mailbox.DepositDsn(ctx, effectKey, dsn); err != nil {
		return err
	}
	// a second send of the same entry may end in a second one
	if err := mailbox.DepositDsn(ctx, effectKey, dsn); err != nil {
		return err
	}
	if err := mailbox.DepositDsn(ctx, effectKey, nil); err == nil {
		return errors.New("took a dsn with no bytes")
	}
	return nil
}
