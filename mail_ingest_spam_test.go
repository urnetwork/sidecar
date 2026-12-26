package sidecar

// An ingestor's scores after its mailbox's filter learned more.

import (
	"context"
	"testing"
)

// An ingestor that has already scored a message files the next ones by what the mailbox's filter learned since: a
// person's verdicts are taught beside it, on this device or another, and must not wait for a restart.
func TestMailIngestScoresWithWhatTheFilterLearnedSince(t *testing.T) {
	world := newMailIngestTestWorld(t)
	ingestor := world.ingestor(nil)
	spam, later, notSpam := testMailSpamMessage(true, 1), testMailSpamMessage(true, 2), testMailSpamMessage(false, 1)
	world.depositMessage(testMailIngestMessage(spam.Subject, spam.Text))
	// another reader of the deposits that stand, as a device shows them while the mailbox is read-only
	shown := func(reader *MailIngestor, subject string) uint32 {
		t.Helper()
		list, err := reader.Waiting(t.Context())
		if err != nil || len(list.Waiting) != 1 || list.Waiting[0].Entry.GetSubject() != subject {
			t.Fatalf("waiting %+v, %v", list, err)
		}
		return list.Waiting[0].Entry.GetSpamScore()
	}
	reader := world.ingestor(nil)
	unlearned := shown(reader, spam.Subject)
	world.ingest(ingestor)

	settings := DefaultMailSpamSettings()
	person := NewMailSpamScorer(world.store, settings)
	for range settings.MinTrainedCount {
		if err := person.Teach(context.Background(), spam, MailSpamClassNone, MailSpamClassSpam); err != nil {
			t.Fatal(err)
		}
		if err := person.Teach(context.Background(), notSpam, MailSpamClassNone, MailSpamClassNotSpam); err != nil {
			t.Fatal(err)
		}
	}
	world.depositMessage(testMailIngestMessage(later.Subject, later.Text))
	if learned := shown(reader, later.Subject); settings.ScoreThreshold <= unlearned || learned < settings.ScoreThreshold {
		t.Errorf("a waiting message is shown scored %d before the verdicts and %d after", unlearned, learned)
	}
	world.ingest(ingestor)

	scores := map[string]uint32{}
	for _, entry := range world.entries(MailYearMonthOf(testMailIngestReceiveMillis)) {
		scores[entry.GetSubject()] = entry.GetSpamScore()
	}
	before, held := scores[spam.Subject]
	after, scored := scores[later.Subject]
	if !held || !scored || settings.ScoreThreshold <= before || after < settings.ScoreThreshold {
		t.Fatalf("the scores are %v: %q came before the verdicts and %q after", scores, spam.Subject, later.Subject)
	}
}
