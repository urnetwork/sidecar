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
