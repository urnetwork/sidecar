//go:build !ios_extension && !sidecar_http && !js

// Agent ratings stay private (DESIGN-MCP.md §51.24; CO-164, Q-AG-24, D-AG-27; AGENT-35's steps 1 and 2): support_send's
// kind review with a rating of 1 to 5 reaches the feedback service as the agent's item, its rating in FB's field; 0 and
// 6 are refused naming the range; when support first marks the item fixed its thread gets one fix_check notice, which
// carries no text and taints nothing; the agent answers with kind fix_check and worked, once; a second status change
// sends no second check, and a second answer is refused.

package sidecar

import (
	"testing"
)

func TestSupportReviewsAndTheOneFixCheck(t *testing.T) {
	world := newTestSupportWorld(t)

	// a rating out of 1 to 5, or a rating on another kind, is refused naming the range; nothing is posted
	for _, args := range []*SupportSendArgs{
		{Kind: SupportKindReview, Rating: 0},
		{Kind: SupportKindReview, Rating: 6},
		{Kind: "bug", Rating: 4},
		{Kind: SupportKindReview, Rating: 4, Worked: SupportWorkedYes},
	} {
		sent := world.harnessArgs("the dns tools worked well", testSupportCleanRun("call-r"))
		sent.Kind, sent.Rating, sent.Worked = args.Kind, args.Rating, args.Worked
		_, err := world.send(sent)
		if SupportRefusalOf(err) != SupportRefusalRating || err.Error() != "rating_refused: kind review takes a rating from 1 to 5; kind fix_check takes worked, yes or no; no other kind takes either" {
			t.Errorf("%+v: %v", args, err)
		}
	}

	review := world.harnessArgs("the dns tools worked well", testSupportCleanRun("call-1"))
	review.Kind, review.Rating = SupportKindReview, 4
	if _, err := world.send(review); err != nil {
		t.Fatal(err)
	}
	world.pass()
	posts := world.service.snapshot()
	if len(posts) != 1 || posts[0].body.Kind != SupportKindReview || posts[0].body.Rating != 4 || posts[0].body.Worked != "" ||
		posts[0].body.Sender.Agent != "release-bot" {
		t.Fatalf("the review as posted: %+v", posts)
	}

	// no check waits before support marks the item fixed
	check := world.harnessArgs("yes, the records resolve now", testSupportCleanRun("call-2"))
	check.Kind, check.Entry, check.Worked = SupportKindFixCheck, "100171", SupportWorkedYes
	if _, err := world.send(check); SupportRefusalOf(err) != SupportRefusalFixCheck {
		t.Fatalf("a fix check before one was asked: %v", err)
	}

	updates := []*SupportUpdate{}
	remove := world.client.AddListener(func(update *SupportUpdate) { updates = append(updates, update) })
	defer remove()
	at := world.clock.Now()
	world.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 2, Type: "fixed_in", Status: "fixed", FixedIn: "2026.12.20", At: at})
	world.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 3, Type: "status", Status: "closed", At: at})
	world.pass()
	fixChecks := 0
	for _, update := range updates {
		if update.Type == SupportUpdateFixCheck {
			fixChecks += 1
			if update.Entry != "100171" || update.FixedIn != "2026.12.20" {
				t.Errorf("the fix check: %+v", update)
			}
		}
	}
	if fixChecks != 1 {
		t.Fatalf("%d fix checks in %+v", fixChecks, updates)
	}
	stubs, err := world.client.List(&SupportListArgs{AgentName: "release-bot"})
	if err != nil || len(stubs) != 1 || stubs[0].FixCheck != supportFixCheckAsked {
		t.Fatalf("the stub while the check waits: %+v %v", stubs, err)
	}

	// a worked outside yes and no is refused; yes is posted with the item, once
	check.Worked = "maybe"
	if _, err := world.send(check); SupportRefusalOf(err) != SupportRefusalRating {
		t.Fatalf("worked maybe: %v", err)
	}
	check.Worked = SupportWorkedYes
	if _, err := world.send(check); err != nil {
		t.Fatal(err)
	}
	world.pass()
	posts = world.service.snapshot()
	last := posts[len(posts)-1]
	if last.body.Kind != SupportKindFixCheck || last.body.Worked != SupportWorkedYes || last.body.Entry != "100171" || last.body.Rating != 0 {
		t.Fatalf("the fix check's answer as posted: %+v", last.body)
	}
	stubs, _ = world.client.List(&SupportListArgs{AgentName: "release-bot"})
	if len(stubs) != 1 || stubs[0].FixCheck != supportFixCheckAnswered {
		t.Fatalf("the stub once answered: %+v", stubs)
	}
	again := world.harnessArgs("still yes", testSupportCleanRun("call-3"))
	again.Kind, again.Entry, again.Worked = SupportKindFixCheck, "100171", SupportWorkedYes
	if _, err := world.send(again); SupportRefusalOf(err) != SupportRefusalFixCheck {
		t.Fatalf("a second answer: %v", err)
	}

	// another fixed_in on the same item asks nothing again
	updates = updates[:0]
	world.service.addEvent(&SupportServiceEvent{Entry: "100171", Seq: 4, Type: "fixed_in", Status: "fixed", FixedIn: "2026.12.21", At: at})
	world.pass()
	for _, update := range updates {
		if update.Type == SupportUpdateFixCheck {
			t.Fatalf("a second fix check: %+v", update)
		}
	}
}
