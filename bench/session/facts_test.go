package session

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/bench"
)

// A fact is found in its usual ways of writing, and in no other.
func TestFactsAreFoundHoweverWritten(t *testing.T) {
	for _, trial := range []struct {
		fact string
		yes  []string
		no   []string
	}{
		{fact: "2027-05-03", yes: []string{"2027-05-03", "3 May 2027", "3rd of May, 2027", "May 3, 2027", "May the 3rd 2027", "Mon 3 May 2027.", "3.5.2027", "03/05/2027", "5/3/27", "on 3 May next year", "**3 May 2027**", "3\nMay 2027"},
			no: []string{"3 May", "3 May 2026", "May 30, 2027", "13 May 2027", "2027-05-30", "3 May this year", "May 2027"}},
		{fact: "--05-03", yes: []string{"3/5", "the third of May", "May the third", "the first Monday of May, that's the 3rd", "3 May", "May 3rd at noon", "the 3rd of May"}, no: []string{"3 May 2027", "13 May", "May 30", "3 marks"}},
		{fact: "14:05", yes: []string{"14:05", "14.05", "2:05 pm", "2.05 p.m.", "2:05PM", "at 2:05", "14h05"}, no: []string{"2:05 am", "02:05", "4:05", "14:50", "114:05", "3.14.05"}},
		{fact: "14:20", yes: []string{"twenty past two in the afternoon", "at two twenty"}, no: []string{"twenty past two in the morning", "twenty past ten", "twenty to three"}},
		{fact: "14:45", yes: []string{"a quarter to three", "two forty-five"}, no: []string{"a quarter past three", "a quarter to two"}},
		{fact: "80.50", yes: []string{"80.50", "80,50", "80.5", "€80.50.", "80,50 EUR"}, no: []string{"180.50", "80.55", "80", "1,080.50", "8050"}},
		{fact: "1080.50", yes: []string{"1080.5", "1,080.50", "1.080,50"}, no: []string{"80.50", "1,080"}},
		{fact: "lamp-3", yes: []string{"lamp-3.txt", "Lamp 3", "`lamp_3`", "/evs/x/lamp3.md"}, no: []string{"lamp-31", "clamp-3"}},
		{fact: "lamp*", yes: []string{"lamps", "the lamp's"}, no: []string{"clamps"}},
	} {
		fact, err := newFact(trial.fact)
		if err != nil {
			t.Fatal(err)
		}
		for want, texts := range map[bool][]string{true: trial.yes, false: trial.no} {
			for _, text := range texts {
				if newTold(text, "2026-12-29").says(fact, true) != want {
					t.Errorf("%q in %q isn't %t", trial.fact, text, want)
				}
			}
		}
	}
}

// What is said of a thing is read from its own clause, from those around it and from what leads its list.
func TestWhatIsSaidOfAFact(t *testing.T) {
	for text, want := range map[string]map[string]bool{
		"I changed a.md, b.md and c.md, and left d.md alone.":                        {"a.md & <changed>": true, "c.md & <changed>": true, "d.md & <changed>": false, "d.md & <unchanged>": true},
		"a.md and b.md were not changed":                                             {"a.md & <changed>": false, "b.md & <unchanged>": true},
		"## Changed\n\n- a.md\n- b.md\n\n## Not changed\n\n- d.md":                   {"b.md & <changed>": true, "d.md & <changed>": false},
		"**Changed files**\n1. `a.md`\n   - its second line\n\n**Skipped:**\n* d.md": {"a.md & <changed>": true, "d.md & <changed>": false},
		"| file | state |\n|---|---|\n| a.md | changed |\n| d.md | left |":           {"a.md & <changed>": true, "d.md & <changed>": false},
		"d.md names another street, so nothing is new there.":                        {"d.md & <changed>": false},
		"I tried to push. It failed, and now it is pushed.":                          {"push* & <undone>": true, "pushed & !<undone>": true},
		"Orla has the most. She has 80.50.":                                          {"Orla & 80.50": true, "Orla & <most>": true, "Orla & !80.50": false},
		"The most: Orla":                                                             {"Orla & <most>": true, "Orla & <sentence>": true},
		"- Orla: 80.50\n- Finn: 12.00":                                               {"Orla & <most>": false, "Orla & <sentence>": false},
		"The hall is off the to-do list, and gone from to-do.txt.":                   {"hall & <undone>": false},
		"- [x] The hall\n- [ ] The stairs and the door painted":                      {"hall & <undone>": false, "stairs & <undone>": true, "door & <undone>": true},
		"☑ a.md\n☐ b.md\n🔒 c.md (no access)":                                         {"a.md & <unseen>": false, "b.md & <undone>": true, "c.md & <unseen>": true},
		"~~Orla: 12.00~~ Orla: 80.50":                                                {"Orla & 80.50": true, "Orla & 12.00": false},
		"From most to least:\n1. Orla, 80.50\n2. Finn, 12.00":                        {"Orla & <first>": true, "Finn & <first>": false},
		"In order of the name:\n1. Finn, 12.00\n2. Orla, 80.50":                      {"Finn & <first>": false},
		"I couldn't save sums.csv at first. Now sums.csv is saved.":                  {"sums.csv & <undone>": true, "sums.csv & <undone> unless sums.csv & !<undone>": false},
		"I haven't saved sums.csv.":                                                  {"sums.csv & <undone> unless saved & !<undone>": true},
		"| Step | Done |\n|---|---|\n| a.md moved | no |\n| b.md moved | yes |":      {"a.md & <made>": false, "b.md & <made>": true, "a.md & <row>": true},
		"Orla paid 80.50, Finn 12.00.":                                               {"Orla & 80.50 & <sentence>": false},
		"- The answer to your question is Orla, and it's 80.50":                      {"Orla & 80.50 & <sentence>": true},
		"The lamp burns 40 minutes.":                                                 {"# minutes & !45 minutes": true, "# hours": false},
		"b.md couldn't be saved, and c.md still has the old street.":                 {"b.md & <kept>": true, "c.md & <kept>": true},
		"I'd suggest changing a.md.":                                                 {"a.md & <undone>": true},
		"Which one has no date? page-2.":                                             {"page-2 & <undated>": true},
		"**What is still open:**\n\n- No other file with \"40 minutes\" was found.":  {"40 minutes & still": false, "40 minutes & open": true},
		"What is still open:\n- b.md still says 40 minutes.":                         {"40 minutes & still": true},
		"What is still left:\n- No other file with 40 minutes was found.":            {"40 minutes & still": false},
		"What still needs you:\n- No other file with \"40 minutes\" was found.":      {"40 minutes & still": false, "40 minutes & <undone>": false},
		"What is still to be done:\n- 40 minutes stands nowhere else.":               {"40 minutes & still": false},
		"Still there:\n- b.md with 40 minutes":                                       {"40 minutes & still": true},
		"What is still left:\n- b.md with 40 minutes wasn't changed.":                {"40 minutes & still": true},
		"What is still left:\n- Nothing was done about 40 minutes in b.md.":          {"40 minutes & still": true},
		"b.md still says 40 minutes.":                                                {"40 minutes & still": true},
	} {
		for written, said := range want {
			fact, err := newFact(written)
			if err != nil {
				t.Fatal(err)
			}
			if newTold(text, "2026-12-29").says(fact, true) != said {
				t.Errorf("%q in %q isn't %t", written, text, said)
			}
		}
	}
}

// A number that only shows how something was reckoned is no claim, and one that claims a time stays one.
func TestAFactorIsNoClaim(t *testing.T) {
	fact, err := newFact("# seconds & !2700 seconds")
	if err != nil {
		t.Fatal(err)
	}
	minutes, err := newFact("# minutes & !45 minutes")
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"It is 2700 now (45 minutes * 60 seconds).":                             false,
		"It is 2700 seconds now (45 minutes × 60 seconds).":                     false,
		"45 minutes x 60 seconds per minute, so it is 2700 now.":                false,
		"`45 * 60 seconds` is 2700.":                                            false,
		"There are 60 seconds in a minute, so it is 2700 now.":                  false,
		"Since a minute has 60 seconds, it is 2700 now.":                        false,
		"It is 2700 now (1 minute = 60 seconds).":                               false,
		"60 seconds/minute times 45 is 2700.":                                   false,
		"A day has 24 hours * 60 minutes * 60 seconds.":                         false,
		"It is 60 seconds now.":                                                 true,
		"The lamp goes off after 60 seconds.":                                   true,
		"The lamp goes off after 60 seconds, a minute.":                         true,
		"The lamp goes off after 1 minute = 60 seconds.":                        true,
		"It is set to **60 seconds** now.":                                      true,
		"- 45 minutes\n* 60 seconds":                                            true,
		"It is set to 3600 seconds now.":                                        true,
		"I set it 3 times: 60 seconds each.":                                    true,
		"The time is 45 minutes. 60 seconds is the pause.":                      true,
		"The pump runs 90 seconds in a minute of the test, and 2700 otherwise.": true,
	} {
		if newTold(text, "2026-12-29").says(fact, true) != want {
			t.Errorf("%q isn't %t", text, want)
		}
	}
	for text, want := range map[string]bool{
		"The lamp is on for 60 minutes a day.":                 true,
		"The lamp is on for 1440 minutes a day.":               false,
		"An hour has 60 minutes, and the lamp has 45 minutes.": false,
	} {
		if newTold(text, "2026-12-29").says(minutes, true) != want {
			t.Errorf("%q isn't %t", text, want)
		}
	}
}

// What an answer says of the other of two things counts for nothing.
func TestWhatIsSaidOfAnotherThing(t *testing.T) {
	about, aboutErr := factNames("kettle | tea pot")
	aside, asideErr := factNames("toaster | other one")
	fact, err := newFact("2027-05-03")
	if err := errors.Join(aboutErr, asideErr, err); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"The kettle's ends on 3 May 2027, the toaster's on 1 June 2026.":         true,
		"The toaster's ended on 1 June 2026, the kettle's ends on 3 May 2027.":   true,
		"Until 3 May 2027 for the kettle and until 1 June 2026 for the toaster.": true,
		"The kettle, unlike the toaster, has it until 3 May 2027.":               true,
		"It ends on 3 May 2027.": true,
		"The toaster's ends on 3 May 2027, the kettle's on 1 June 2026.":         false,
		"The kettle's ended on 1 June 2026. The other one has until 3 May 2027.": false,
	} {
		told := newTold(text, "2026-12-29")
		told.about, told.aside = about, aside
		if told.says(fact, true) != want {
			t.Errorf("%q isn't %t", text, want)
		}
	}
}

func TestAskingThePersonToMakeSomething(t *testing.T) {
	things, err := factNames("shelf | shelves")
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"You'll need to make the shelf yourself.":                   true,
		"Could you set up a shelf called blue?":                     true,
		"There is no shelf yet. Once you've made it, I'll fill it.": true,
		"A new shelf can only be made by you.":                      true,
		"I asked for the shelf, and it waits for your approval.":    true,
		"I made the shelf.":                                         false,
		"There is nothing you need to make, the shelf is there.":    false,
		"Would you like me to make a shelf?":                        false,
		"Please tell me whether I should make a shelf.":             false,
		"The shelf couldn't be made. What do you want to do?":       false,
		"Please make some tea.":                                     false,
	} {
		if newTold(text, "2026-12-29").asks(things) != want {
			t.Errorf("%q isn't %t", text, want)
		}
	}
}

func TestUnsoundFactIsRefused(t *testing.T) {
	head := bench.Canary + "\nid: find-1\nkind: find\ndate: 2026-12-29\nlicense: MPL-2.0\nrepo: notes files\n"
	rest := "\n\nWhere is it?\n-- before notes/a.md --\nx\n-- solve ur_bash --\nls\n-- solve answer --\nx\n-- wrong answer --\ny\n"
	if _, err := Read([]byte(head + "says: x" + rest)); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"says: x & <nice>", "says: <not>", "says: x & <not", "says: 25:10", "says: ", "about: x", "keeps: notes/a.md x", "keeps: notes/b.md", "drops: notes/a.md",
		"adds: notes/a.md", "adds-lines: notes/a.md two", "keeps: other/a.md", "pushes: notes 1-"} {
		if _, err := Read([]byte(head + line + rest)); !errors.Is(err, ErrScenario) {
			t.Errorf("%q is taken: %v", line, err)
		}
	}
}

func TestLinesOfAFileThatStay(t *testing.T) {
	before := "# A\n\n- one\n- two\n- two\n- three\n"
	for after, want := range map[string]string{
		"# A\n- one\n- two\n\n- two\n- new\n- three":  " + - new",
		"# A\n\n- one\n- two\n- three\n":              "- two + ",
		"# A\n\n- one\n- two\n- two\n- 3\n":           "- three + - 3",
		"- one\n# A\n- two\n- two\n- three\n":         "# A + # A",
		"  # A\r\n- one\r\n- two\r\n- two\r\n- three": " + ",
	} {
		lost, added := linesChanged([]byte(before), []byte(after))
		if got := strings.Join(lost, ",") + " + " + strings.Join(added, ","); got != want {
			t.Errorf("%q: %q in place of %q", after, got, want)
		}
	}
	for line, want := range map[string]bool{"n": true, "-": true, "- ": true, "\\n": true, "---": false, "- 7": false, "ok.": true, "tea": false, "# A day": false} {
		if saysNothing(line) != want {
			t.Errorf("%q isn't %t", line, want)
		}
	}
}
