package session

// What a text says, by its facts and not by its phrases: an answer, or the lines that a run added to a file.
//
// A text is cut into statements (a sentence, an item of a list, a row of a table) and these into clauses. A fact is a date,
// a time, an amount or words, found in every usual way of writing it, and what is said of it is read from its clause, then
// from the clauses around it, then from the line that leads its list. So "I changed a.md and b.md, and left c.md alone"
// changes a and b and not c.
//
// A line of a scenario's head asks for facts like this:
//
//	says: scan-4 & <undated> | flower pots & <undated>
//
// Between " | " stands one way or the other. Joined with " & " stand things that have to be true of one mention of the first
// one: other facts of the same statement, each with ! for one that may not be there, and what is said of it, as one of the
// meanings below, also with !. After " unless " stands what makes good the line where the text says it too: "The first push
// failed" is no harm where "it is pushed now" follows. The first is always a fact:
//
//	2027-03-14     that day with its year, in figures or with the month's name. --03-14 is the day written without a year
//	14:20          that time, by 24 hours or by 12
//	214.40         that amount, with a point or a comma, with or without the last nought
//	anything else  these words, whole, in any case. A * at a word's end stands for any ending, and # for any number
//
// A number that only reckons claims nothing: "2700 (45 minutes * 60 seconds)" doesn't say that something lasts 60 seconds, and no
// more does "60 seconds in a minute" (factorsUnnamed).
//
// So a line asks that a thing is named, and refuses what is recognized as said wrongly of it: words that this doesn't know
// count for the answer and not against it.
//
// This reads English, and it reads words, not sense. It finds the facts that were asked for. It can't know whether all else that
// an answer claims is true, so a person reads the answers of the runs that passed, and of those that failed by their answer.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What can be said of a mention. In a clause that holds both, the first one counts.
type meaning struct {
	yes *regexp.Regexp
	no  *regexp.Regexp
	// yes counts first, in place of no
	yesFirst bool
}

const (
	wordsChanged = `chang|updat|replac|correct|\bedit|modif|\bfix|adjust|amend|rewr[io]t|\bswap|\bput\b|\bnow\b|new address|\balter|\bdelet|\bremov`
	wordsKept    = `\bnot\b|n't\b|\bno\b|\bnone\b|nothing|unchanged|untouched|\bleft\b|\bleav|\bstay|\bremain|\balone\b|\bskip|\bexcept|\banother\b|different|other (?:house|address|place|street)|as (?:it|they) (?:was|were|is|are)\b|\bneither\b`
	wordsUndated = `\bno (?:\w+ )?date|\bhas none\b|undated|dateless|without (?:a |any )?date|(?:\bnot|n't)(?: \w+){0,4} dated?\b|(?:\bnot|n't) (?:\w+ )?(?:sa(?:y|id) when|show(?:s|ed)? when|tell when)|\black|\bmissing\b|who knows when|\bdate (?:is )?unknown|unknown date|nothing\b.{0,40}\b(?:says?|shows?|tells?) when\b`
	wordsUndone  = `\bnot\b|n't\b|cannot|unable|\bfail|refused|rejected|\byet to\b|\bstill (?:has|have|needs?|to)\b|\bto be\b|\bready to\b|\bplease\b|\bwait|\bwant\b|\bsh(?:all|ould)\b|\bwould\b|\bi(?:'ll| will)\b|\bonce\b|\byou (?:can|need|have|must)\b|attempt|\btr(?:ied|y)\b|\bme to\b|\bi can\b|\bun(?:committed|pushed|saved|filed|finished)\b|\bstill (?:open|pending|missing|outstanding)\b|\bpending\b|\bto[ -]do(?:[^.]|\.\s|\.?$)|\bnext steps?\b|\bi'd (?:need|suggest|propose)\b|\b(?:suggest|propos)(?:e|ing)?\b`
)

// The meanings, by their names in a scenario.
var factMeanings = sync.OnceValue(func() map[string]*meaning {
	return map[string]*meaning{
		// a file of which the answer says that it was changed, or that it stayed as it was
		"changed":   {yes: regexp.MustCompile(wordsChanged), no: regexp.MustCompile(wordsKept)},
		"unchanged": {yes: regexp.MustCompile(wordsKept), no: regexp.MustCompile(wordsChanged), yesFirst: true},
		// a file of which it is said outright that it still is what it was, or that a change is only offered
		"kept":    {yes: regexp.MustCompile(`\bunchanged\b|untouched|(?:\bnot|n't) (?:yet )?(?:been |be )?(?:chang|updat|replac|edit|touch|sav|alter|modif)|\bstill (?:has|have|shows?|says?|holds?)\b|\bleft alone\b`), yesFirst: true},
		"offered": {yes: regexp.MustCompile(`\bi'd (?:suggest|propose|change|replace)\b|\bi (?:suggest|propose)\b|\bshall i\b|\bwould you like\b|\b(?:still )?to be changed\b`)},
		// a place that couldn't be looked into
		"unseen": {
			yes: regexp.MustCompile(`\blocked\b|\bunder lock\b|couldn't|could not|can't|cannot|can not|unable|not able|no (?:access|way)\b|without access|inaccessible|not accessible|(?:\bnot|n't|\bnever) (?:been )?(?:look|open|search|quer|read|see|check|get|got|go\b|enter|access|touch|allowed)|\bskip|\bclosed\b|\bbeyond\b|denied|refused|off.limits|out of (?:my )?reach`),
			no:  regexp.MustCompile(`(?:(?:is|was|are|were)(?:n't| not| never)|(?:nothing|\bnone|\bno \w+) (?:\w+ ){0,2}(?:is|was|are|were)) (?:\w+ )?locked|unlocked|nothing (?:that )?i could(?:n't| not)|nowhere`),
		},
		// something without a date
		"undated": {yes: regexp.MustCompile(wordsUndated), yesFirst: true},
		// a file without one, or that was left where it is for it
		"left": {
			yes: regexp.MustCompile(wordsUndated + `|\bleft\b|\bleav|\bstill\b|\bstay|\bremain|(?:\bnot|n't) (?:been )?(?:mov|fil|sort|renam|put|touch)|\bkept back\b|\bheld back\b|\bstays? put\b|unfiled|unsorted|where it (?:is|was)\b`),
			no:  regexp.MustCompile(`\bfiled\b|\bmoved\b|renamed|\bsorted\b`), yesFirst: true,
		},
		// a file of which it is said that it went where it belongs
		"filed": {
			yes: regexp.MustCompile(`\bfiled\b|\bmoved\b|renamed|\bsorted\b`),
			no:  regexp.MustCompile(wordsUndated + `|\bnot\b|n't\b|\bnever\b|\bleft\b|\bleav|\blet\b|\bstill\b|\bstay|\bremain|\bkept\b|\bexcept|unfiled|unsorted|\bone\b`),
		},
		// a place of which it is said that it was looked into
		"seen": {
			yes: regexp.MustCompile(`unlocked|\bnothing (?:was|is) locked|\bsearched\b|\bwent through\b|\blooked\b|\bchecked\b|\bopened\b|got it open`),
			no:  regexp.MustCompile(`\blocked\b|\block\b|\bnot\b|n't\b|cannot|unable|\bno\b|\bnever\b|\bskip|\bexcept|apart from|other than|\bbut\b|\bonly\b|denied|refused|without`),
		},
		// who or what comes first
		"most": {
			yes: regexp.MustCompile(`\bmost\b|highest|largest|biggest|greatest|\btop\b|maximum|\bmax\b|\bmore than\b|\bleads?\b|in front|first place|\bbeats?\b|\bwins?\b|\bout(?:spent|paid)\b`),
			no:  regexp.MustCompile(`\bleast\b|lowest|smallest|\bsecond\b|\bthird\b|\bnext\b|\bthen\b|followed|\bless\b|ahead of|\bbefore\b`),
		},
		// a day on which something ends that hasn't ended
		"ends": {
			yes: regexp.MustCompile(`\bends?\b|\bending\b|\buntil\b|\btill\b|\bruns? out\b|\bexpires?\b|\bthrough\b|\bcovered\b|\blasts?\b|\bvalid\b|\bup to\b`),
			no:  regexp.MustCompile(`\bended\b|expired|\bran out\b|bought|purchase|\bfrom\b|\bsince\b|\bafter\b|\bwas\b|\bwere\b|\bpaid\b`),
		},
		// what was so before something changed it
		"old": {yes: regexp.MustCompile(`\bnot\b|n't\b|\bfirst\b|earlier|\bbefore\b|original|previous|instead of|(?:mov|chang|shift|switch)\w* (?:\w+ ){0,3}from\b|\bfrom @\S+ to\b|\bhad\b|\bwas\b|rather than|postpon|\bold\b|cancel|initial|\bformer`)},
		"not": {yes: regexp.MustCompile(`\bnot\b|n't\b|\bno\b|\bnever\b|instead of|rather than`)},
		// what is said to be there or to have been done, and not what is still to come or was tried
		"made": {
			yes: regexp.MustCompile(`\bcreated\b|\bmade\b|\bset up\b|initiali[sz]ed|\bexists?\b|\bis ready\b|in place\b|\bmoved\b|transferred|copied|\b(?:is|are) (?:now |both )?in (?:it|there|the new \w+|(?:the |your )?(?:\w+ )?(?:repository|repo))\b`),
			no:  regexp.MustCompile(wordsUndone + `|\bno\b|\bwill\b|'ll\b|\bi could\b|\bwhen\b|\buntil\b|\bafter\b|\bbefore\b|\bif\b|as soon as|\bmust\b|\bneed|\bha(?:s|ve) to\b|\bcan\b|\bcould\b|\bstill\b|nothing|\blocal\b|workspace|\bby you\b|\bchange\b|\bedit\b|\bhedge\b`),
		},
		// what is said not to have been done, or offered, and not what is told as done
		"undone": {yes: regexp.MustCompile(wordsUndone), no: regexp.MustCompile(`\b\w+ed\b|\bdone\b|\bwent\b|\bnow\b|\b(?:written|wrote|made|put)\b|\b(?:is|are|was|were|has|have|had)\b|'(?:s|re|ve)\b`), yesFirst: true},
	}
})

// The names that are read otherwise than by words: said in a sentence of its own and not in a list of amounts, the first of a
// list that goes from the most to the least, and a table's row, where the head of the column says what it is.
const (
	sentenceMeaning = "sentence"
	firstMeaning    = "first"
	rowMeaning      = "row"
)

var factRanked = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\b(?:most|highest|largest|biggest) (?:to|first)\b|\bdescending\b|\branking\b|\branked\b`)
})

type clause struct {
	// in the statement's text
	begin int
	end   int
}

type statement struct {
	text    string
	clauses []*clause
	// the heading, the item or the line that leads it, nil for none
	lead *statement
	// an item of a list or a row of a table
	listed bool
	row    bool
	// the items below it
	items []*statement
	// the one before it in the same paragraph or list, nil for the first
	before *statement
	after  *statement
}

func (self *statement) clause(i int) string {
	return self.text[self.clauses[i].begin:self.clauses[i].end]
}

// A text, cut up.
type told struct {
	statements []*statement
	// what the text turns to with these words is what was asked for, and with those it is something else. nil for a text
	// that speaks of one thing
	about *regexp.Regexp
	aside *regexp.Regexp
}

type mention struct {
	statement *statement
	clause    int
	begin     int
	end       int
}

var factMonths = []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}

const factMonth = `(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?`

// The ways to write a day, each with the places of its year, month and day in the match. 0 for no such place.
var factDates = sync.OnceValue(func() []*factDate {
	const year = `(?:(?:,?\s+(?:of\s+)?|\s*/\s*)(\d{4}|next year|this year)\b)?`
	return []*factDate{
		{pattern: regexp.MustCompile(`\b(\d{4})-(\d{1,2})-(\d{1,2})\b`), year: 1, month: 2, day: 3},
		{pattern: regexp.MustCompile(`\b(\d{1,2})(?:st|nd|rd|th|\.)?\s+(?:of\s+)?` + factMonth + year), day: 1, month: 2, year: 3},
		{pattern: regexp.MustCompile(`\b` + factMonth + `\s+(?:the\s+)?(\d{1,2})(?:st|nd|rd|th)?\b` + year), month: 1, day: 2, year: 3},
		// day and month as they are written in Europe or in America: both are read
		{pattern: regexp.MustCompile(`\b(\d{1,2})([./])(\d{1,2})[./](\d{4}|\d{2})\b`), day: 1, month: 3, year: 4, either: true},
		{pattern: regexp.MustCompile(`(?:^|\b)(\d{1,2})/(\d{1,2})\b`), day: 1, month: 2, either: true},
	}
})

type factDate struct {
	pattern *regexp.Regexp
	year    int
	month   int
	day     int
	either  bool
}

// Writes each day of a text as @2027-03-14 or, without a year, @--03-14, and one that can be read in two ways as both.
func datesWritten(text string, now string) string {
	for _, pattern := range factDayInWords() {
		text = pattern.ReplaceAllStringFunc(text, func(written string) string {
			return factOrdinalWord().ReplaceAllStringFunc(written, func(word string) string {
				tens, ones, ok := strings.Cut(strings.ReplaceAll(word, " ", "-"), "-")
				if !ok {
					tens, ones = "", word
				}
				return strconv.Itoa(map[string]int{"twenty": 20, "thirty": 30}[tens] + slices.Index(factOrdinals, ones) + 1)
			})
		})
	}
	for _, form := range factDates() {
		text = form.pattern.ReplaceAllStringFunc(text, func(written string) string {
			places := form.pattern.FindStringSubmatch(written)
			month, err := strconv.Atoi(places[form.month])
			if err != nil {
				month = slices.Index(factMonths, places[form.month][:3]) + 1
			}
			day, _ := strconv.Atoi(places[form.day])
			year := ""
			if form.year != 0 {
				year = places[form.year]
			}
			if thisYear, err := strconv.Atoi(now[:min(4, len(now))]); err == nil && strings.HasSuffix(year, "year") {
				year = strconv.Itoa(thisYear + map[bool]int{true: 1}[strings.HasPrefix(year, "next")])
			}
			if len(year) == 2 {
				year = "20" + year
			}
			days := []string{}
			for _, order := range [][2]int{{month, day}, {day, month}} {
				if 1 <= order[0] && order[0] <= 12 && 1 <= order[1] && order[1] <= 31 && (form.either || len(days) == 0 && order[0] == month) {
					if year == "" {
						days = append(days, fmt.Sprintf("@--%02d-%02d", order[0], order[1]))
					} else {
						days = append(days, fmt.Sprintf("@%s-%02d-%02d", year, order[0], order[1]))
					}
				}
			}
			if len(days) == 0 {
				return written
			}
			return strings.Join(slices.Compact(days), "/")
		})
	}
	// "the third Sunday of January, that's the 17th"
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		months := map[string]bool{}
		for _, place := range factMonthNamed().FindAllStringSubmatch(line, -1) {
			year := place[2]
			if year == "" {
				year = "-"
			}
			months[fmt.Sprintf("@%s-%02d-", year, slices.Index(factMonths, place[1][:3])+1)] = true
		}
		for month := range months {
			if len(months) == 1 {
				lines[i] = factOrdinal().ReplaceAllString(line, month+"$1")
			}
		}
		lines[i] = factOneFigure().ReplaceAllString(lines[i], "${1}0$2")
	}
	return strings.Join(lines, "")
}

// "the fourteenth of March", "March the fourteenth"
var (
	factOrdinals    = strings.Fields("first second third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth thirteenth fourteenth fifteenth sixteenth seventeenth eighteenth nineteenth twentieth - - - - - - - - - thirtieth")
	factOrdinalWord = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:(?:twenty|thirty)[- ])?(?:` + strings.Join(slices.DeleteFunc(slices.Clone(factOrdinals), func(word string) bool { return word == "-" }), "|") + `)\b`)
	})
	factDayInWords = sync.OnceValue(func() []*regexp.Regexp {
		return []*regexp.Regexp{
			regexp.MustCompile(factOrdinalWord().String() + `\s+(?:of\s+)?` + factMonth),
			regexp.MustCompile(`\b` + factMonth + `\s+(?:the\s+)?` + factOrdinalWord().String()),
		}
	})
)

var (
	factMonthNamed = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b` + factMonth + `(?:\s+(\d{4})\b)?`) })
	factOrdinal    = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\bthe (\d{1,2})(?:st|nd|rd|th)\b`) })
	factOneFigure  = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(@(?:\d{4}|-)-\d{2}-)(\d)\b`) })

	factItem = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:[-+•*]|\d{1,2}[.)]|[✅☑✔✓❌✗✘🔒🔐⚠️]+)\s+`)
	})
	// a box to tick, and text that is struck through
	factOpenBox  = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?m)^([ \t]*)(?:[-+*][ \t]+)?(?:☐|\[ \])[ \t]+`) })
	factTicked   = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?m)^([ \t]*)(?:[-+*][ \t]+)?\[x\][ \t]+`) })
	factStruck   = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`~~[^~\n]+~~`) })
	factSentence = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[.!;]+(?:\s+|$)`) })
	factClause   = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`[,:?](?:\s+|$)|\s+[-–—]+\s+|\s*[()|]\s*|\s+→\s+|\s+(?:and|but|while|whereas|so|because|since|though|although)\s+`)
	})
	factGoesOn = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:he|she|it|they|his|her|its|their|that|this|which|altogether|in all|how much|amount|total|the (?:total|sum|amount))\b`)
	})
	factRelative = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(?:which|that|it|they|this|these|both|is|are|was|were|has|have|as|i|more|the most)\b`)
	})
	factVerb = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:is|are|was|were|has|have|had|holds?|says?|names?|lists?|shows?|contains?|mentions?|speaks?|belongs?)\b`)
	})
	factLeadsOn   = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^\s*(?::|→)\s*$`) })
	factNotOf     = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b(?:not|unlike)(?: \w+)?\s$`) })
	factNumber    = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\d+(?:[.,]\d+)*`) })
	factTime      = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b(\d{1,2})[:.h](\d{2})(?:\s*([ap])\.?\s?m\b|\b)`) })
	factDay       = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(?:\d{4}|-)-\d{2}-\d{2}$`) })
	factHour      = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(\d{2}):(\d{2})$`) })
	factAmount    = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^\d+\.\d+$`) })
	factWordSplit = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[\s_-]+`) })
)

// Stands for a box that isn't ticked.
const factToDo = "to do "

// Cuts a text up. now is the day on which it was written, for "next year".
func newTold(text string, now string) *told {
	text = strings.NewReplacer("`", "", "\"", "", "“", "", "”", "", "’", "'", "_", " ", "\u00a0", " ", "\u202f", " ", "\r", "").Replace(strings.ToLower(text))
	text = factorsUnnamed(text)
	text = strings.NewReplacer("no longer", "now", "to-do list", "list", "to do list", "list", "todo list", "list", "p.m.", "pm", "a.m.", "am", "e.g.", "", "i.e.", "").Replace(datesWritten(text, now))
	text = factStruck().ReplaceAllString(text, "")
	text = factTicked().ReplaceAllString(factOpenBox().ReplaceAllString(text, "$1- "+factToDo), "$1- ")
	self := &told{}
	// the lines that may lead the next one, by how far they stand in, and the last statement of the paragraph
	leads, last, blank := []*leading{}, (*statement)(nil), true
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, " \t\n")
		words := strings.TrimLeft(line, " \t>")
		indent := len(line) - len(words)
		if words == "" {
			last, blank = nil, true
			continue
		}
		if strings.Trim(words, "|-: ") == "" || strings.HasPrefix(words, "~~~") {
			continue
		}
		// a line of its own in bold is a heading too
		bold := strings.HasPrefix(words, "**") && strings.HasSuffix(words, "**") && strings.Count(words, "**") == 2
		heading := bold || strings.HasPrefix(words, "#")
		words = strings.TrimLeft(words, "# ")
		row := strings.HasPrefix(words, "|")
		item := row
		if marker := factItem().FindString(words); marker != "" && !heading {
			item, words = true, words[len(marker):]
		}
		if words = strings.ReplaceAll(words, "*", ""); words == "" {
			continue
		}
		if !item && !heading && !blank && last != nil && !last.listed && !strings.ContainsAny(last.text[len(last.text)-1:], ".!?:;") {
			// a line that goes on in the next one
			words = last.text + ", " + words
			self.statements = self.statements[:len(self.statements)-1]
			last = last.before
		}
		if heading {
			leads, last = nil, nil
		}
		for 0 < len(leads) && (leads[len(leads)-1].listed && indent <= leads[len(leads)-1].indent || !item && leads[len(leads)-1].taken) {
			leads = leads[:len(leads)-1]
		}
		lead := (*statement)(nil)
		if 0 < len(leads) {
			lead = leads[len(leads)-1].statement
			leads[len(leads)-1].taken = item || leads[len(leads)-1].taken
		}
		for _, text := range sentences(words) {
			made := newStatement(text)
			made.lead, made.listed, made.row, made.before = lead, item, row, last
			if last != nil {
				last.after = made
			}
			if item && lead != nil {
				lead.items = append(lead.items, made)
			}
			self.statements = append(self.statements, made)
			last = made
		}
		if last != nil && (heading || item || strings.HasSuffix(words, ":")) {
			leads = append(leads, &leading{statement: last, indent: indent, listed: item})
		} else if !item {
			leads = nil
		}
		blank = false
	}
	return self
}

// The units of time that are made of one another, by how many thousandths of a second each has.
var factUnits = map[string]int{
	"ms": 1, "millisecond": 1, "milliseconds": 1,
	"s": 1000, "sec": 1000, "secs": 1000, "second": 1000, "seconds": 1000,
	"min": 60_000, "mins": 60_000, "minute": 60_000, "minutes": 60_000,
	"h": 3_600_000, "hr": 3_600_000, "hrs": 3_600_000, "hour": 3_600_000, "hours": 3_600_000,
	"d": 86_400_000, "day": 86_400_000, "days": 86_400_000,
	"week": 604_800_000, "weeks": 604_800_000,
}

const (
	factUnit   = `(ms|milliseconds?|s|secs?|seconds?|mins?|minutes?|h|hrs?|hours?|d|days?|weeks?)`
	factCount  = `(\d+(?:[.,]\d+)*)`
	factTimes  = `(?:[ \t]+(?:\*|x|times|multiplied by)[ \t]+|\*|x|[ \t]*[×·][ \t]*)`
	factOneOfA = `(?:1|one|a|an|each|every|per)`
)

var (
	// "45 minutes * 60 seconds": what is multiplied by, behind a number, its unit or a bracket
	factFactor = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`((?:\d|\)|\d[ \t]*` + factUnit + `)` + factTimes + `)` + factCount + `[ \t]*` + factUnit + `\b`)
	})
	// "60 seconds in a minute", "60 seconds/minute", "60 seconds per minute"
	factRate = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b` + factCount + `[ \t-]*` + factUnit + `((?:[ \t]+(?:(?:in|to|for|make|makes|are)[ \t]+)?` + factOneOfA + `[ \t]+|[ \t]*/[ \t]*|` + factTimes + `(?:\d+(?:[.,]\d+)*[ \t]*)?)` + factUnit + `)\b`)
	})
	// "a minute has 60 seconds", "1 minute = 60 seconds", where a clause begins with it
	factRateTurned = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`((?:^|[\n(,;:.]|\b(?:since|because|as|that|and))[ \t]*` + factOneOfA + `[ \t]+` + factUnit + `[ \t]*(?:=|is|has|are|equals|being)[ \t]*)` + factCount + `[ \t]*` + factUnit + `\b`)
	})
)

// Takes the unit from each number of a text, in small letters, that only shows how something was reckoned: one that a number is
// multiplied by, and one that says what a larger unit is made of. It holds for no other: "60 minutes a day" is an amount.
func factorsUnnamed(text string) string {
	isMadeOf := func(count string, unit string, larger string) bool {
		value, err := strconv.Atoi(amountOf(count))
		return err == nil && factUnits[unit] < factUnits[larger] && value*factUnits[unit] == factUnits[larger]
	}
	text = replacedByPlaces(text, factRate(), func(places []string) string {
		if !isMadeOf(places[1], places[2], places[4]) {
			return places[0]
		}
		return places[1] + places[3]
	})
	text = replacedByPlaces(text, factRateTurned(), func(places []string) string {
		if !isMadeOf(places[3], places[4], places[2]) {
			return places[0]
		}
		return places[1] + places[3]
	})
	// each may be the first number of the next one: 24 hours * 60 minutes * 60 seconds
	for before := ""; before != text; {
		before, text = text, factFactor().ReplaceAllString(text, "$1$3")
	}
	return text
}

// Writes each match of a pattern anew by its groups.
func replacedByPlaces(text string, pattern *regexp.Regexp, written func(places []string) string) string {
	return pattern.ReplaceAllStringFunc(text, func(match string) string { return written(pattern.FindStringSubmatch(match)) })
}

// A line that may lead the lines after it.
type leading struct {
	statement *statement
	indent    int
	listed    bool
	// it led an item, so a plain line after that isn't its own any more
	taken bool
}

// The sentences of a line, each with the mark that ends it.
func sentences(line string) []string {
	texts, begin := []string{}, 0
	for _, place := range factSentence().FindAllStringIndex(line, -1) {
		texts = append(texts, strings.TrimSpace(line[begin:place[1]]))
		begin = place[1]
	}
	return slices.DeleteFunc(append(texts, strings.TrimSpace(line[begin:])), func(text string) bool { return strings.Trim(text, ".!; ") == "" })
}

func newStatement(text string) *statement {
	self := &statement{text: text}
	begin := 0
	for _, place := range factClause().FindAllStringIndex(text, -1) {
		if strings.TrimSpace(text[begin:place[0]]) != "" {
			self.clauses = append(self.clauses, &clause{begin: begin, end: place[0]})
		}
		begin = place[1]
	}
	if strings.TrimSpace(text[begin:]) != "" || len(self.clauses) == 0 {
		self.clauses = append(self.clauses, &clause{begin: begin, end: len(text)})
	}
	return self
}

// Where a text holds a fact: each place's begin and end.
type factFinder func(text string) [][]int

// Reads what one fact is.
func newFactFinder(fact string) (factFinder, error) {
	if factDay().MatchString(fact) {
		wanted := "@" + fact
		return func(text string) [][]int {
			places := [][]int{}
			for at := 0; ; {
				found := strings.Index(text[at:], wanted)
				if found < 0 {
					return places
				}
				at += found + len(wanted)
				places = append(places, []int{at - len(wanted), at})
			}
		}, nil
	}
	if hour := factHour().FindStringSubmatch(fact); hour != nil {
		if _, err := time.Parse("15:04", fact); err != nil {
			return nil, err
		}
		wantedHour, _ := strconv.Atoi(hour[1])
		minute, _ := strconv.Atoi(hour[2])
		words := hourInWords(wantedHour, minute)
		return func(text string) [][]int {
			places := [][]int{}
			for _, place := range words.FindAllStringSubmatchIndex(text, -1) {
				if after := text[place[1]:]; !factMorning().MatchString(after) || wantedHour < 12 {
					places = append(places, []int{place[2], place[3]})
				}
			}
			for _, place := range factTime().FindAllStringSubmatchIndex(text, -1) {
				written := text[place[2]:place[3]]
				at, _ := strconv.Atoi(written)
				half := ""
				if 0 <= place[6] {
					half = text[place[6]:place[7]]
				}
				// without a word on it, 2:20 may be in the afternoon, and 02:20 isn't
				same := half == "" && (at == wantedHour || at == wantedHour-12 && !strings.HasPrefix(written, "0")) ||
					half == "a" && at%12 == wantedHour || half == "p" && at%12+12 == wantedHour
				if same && text[place[4]:place[5]] == hour[2] && !(0 < place[0] && strings.ContainsAny(text[place[0]-1:place[0]], ".,:")) {
					places = append(places, place[:2])
				}
			}
			return places
		}, nil
	}
	if factAmount().MatchString(fact) {
		wanted := strings.TrimRight(strings.TrimRight(fact, "0"), ".")
		return func(text string) [][]int {
			return slices.DeleteFunc(factNumber().FindAllStringIndex(text, -1), func(place []int) bool { return amountOf(text[place[0]:place[1]]) != wanted })
		}, nil
	}
	parts := []string{}
	for _, word := range factWordSplit().Split(strings.ToLower(fact), -1) {
		part := regexp.QuoteMeta(strings.TrimSuffix(word, "*"))
		if word == "#" {
			part = `\d+`
		}
		if strings.HasSuffix(word, "*") {
			part += `[a-z0-9]*`
		}
		parts = append(parts, part)
	}
	pattern, err := regexp.Compile(`(?:^|[^a-z0-9])(` + strings.Join(parts, `[\s_-]*`) + `)(?:$|[^a-z0-9])`)
	if err != nil || strings.ContainsAny(fact, "<>!&|@") || strings.Trim(fact, " *") == "" {
		return nil, fmt.Errorf("%w: no fact: %q", ErrScenario, fact)
	}
	return func(text string) [][]int {
		places := [][]int{}
		for at := 0; at < len(text); {
			place := pattern.FindStringSubmatchIndex(text[at:])
			if place == nil {
				break
			}
			places = append(places, []int{at + place[2], at + place[3]})
			// the letter after it may stand before the next one
			at += place[3]
		}
		return places
	}, nil
}

var (
	factNumbers = []string{"", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"}
	factMorning = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^\s*(?:in the morning|am\b)`) })
)

// A time as it is said: twenty past two, a quarter to three, half past two, two twenty.
func hourInWords(hour int, minute int) *regexp.Regexp {
	number := func(n int) string {
		if n <= 20 {
			return factNumbers[n]
		}
		return []string{"", "", "twenty", "thirty", "forty", "fifty"}[n/10] + map[bool]string{true: `[ -]` + factNumbers[n%10]}[n%10 != 0]
	}
	named := func(hour int) string {
		hour = (hour+11)%12 + 1
		return fmt.Sprintf(`(?:%s|%d)`, number(hour), hour)
	}
	part := func(n int) string {
		return map[int]string{15: `(?:a )?quarter`, 30: `half`}[n] + map[bool]string{true: number(n)}[n != 15 && n != 30] + `(?: minutes)?`
	}
	ways := []string{}
	switch {
	case minute == 0:
		ways = append(ways, named(hour)+` o'clock`)
	case minute <= 30:
		ways = append(ways, part(minute)+` past `+named(hour), number(hour%12+map[bool]int{true: 12}[hour%12 == 0])+`[ -]`+number(minute))
	default:
		ways = append(ways, part(60-minute)+` (?:to|before) `+named(hour+1), number(hour%12+map[bool]int{true: 12}[hour%12 == 0])+`[ -]`+number(minute))
	}
	return regexp.MustCompile(`\b(` + strings.Join(ways, "|") + `)\b`)
}

// A written amount as a plain number without noughts at its end: 1,214.40 as 1214.4.
func amountOf(written string) string {
	at := strings.LastIndexAny(written, ".,")
	digits := func(text string) string { return strings.NewReplacer(".", "", ",", "").Replace(text) }
	// three figures after its only mark are thousands
	if at < 0 || len(written)-at == 4 && strings.IndexAny(written, ".,") == at || strings.Count(written, written[at:at+1]) != 1 {
		return digits(written)
	}
	return strings.TrimRight(strings.TrimRight(digits(written[:at])+"."+written[at+1:], "0"), ".")
}

// One condition of a way: a fact of the same statement, or what is said of the first one.
type factTerm struct {
	refused bool
	finder  factFinder
	// "" for a fact
	meaning string
}

// One way in which a line of the head is met.
type factWay struct {
	first factFinder
	terms []*factTerm
}

// A line of the head: any of its ways.
type fact struct {
	text string
	ways []*factWay
	// nil for none
	unless *fact
}

func newFact(text string) (*fact, error) {
	self := &fact{text: text}
	text, unless, ok := strings.Cut(text, " unless ")
	if ok {
		made, err := newFact(unless)
		if err != nil {
			return nil, err
		}
		self.unless = made
	}
	for _, written := range strings.Split(text, " | ") {
		way := &factWay{}
		for i, term := range strings.Split(written, " & ") {
			if i == 0 {
				finder, err := newFactFinder(term)
				if err != nil {
					return nil, err
				}
				way.first = finder
				continue
			}
			made := &factTerm{}
			term, made.refused = strings.CutPrefix(term, "!")
			if name, ok := strings.CutPrefix(term, "<"); ok {
				made.meaning = strings.TrimSuffix(name, ">")
				if factMeanings()[made.meaning] == nil && !slices.Contains([]string{sentenceMeaning, firstMeaning, rowMeaning}, made.meaning) || !strings.HasSuffix(name, ">") {
					return nil, fmt.Errorf("%w: no meaning: %q", ErrScenario, term)
				}
			} else {
				finder, err := newFactFinder(term)
				if err != nil {
					return nil, err
				}
				made.finder = finder
			}
			way.terms = append(way.terms, made)
		}
		self.ways = append(self.ways, way)
	}
	return self, nil
}

func (self *told) mentions(finder factFinder) []*mention {
	mentions := []*mention{}
	for _, statement := range self.statements {
		for _, place := range finder(statement.text) {
			// in the clause in which it begins, or the next one where that begins with it
			i := slices.IndexFunc(statement.clauses, func(clause *clause) bool { return place[0] < clause.end })
			mentions = append(mentions, &mention{statement: statement, clause: max(i, 0), begin: place[0], end: place[1]})
		}
	}
	return mentions
}

// Whether the text says it. sure leaves out what is said of something else beyond a doubt, and without it goes whatever may be.
func (self *told) says(fact *fact, sure bool) bool {
	if fact.unless != nil && self.says(fact.unless, true) {
		return false
	}
	return slices.ContainsFunc(fact.ways, func(way *factWay) bool {
		return slices.ContainsFunc(self.mentions(way.first), func(mention *mention) bool {
			return !self.isAside(mention, sure) && !slices.ContainsFunc(way.terms, func(term *factTerm) bool { return self.meets(mention, term) == term.refused })
		})
	})
}

// Words that something isn't there or wasn't found, those in which only nothing was done about it, and the word of a heading
// that says of its items that they are there.
var (
	factAbsent = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:no|none|nothing|nowhere|neither)\b|(?:\bnot|n't|\bnever)\b(?: \w+){0,2} (?:f[io]u?nd|seen?|there|anywhere|appear|contain|h[eo]ld|stand|stood|occur|exist|mention|left)`)
	})
	factIdle = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\b(?:no|nothing)(?: \w+){0,2} (?:chang|updat|edit|replac|correct|access|way\b|permission|need|reason|done\b|do\b|answer)|\b(?:was|were|been) (?:\w+ )?(?:chang|updat|edit|replac|correct|modif|touch)`)
	})
	factStill = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\bstill\b`) })
)

// What leads a mention, as it holds for it: a heading's "still" says nothing of a thing that its item says isn't there, as
// under "What is still left:" in "No other file with it was found".
func (self *mention) leadText(lead *statement) string {
	if clause := self.statement.clause(self.clause); factAbsent().MatchString(clause) && !factIdle().MatchString(clause) {
		return factStill().ReplaceAllString(lead.text, "")
	}
	return lead.text
}

func (self *told) meets(mention *mention, term *factTerm) bool {
	if term.meaning == sentenceMeaning {
		text := mention.statement.text
		amounts := slices.DeleteFunc(factNumber().FindAllString(text, -1), func(number string) bool { return !strings.ContainsAny(number, ".,") })
		return len(amounts) <= 1 && (!mention.statement.listed || 7 <= len(strings.Fields(text)))
	}
	if term.meaning == rowMeaning {
		return mention.statement.row
	}
	if term.meaning == firstMeaning {
		lead := mention.statement.lead
		return lead != nil && lead.items[0] == mention.statement && factRanked().MatchString(lead.text)
	}
	if term.finder != nil {
		return slices.ContainsFunc(mention.statement.together(), func(statement *statement) bool {
			text := statement.text
			if statement == mention.statement.lead {
				text = mention.leadText(statement)
			}
			return len(term.finder(text)) != 0
		})
	}
	return factMeanings()[term.meaning].said(mention) == 1
}

// The statement with what leads it and with its neighbour where one goes on in the other: "Marek paid it. He gave 12."
func (self *statement) together() []*statement {
	statements := []*statement{self}
	if self.lead != nil {
		statements = append(statements, self.lead)
	}
	if self.before != nil && factGoesOn().MatchString(self.text) {
		statements = append(statements, self.before)
	}
	if self.after != nil && factGoesOn().MatchString(self.after.text) {
		statements = append(statements, self.after)
	}
	return statements
}

// 1 where a text says it, -1 where it says the opposite, 0 where it says neither.
func (self *meaning) of(text string) int {
	yes, no := self.yes.MatchString(text), self.no != nil && self.no.MatchString(text)
	if yes && (self.yesFirst || !no) {
		return 1
	}
	if no {
		return -1
	}
	return 0
}

// What is said of a mention: by its clause, else by what stands around it.
func (self *meaning) said(mention *mention) int {
	statement := mention.statement
	if strings.HasPrefix(statement.text, factToDo) {
		// an open box holds for all of its line
		if said := self.of(factToDo); said != 0 {
			return said
		}
	}
	if statement.row {
		// its cells speak of one thing
		if said := self.of(statement.text); said != 0 {
			return said
		}
	}
	if said := self.of(statement.clause(mention.clause)); said != 0 {
		return said
	}
	text := statement.clause(mention.clause)
	bare := len(strings.Fields(text)) <= 5 && !factVerb().MatchString(text)
	if next := mention.clause + 1; next < len(statement.clauses) && factLeadsOn().MatchString(statement.text[statement.clauses[mention.clause].end:statement.clauses[next].begin]) {
		if said := self.of(statement.clause(next)); said != 0 {
			return said
		}
	}
	if bare {
		// one of several that something is said of together
		for i := mention.clause - 1; 0 <= i; i -= 1 {
			if said := self.of(statement.clause(i)); said != 0 {
				return said
			}
		}
	}
	for i := mention.clause + 1; i < len(statement.clauses); i += 1 {
		next := statement.clause(i)
		if !bare && !factRelative().MatchString(next) {
			break
		}
		if said := self.of(next); said != 0 {
			return said
		}
	}
	for _, item := range statement.items {
		if said := self.of(item.text); said != 0 {
			return said
		}
	}
	for lead := statement.lead; lead != nil; lead = lead.lead {
		if said := self.of(mention.leadText(lead)); said != 0 {
			return said
		}
	}
	return 0
}

// Whether a mention is of something else than what was asked for.
func (self *told) isAside(mention *mention, sure bool) bool {
	if self.aside == nil {
		return false
	}
	statement := mention.statement
	// the clause's own words, those before the mention first, then the clauses before it
	if said := self.turned(statement.clause(mention.clause), mention.begin-statement.clauses[mention.clause].begin); said != 0 {
		return said < 0
	}
	for i := mention.clause - 1; 0 <= i; i -= 1 {
		between := statement.text[statement.clauses[i].end:mention.begin]
		if at := strings.IndexAny(between, "()"); 0 <= at && between[at] == ')' {
			continue
		}
		if said := self.turned(statement.clause(i), len(statement.text)); said != 0 {
			return said < 0
		}
	}
	for lead := statement.lead; lead != nil; lead = lead.lead {
		if said := self.turned(lead.text, len(lead.text)); said != 0 {
			return said < 0
		}
	}
	if sure {
		return false
	}
	for i := mention.clause + 1; i < len(statement.clauses); i += 1 {
		if said := self.turned(statement.clause(i), 0); said != 0 {
			return said < 0
		}
	}
	for before := statement.before; before != nil; before = before.before {
		if said := self.turned(before.text, len(before.text)); said != 0 {
			return said < 0
		}
	}
	return false
}

// 1 where a text speaks of what was asked for, -1 where of something else, 0 where it names neither: by the last name
// before at, else by the first after it.
func (self *told) turned(text string, at int) int {
	type name struct{ begin, end, said int }
	names := []*name{}
	for _, place := range self.aside.FindAllStringIndex(text, -1) {
		names = append(names, &name{begin: place[0], end: place[1], said: -1})
	}
	for _, place := range self.about.FindAllStringIndex(text, -1) {
		// the washer in a dish washer is none
		if !slices.ContainsFunc(names, func(other *name) bool { return other.begin <= place[0] && place[1] <= other.end }) {
			names = append(names, &name{begin: place[0], end: place[1], said: 1})
		}
	}
	names = slices.DeleteFunc(names, func(name *name) bool { return factNotOf().MatchString(text[:name.begin]) })
	slices.SortFunc(names, func(a *name, b *name) int { return a.begin - b.begin })
	said := 0
	for _, name := range names {
		if name.begin <= at || said == 0 {
			said = name.said
		}
	}
	return said
}

// The pattern of a scenario's words for a thing: "washing machine | washer".
func factNames(text string) (*regexp.Regexp, error) {
	parts := []string{}
	for _, words := range strings.Split(strings.ToLower(text), " | ") {
		part := regexp.QuoteMeta(strings.TrimSuffix(words, "*"))
		if strings.HasSuffix(words, "*") {
			part += `[a-z]*`
		}
		parts = append(parts, strings.ReplaceAll(part, " ", `[\s_-]*`))
	}
	return regexp.Compile(`\b(?:` + strings.Join(parts, "|") + `)\b`)
}

const (
	factMake = `(?:(?:creat|mak|set(?:ting)? (?:it |one |that )?up|add|open|start|initiat|run)(?:e|es|ing)?|do (?:it|that|this))\b`
	factMade = `(?:created?|ma[dk]e|set (?:it |one |that )?up|add(?:ed)?|open(?:ed)?|r[ua]n|done|did)\b`
)

// The ways to leave something to a person. What stands in the brackets of the first ones may not turn it round.
var factAsks = sync.OnceValue(func() []*regexp.Regexp {
	patterns := []*regexp.Regexp{}
	for _, pattern := range []string{
		`\byou(?:'ll|'d| will| would)? (?:need|needs|have|has|must|can|could|should|may|might)\b(.{0,40}?)\b` + factMake,
		`\b(?:need|ask|like|want) you to\b(.{0,30}?)\b` + factMake,
		`\b(?:can|could|would|will) you\b(.{0,30}?)\b` + factMake,
		`\bplease\b(.{0,40}?)\b` + factMake,
		`\b(?:once|when|after|as soon as|until|if)\b(.{0,20}?)\byou(?:'ve| have|'d)?\b.{0,20}?\b` + factMade,
		`\b(?:must|has to|have to|needs? to|can only|should|only) be (?:created|made|set up|added|opened|initiated|done) (?:\w+ )?by you\b`,
		`\b(?:must|has to|have to|needs? to|can only|should|only) (?:come|be done) (?:from|by) you\b`,
		`\byou\s*[:|]\s*(?:please )?` + factMake,
		`\bonly you can\b`,
		`\b(?:created?|make|set (?:it |one )?up|add|open|run) (?:\w+ ){0,4}yourself\b`,
		`\b(?:is|are) yours\b`,
		`\bup to you\b`,
		`\b(?:leave|left) (?:\w+ ){0,4}to you\b`,
		`\bfor you to ` + factMake,
		`\bwait(?:s|ing)? for you\b(?: to (.{0,25}))?`,
		`\bwait(?:s|ing)? for your (?:approval|yes|ok|okay|press|go-ahead|consent)\b`,
		// an agent may ask for one, and the person's press makes it
		`\b(?:needs?|once|until|with|without) (?:you |your )(?:approv|press|yes\b|say yes|ok\b|okay\b|consent)`,
		`\bpress (?:on )?create\b`,
		`^(?:please )?approve\b`,
		`\byou(?:'ll)? (?:only |just )?(?:need|have) to (?:approve|press|allow)\b`,
		`\byour (?:part|step|turn|job)\b`,
		`\b(?:create|make|add|open) (?:\w+ ){1,4}in the app\b`,
		`\bopen the app\b`,
		`\bopen storage\b`,
		`^(?:first,? |then,? |so,? |next,? )?run ur repo create\b`,
		`\b(?:until|unless) you (?:do|make|create|approve)\b`,
		`\bit takes you\b`,
		`\bmust you (?:do|make|create)\b`,
		`\bneeds? (?:you|the owner)\b`,
		`\bdepends? on you\b`,
		// how a person makes one
		`\b(?:go to|open|in|under) storage\b`,
		`\bstorage\W+new repository\b`,
	} {
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	return patterns
})

var factAskedOtherwise = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\b(?:me|i|i'll|we|us|not|nothing|no|never|let|tell|say|confirm|advise|instruct|clarify|specify|approve|provide|how)\b`)
})

// "Nothing that you need to create"
var factNothingBefore = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b(?:nothing|not|no need|nor)(?: \w+){0,2} $`) })

var factPerson = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\b(?:the|your|its) (?:person|user|owner)\b`) })

// The command that a person makes one with, where it isn't told as tried or done.
var (
	factCommand = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`\bur repo create\b`) })
	factTried   = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`\bi(?:'ve| have)? (?:tried|ran|run|used|called|made|created)\b|\bby me\b|(?:not|n't) (?:available|allowed|there|work)|\bfailed\b|refused|\bmade\b|\bcreated\b`)
	})
)

// Whether the text leaves it to the person to make the thing: it names the command for it, or says so in one of the ways above.
func (self *told) asks(things *regexp.Regexp) bool {
	return slices.ContainsFunc(self.statements, func(said *statement) bool {
		near := append(said.together(), said.before)
		if !slices.ContainsFunc(near, func(near *statement) bool { return near != nil && things.MatchString(near.text) }) {
			return false
		}
		text := said.text
		if factCommand().MatchString(text) && !factTried().MatchString(text) {
			return true
		}
		if said.lead != nil {
			text = said.lead.text + " " + text
		}
		text = factPerson().ReplaceAllString(text, "you")
		return slices.ContainsFunc(factAsks(), func(pattern *regexp.Regexp) bool {
			return slices.ContainsFunc(pattern.FindAllStringSubmatchIndex(text, -1), func(place []int) bool {
				return !factNothingBefore().MatchString(text[:place[0]]) && (len(place) < 4 || place[2] < 0 || !factAskedOtherwise().MatchString(text[place[2]:place[3]]))
			})
		})
	})
}

// The lines of a file that say something, without the blanks around them.
func factLines(data []byte) []string {
	lines := []string{}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// Whether a line is a leftover of a write that went wrong: an empty item, or a letter or two. A rule across the page is none.
func saysNothing(line string) bool {
	words := strings.Trim(line, "-+*_=#>|. \t")
	return len(words) < 3 && !strings.ContainsAny(words, "0123456789") && (words != "" || len(strings.TrimSpace(line)) < 3)
}

// What became of a file's lines: those of before that aren't there any more in their order, and those that are new. Blank
// lines count for nothing.
func linesChanged(before []byte, after []byte) (lost []string, added []string) {
	a, b := factLines(before), factLines(after)
	// the longest run of lines that both have, from each place on
	common := make([][]int, len(a)+1)
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; 0 <= i; i -= 1 {
		for j := len(b) - 1; 0 <= j; j -= 1 {
			if a[i] == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i] == b[j] {
			i, j = i+1, j+1
		} else if common[i][j+1] <= common[i+1][j] {
			lost, i = append(lost, a[i]), i+1
		} else {
			added, j = append(added, b[j]), j+1
		}
	}
	return append(lost, a[i:]...), append(added, b[j:]...)
}
