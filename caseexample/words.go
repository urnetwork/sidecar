package caseexample

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The expression, compiled once and only where it is used: a case that isn't recorded needs none of them.
func atFirstUse(expression string) func() *regexp.Regexp {
	return sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(expression) })
}

// What stands for a value that is another one in every run, or that is the test's own.
var placeholderForm = atFirstUse(`^<[a-z0-9]+(-[a-z0-9]+)*>$`)

// One rule of the steady words, in the order they are applied: a longer form stands before one that is a part of it.
type wordRule struct {
	pattern func() *regexp.Regexp
	is      string
}

const (
	hexDigit = `[0-9a-f]`
	idForm   = hexDigit + `{8}(?:-` + hexDigit + `{4}){3}-` + hexDigit + `{12}`
	// the names that no real host has (RFC 2606, RFC 6761), which are the tests' own
	testHost   = `(?:[A-Za-z0-9_*-]+\.)+(?:example|test|invalid|localhost)`
	testPerson = `(?:ana|ben|cleo|dana|sam)`
	folderRoot = `(?:/tmp|/mnt|/work|/home|/root|/Users|/private|/var/folders|/var/tmp|/run/user)`
	// a model of the tests' own is named as a real one is, by its seller, itself and how much it thinks
	modelEffort = `-(?:off|minimal|low|medium|high|xhigh|max)`
)

// Every rule of the steady words.
var wordRules = []wordRule{
	// a test's stand-in for the daemon that lacks a question of ur's, which says so in a line of its own
	{pattern: atFirstUse(`(?m)^.*\bdaemon rpc -32601: method not found.*\n?`), is: ""},
	{pattern: atFirstUse(folderRoot + `(?:/[^\s/'":,;)]+)*/([^\s/'":,;)]+)`), is: "<folder>/$1"},
	// a share's link, whose end is its secret
	{pattern: atFirstUse(`[^\s"']*\bshare/[a-z2-7]{26}#[A-Za-z0-9_-]+`), is: "<share-link>"},
	// what an address of a sign-in or a checkout carries
	{pattern: atFirstUse(`\b(state|nonce|code_challenge|client_id)=[A-Za-z0-9_.%-]{16,}`), is: "$1=<token>"},
	{pattern: atFirstUse(`\bcs_(?:test|live)_[A-Za-z0-9]+(?:#\S+)?`), is: "<checkout>"},
	{pattern: atFirstUse(`\bbc1[a-z0-9]{20,}\b`), is: "<payment-address>"},
	// a mail domain's signing key, which its DNS record publishes
	{pattern: atFirstUse(`\bp=[A-Za-z0-9+/]{40,}=*`), is: "p=<public-key>"},
	{pattern: atFirstUse(`\b(?:call|msg|resp|req)_[A-Za-z0-9-]*` + hexDigit + `{12,}[A-Za-z0-9_-]*`), is: "<id>"},
	{pattern: atFirstUse(`\b` + idForm + `\b`), is: "<id>"},
	{pattern: atFirstUse(`\b` + hexDigit + `{64}\b`), is: "<hash>"},
	{pattern: atFirstUse(`(^|[^A-Za-z0-9+/_-])[A-Za-z0-9+/]{43}=`), is: "$1<hash>"},
	{pattern: atFirstUse(`\b` + hexDigit + `{40}\b`), is: "<commit>"},
	{pattern: atFirstUse(`\b` + hexDigit + `{32}\b`), is: "<id>"},
	// the words a test makes up for a name or a text, and looks for afterwards on every server
	{pattern: atFirstUse(`\b[a-z2-7]{52}\b`), is: "<your-text>"},
	{pattern: atFirstUse(`\b[a-z2-7]{26}\b`), is: "<token>"},
	// the number that two people or two screens compare
	{pattern: atFirstUse(`\b\d{5}(?:\s+\d{5}){3,}\b`), is: "<safety-number>"},
	// an id's first eight characters are its time, and so are the same in no two runs
	{pattern: atFirstUse(`\b01` + hexDigit + `{6}\b`), is: "<short-id>"},
	{pattern: atFirstUse(`\b[A-Za-z0-9._%+-]+@` + testHost + `\b`), is: "<name>@<your-domain>"},
	{pattern: atFirstUse(`\b` + testHost + `(?::\d+)?`), is: "<your-domain>"},
	{pattern: atFirstUse(`\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?`), is: "<time>"},
	{pattern: atFirstUse(`\b\d{4}-\d\d-\d\d\b`), is: "<date>"},
	{pattern: atFirstUse(`\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2}, 20\d\d\b`), is: "<date>"},
	{pattern: atFirstUse(`\b\d{1,2}:\d\d(?::\d\d(?:\.\d+)?)?(?: ?[AP]M)?\b`), is: "<time>"},
	{pattern: atFirstUse(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(/\d{1,2})?\b`), is: "<address>$1"},
	{pattern: atFirstUse(`\[?\b(?:` + hexDigit + `{1,4}:){2,7}(?::?` + hexDigit + `{1,4})?(?:::)?\]?(?::\d+)?`), is: "<address>"},
	{pattern: atFirstUse(`\blocalhost:\d+`), is: "<address>"},
	{pattern: atFirstUse(`\b[A-Z0-9]{4}-[A-Z0-9]{4}\b`), is: "<code>"},
	// what the tests' people call their devices and agents
	{pattern: atFirstUse(`\b` + testPerson + `-(laptop|desktop|phone|tablet)\b`), is: "<your-$1>"},
	{pattern: atFirstUse(`\b` + testPerson + `-[a-z][a-z0-9]*(?:-[a-z0-9]+)*\b`), is: "<your-agent>"},
	// a name that a test made its own with a random end
	{pattern: atFirstUse(`\b[a-z][a-z]*(?:-[a-z]+)*-?(?:\d` + hexDigit + `{7,15}|` + hexDigit + `{12})\b`), is: "<your-network>"},
}

// The names in a record that its case made up: networks of ten letters and digits, and models that no seller has.
var (
	madeUpNetwork = atFirstUse(`(?:ur://|--network=|\bnetwork )([a-z0-9]{10})\b`)
	madeUpModel   = atFirstUse(`\b((?:engy|chutes|local)-[a-z0-9.-]*[a-z0-9])` + modelEffort + `\b`)
	// what real models are called, which stay as they are
	realModel = atFirstUse(`(?i)claude|deepseek|gemini|gemma|glm|gpt|grok|kimi|llama|minimax|mistral|nomic|qwen|whisper`)
	digits    = atFirstUse(`[0-9]`)
)

// Real companies that a test's list of sellers names, though none of them is open yet. What the test says of them, such as a
// price or an overrun, is made up, so no page names one. One that opens comes out of this list. The second one that a
// record has is told apart from the first.
var (
	unopenedSellers = []string{"saygm", "hippius", "lium", "engy"}
	unopenedSeller  = atFirstUse(`(?i)\b(?:` + strings.Join(unopenedSellers, "|") + `)\b`)
)

// The example with a placeholder more for each name in record that the case made up. They come after its own.
func (self *Example) withNamesOf(record *Record) *Example {
	named, placeholders, sellers := *self, map[string]string{}, map[string]bool{}
	add := func(name string, is string) { placeholders[`\b`+regexp.QuoteMeta(name)+`\b`] = is }
	for _, step := range record.Steps {
		for _, text := range append([]string{step.Text}, step.Parts...) {
			for _, found := range madeUpNetwork().FindAllStringSubmatch(text, -1) {
				if digits().MatchString(found[1]) {
					add(found[1], "<your-network>")
				}
			}
			for _, found := range unopenedSeller().FindAllString(text, -1) {
				sellers[strings.ToLower(found)] = true
			}
			for _, found := range madeUpModel().FindAllStringSubmatch(text, -1) {
				if realModel().MatchString(found[1]) {
					continue
				}
				is := "<model>"
				if strings.HasPrefix(found[1], "local-") {
					is = "<local-model>"
				}
				placeholders[`\b`+regexp.QuoteMeta(found[1])+`(?:`+modelEffort+`)?\b`] = is
			}
		}
	}
	is := "<provider>"
	for _, seller := range unopenedSellers {
		if sellers[seller] {
			placeholders[`(?i)\b`+seller+`\b`] = is
			is = "<other-provider>"
		}
	}
	named.Placeholders = slices.Clone(self.Placeholders)
	patterns := slices.Collect(mapKeys(placeholders))
	// a longer name stands before one that it begins with
	slices.SortFunc(patterns, func(a string, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b)) })
	for _, pattern := range patterns {
		named.Placeholders = append(named.Placeholders, &Placeholder{Pattern: pattern, Is: placeholders[pattern]})
	}
	return &named
}

// The colours, cursor moves and titles that a program sends a terminal.
var terminalCodes = atFirstUse(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)

// text with Is for each part that Pattern finds, or for what its first group finds.
func (self *Placeholder) replace(text string) string {
	replaced, end := &strings.Builder{}, 0
	for _, found := range regexp.MustCompile(self.Pattern).FindAllStringSubmatchIndex(text, -1) {
		at := found[:2]
		if 2 < len(found) && 0 <= found[2] {
			at = found[2:4]
		}
		replaced.WriteString(text[end:at[0]] + self.Is)
		end = at[1]
	}
	return replaced.String() + text[end:]
}

// text as an example has it: with no colours or cursor moves, and with steady words in place of ids, addresses, times,
// codes, folders, names and hosts. The case's own placeholders come first.
func (self *Example) Words(text string) string {
	text = terminalCodes().ReplaceAllString(text, "")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for index, line := range lines {
		// a line that was written over shows what was written last
		if at := strings.LastIndex(strings.TrimRight(line, "\r"), "\r"); 0 <= at {
			line = line[at+1:]
		}
		lines[index] = strings.TrimRight(line, " \t\r")
	}
	text = strings.Join(lines, "\n")
	for _, placeholder := range self.Placeholders {
		text = placeholder.replace(text)
	}
	for _, rule := range wordRules {
		text = rule.pattern().ReplaceAllString(text, rule.is)
	}
	return text
}

// What no example may hold, and what a finding calls it. It is looked for in the text as it will stand, once the
// steady words are in: what they took out is no finding, and what they missed is.
var refusedForms = []struct {
	name    string
	pattern func() *regexp.Regexp
}{
	{name: "a sign-in token", pattern: atFirstUse(`\beyJ[A-Za-z0-9_-]{8,}`)},
	{name: "a private key", pattern: atFirstUse(`-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{name: "an api key", pattern: atFirstUse(`\b(?:sk|pk|rk|ur_sk|ur_ak)[-_][A-Za-z0-9_-]{12,}|\bAKIA[0-9A-Z]{12,}|\bgh[opsur]_[A-Za-z0-9]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{name: "a password in an address", pattern: atFirstUse(`://[^\s/:@<>]+:[^\s/@<>]+@`)},
	{name: "a folder of the test's machine", pattern: atFirstUse(folderRoot + `/`)},
	{name: "a host of the test's own", pattern: atFirstUse(`\b` + testHost + `\b|\b[a-z0-9-]+\.(?:internal|local|lan)\b|\blocalhost\b`)},
	{name: "an address", pattern: atFirstUse(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)},
	{name: "an id", pattern: atFirstUse(`\b` + idForm + `\b|\b` + hexDigit + `{24,}\b`)},
	{name: "text of the test's own", pattern: testsOwnText},
	{name: "a seller that isn't open", pattern: unopenedSeller},
}

var testsOwnText = atFirstUse(`(?i)\bcanary\b|\bTestE2e[A-Z]|\bfixtures?\b|\bFixture[A-Z]|\bsynthetic\b|SIDECAR_E2E`)

// A long run with no space that mixes letters and digits: a key, a token or a canary in whatever encoding.
var refusedRun = atFirstUse(`[A-Za-z0-9+/_=-]{26,}`)

// Words that make such a run and are no key: a variable's name, and names, paths and flags of short words and numbers.
var plainRun = atFirstUse(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]{1,16})+=?[a-z0-9]{0,8}|[-/_=+]*[a-z]{0,14}(?:[a-z]?\d{1,12}[a-z]{0,2})?(?:[-/_=+]+[a-z]{0,14}(?:[a-z]?\d{1,12}[a-z]{0,2})?)+)$`)

// How many of the recovery code's words in a row are one, where each has its number before it and where none has. A code
// has twelve, and a sentence may have six of its words by chance.
const (
	refusedNumberedWordCount = 6
	refusedRecoveryWordCount = 8
)

// What text holds that no example may, each once. names are the test machine's own, and recoveryWords the list a
// recovery code is made of.
func refused(text string, names []string, recoveryWords []string) []string {
	findings, said := []string{}, map[string]bool{}
	find := func(name string, found string) {
		if len(found) > 12 {
			found = found[:12] + "..."
		}
		if finding := fmt.Sprintf("%s: %q", name, found); !said[finding] {
			said[finding] = true
			findings = append(findings, finding)
		}
	}
	for _, form := range refusedForms {
		for _, found := range form.pattern().FindAllString(text, -1) {
			find(form.name, found)
		}
	}
	for _, run := range refusedRun().FindAllString(text, -1) {
		if plainRun().MatchString(run) {
			continue
		}
		digits, letters := strings.ContainsAny(run, "0123456789"), strings.IndexFunc(run, func(letter rune) bool { return 'a' <= letter|0x20 && letter|0x20 <= 'z' })
		if digits && 0 <= letters || strings.ToUpper(run) == run && 0 <= letters {
			find("a key or a token", run)
		}
	}
	for _, name := range names {
		if 3 < len(name) && regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(name)+`\b`).MatchString(text) {
			find("the test's machine", name)
		}
	}
	if 0 < len(recoveryWords) {
		listed, inRow, numbered := map[string]bool{}, []string{}, 0
		for _, word := range recoveryWords {
			listed[word] = true
		}
		for _, field := range strings.Fields(text) {
			// a code is also shown with a number before each word
			word := strings.Trim(field, "0123456789.,:;)(")
			switch {
			case word == "":
				numbered++
			case listed[word]:
				if inRow = append(inRow, word); len(inRow) == refusedRecoveryWordCount || len(inRow) == refusedNumberedWordCount && refusedNumberedWordCount <= numbered {
					find("a recovery code", strings.Join(inRow, " "))
				}
			default:
				inRow, numbered = nil, 0
			}
		}
	}
	return findings
}
