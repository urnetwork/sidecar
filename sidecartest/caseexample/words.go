package caseexample

import (
	"fmt"
	"regexp"
	"strings"
)

// What stands for a value that is another one in every run, or that is the test's own.
var placeholderForm = regexp.MustCompile(`^<[a-z0-9]+(-[a-z0-9]+)*>$`)

// One rule of the steady words, in the order they are applied: a longer form stands before one that is a part of it.
type wordRule struct {
	pattern *regexp.Regexp
	is      string
}

const (
	hexDigit = `[0-9a-f]`
	idForm   = hexDigit + `{8}(?:-` + hexDigit + `{4}){3}-` + hexDigit + `{12}`
	// the names that no real host has (RFC 2606, RFC 6761), which are the tests' own
	testHost   = `(?:[A-Za-z0-9_*-]+\.)+(?:example|test|invalid|localhost)`
	folderRoot = `(?:/tmp|/mnt|/home|/root|/Users|/private|/var/folders|/var/tmp|/run/user)`
)

var wordRules = []wordRule{
	{regexp.MustCompile(folderRoot + `(?:/[^\s/'":,;)]+)*/([^\s/'":,;)]+)`), "<folder>/$1"},
	// a share's link, whose end is its secret
	{regexp.MustCompile(`[^\s"']*\bshare/[a-z2-7]{26}#[A-Za-z0-9_-]+`), "<share-link>"},
	{regexp.MustCompile(`\b` + idForm + `\b`), "<id>"},
	{regexp.MustCompile(`\b` + hexDigit + `{64}\b`), "<hash>"},
	{regexp.MustCompile(`\b` + hexDigit + `{40}\b`), "<commit>"},
	{regexp.MustCompile(`\b` + hexDigit + `{32}\b`), "<id>"},
	// the words a test makes up for a name or a text, and looks for afterwards on every server
	{regexp.MustCompile(`\b[a-z2-7]{52}\b`), "<your-text>"},
	{regexp.MustCompile(`\b[a-z2-7]{26}\b`), "<token>"},
	// the number that two people or two screens compare
	{regexp.MustCompile(`\b\d{5}(?:\s+\d{5}){3,}\b`), "<safety-number>"},
	// an id's first eight characters are its time, and so are the same in no two runs
	{regexp.MustCompile(`\b01` + hexDigit + `{6}\b`), "<short-id>"},
	{regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@` + testHost + `\b`), "<name>@<your-domain>"},
	{regexp.MustCompile(`\b` + testHost + `(?::\d+)?`), "<your-domain>"},
	{regexp.MustCompile(`\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?`), "<time>"},
	{regexp.MustCompile(`\b\d{4}-\d\d-\d\d\b`), "<date>"},
	{regexp.MustCompile(`\b\d{1,2}:\d\d(?::\d\d(?:\.\d+)?)?(?: ?[AP]M)?\b`), "<time>"},
	{regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(/\d{1,2})?\b`), "<address>$1"},
	{regexp.MustCompile(`\[?\b(?:` + hexDigit + `{1,4}:){2,7}(?::?` + hexDigit + `{1,4})?(?:::)?\]?(?::\d+)?`), "<address>"},
	{regexp.MustCompile(`\blocalhost:\d+`), "<address>"},
	{regexp.MustCompile(`\b[A-Z0-9]{4}-[A-Z0-9]{4}\b`), "<code>"},
	// a name that a test made its own with a random end
	{regexp.MustCompile(`\b[a-z][a-z]*(?:-[a-z]+)*-?(?:\d` + hexDigit + `{7,15}|` + hexDigit + `{12})\b`), "<your-network>"},
}

var terminalCodes = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]`)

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
	text = terminalCodes.ReplaceAllString(text, "")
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
		text = rule.pattern.ReplaceAllString(text, rule.is)
	}
	return text
}

// What no example may hold, and what a finding calls it. It is looked for in the text as it will stand, once the
// steady words are in: what they took out is no finding, and what they missed is.
var refusedForms = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"a sign-in token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY`)},
	{"an api key", regexp.MustCompile(`\b(?:sk|pk|rk|ur_sk|ur_ak)[-_][A-Za-z0-9_-]{12,}|\bAKIA[0-9A-Z]{12,}|\bgh[opsur]_[A-Za-z0-9]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}`)},
	{"a password in an address", regexp.MustCompile(`://[^\s/:@<>]+:[^\s/@<>]+@`)},
	{"a folder of the test's machine", regexp.MustCompile(folderRoot + `/`)},
	{"a host of the test's own", regexp.MustCompile(`\b` + testHost + `\b|\b[a-z0-9-]+\.(?:internal|local|lan)\b|\blocalhost\b`)},
	{"an address", regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)},
	{"an id", regexp.MustCompile(`\b` + idForm + `\b|\b` + hexDigit + `{24,}\b`)},
	{"text of the test's own", regexp.MustCompile(`(?i)\bcanary\b|\bTestE2e[A-Z]|\bfixture\b|\bsynthetic\b|SIDECAR_E2E`)},
}

// A long run with no space that mixes letters and digits: a key, a token or a canary in whatever encoding.
var refusedRun = regexp.MustCompile(`[A-Za-z0-9+/_=-]{26,}`)

// How many of the recovery code's words in a row are one. A code has twelve.
const refusedRecoveryWordCount = 6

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
		for _, found := range form.pattern.FindAllString(text, -1) {
			find(form.name, found)
		}
	}
	for _, run := range refusedRun.FindAllString(text, -1) {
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
		listed, inRow := map[string]bool{}, []string{}
		for _, word := range recoveryWords {
			listed[word] = true
		}
		for _, field := range strings.Fields(text) {
			// a code is also shown with a number before each word
			word := strings.Trim(field, "0123456789.,:;)(")
			switch {
			case word == "":
			case listed[word]:
				if inRow = append(inRow, word); len(inRow) == refusedRecoveryWordCount {
					find("a recovery code", strings.Join(inRow, " "))
				}
			default:
				inRow = nil
			}
		}
	}
	return findings
}
