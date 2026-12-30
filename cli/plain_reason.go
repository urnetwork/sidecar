// The numbers of the project's own papers never reach a person: ur's texts hold none (TestUrTextsHoldNoPaperNumbers),
// and an error that comes up from the core loses the ones it names in brackets before ur prints it.
package cli

import (
	"regexp"
	"strings"
)

// A paper's mark: a section (§9.10), or a question's or a decision's number (Q-BAL-13, QD-1772, D-CORE-23, CO-43).
var urPaperMark = regexp.MustCompile(`(?:C|S)?§§?\s?[0-9]+(?:\.[0-9]+)*|§|\bQ-[A-Z]+-[0-9]+\b|\bQD-[0-9]+\b|\bD-[A-Z]+-[0-9]+\b|\bCO-[0-9]+\b`)

var (
	// A bracket with no other bracket in it, and the space before it.
	urPaperBracket = regexp.MustCompile(`\s*\([^()]*\)`)
	// What says that a refusal came over the daemon's own protocol, and its number there.
	urRpcCode = regexp.MustCompile(`\bdaemon rpc -[0-9]+: `)
	// A paper's file name, which stands only beside its marks.
	urPaperName = regexp.MustCompile(`\b(?:DESIGN|SCHEMA)(?:-[A-Z]+)*(?:\.md)?\b|\bRFC [0-9]+\b`)
)

// reason without the paper marks it holds in brackets, and without the numbers of the daemon's protocol: a bracket of
// marks alone goes whole, one that says more keeps what it says. Everything else stands as it came.
func urPlainReason(reason string) string {
	reason = urRpcCode.ReplaceAllString(reason, "")
	return urPaperBracket.ReplaceAllStringFunc(reason, func(bracket string) string {
		if !urPaperMark.MatchString(bracket) {
			return bracket
		}
		start := strings.IndexByte(bracket, '(')
		parts := []string{}
		for _, part := range strings.FieldsFunc(bracket[start+1:len(bracket)-1], func(r rune) bool { return r == ',' || r == ';' }) {
			if urPaperMark.MatchString(part) {
				part = urPaperName.ReplaceAllString(urPaperMark.ReplaceAllString(part, ""), "")
				if words := strings.Fields(part); len(words) < 3 {
					// "see §9.10", "§9.10's": nothing but the reference
					continue
				}
			}
			if part = strings.Join(strings.Fields(part), " "); part != "" {
				parts = append(parts, part)
			}
		}
		if len(parts) == 0 {
			return ""
		}
		return bracket[:start] + "(" + strings.Join(parts, ", ") + ")"
	})
}

// An error whose text is a person's, with the error itself still in it.
type urPlainError struct {
	err error
}

func (self *urPlainError) Error() string { return urPlainReason(self.err.Error()) }

func (self *urPlainError) Unwrap() error { return self.err }
