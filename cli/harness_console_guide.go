// Formats the signed English full welcome as a local transcript document.

package cli

import "strings"

// The full welcome from the signed UI-34 and compute CO-62 designs, and under it how to work with tools (CO-257).
const urHarnessConsoleFullGuide = `Get more from your AI

  Mentor                    Pair a stronger model with a lesser one: it checks the work, at a small cost.   Model › Add a mentor
  Focus on delivery           Results are checked before they count, and retried with what went wrong.       built in
  Mix and match models        Use any model, local, remote or in verified hardware, and switch any time.     Model
  Coordinate across harnesses Hand work to agents on your other machines and harnesses.                      Harness, Agents, @name
  Private tools, built in     Encrypted files, mail and calendar your agents use, at no extra charge.        built in

Say what you want done, and your agent picks the tools

  Just ask                    "What did we spend on the garden in May?", "Tell Dana that Friday works"       here
  Your yes comes first        when it mails someone new, publishes or buys. It looks things up by itself.    Needs you
  Your files                  are under /evs, such as /evs/house. It edits them, and old versions stay.      /open
  Your own commands           run in another terminal: ur bash "ls /evs/house", or ur bash for a shell.      ur bash
  Tools and help              ur -h lists every command. Your agent knows its own: ask what it can do.       /help

↓ pills · Esc prompt · Ctrl-C clear · Ctrl-R search · Ctrl-D leave · /guide
`

// The welcome of a console whose guide is set to short.
const urHarnessConsoleShortGuide = "Get more from your AI · /guide\n" +
	"Say what you want done · it asks before it mails someone new, publishes or buys\n"

// Reflows each overflowing row at word boundaries using the Console's cell widths. Two spaces keep a row's topic, its
// explanation and its place apart.
func urHarnessConsoleGuideDocument(columns int) string {
	columns = max(1, columns)
	var document strings.Builder
	for line := range strings.SplitSeq(strings.TrimSuffix(urHarnessConsoleFullGuide, "\n"), "\n") {
		if urHarnessConsoleColumns(line) <= columns {
			document.WriteString(line)
			document.WriteByte('\n')
			continue
		}

		var units []string
		// The units that begin a part of a row of topics.
		parts := map[int]bool{}
		switch {
		case strings.HasPrefix(line, "  "):
			// Keep the signed row spacing when the guide reflows.
			explanationStart := 30
			if strings.HasPrefix(line, "  Mentor ") {
				explanationStart = 28
			}
			topic := strings.TrimSpace(line[:explanationStart])
			explanation, destination, _ := strings.Cut(line[explanationStart:], "  ")
			units = append([]string{topic}, strings.Fields(explanation)...)
			parts[1], parts[len(units)] = true, true
			units = append(units, strings.TrimLeft(destination, " "))
		case strings.Contains(line, " · "):
			// Each key and its action fit together independently of the separators.
			for shortcut := range strings.SplitSeq(line, " · ") {
				if len(units) != 0 {
					units = append(units, "·")
				}
				units = append(units, shortcut)
			}
		default:
			units = strings.Fields(line)
		}

		rowColumns := 0
		for i, unit := range units {
			words := []string{unit}
			if urHarnessConsoleColumns(unit) > columns {
				words = strings.Fields(unit)
			}
			for j, word := range words {
				wordColumns := urHarnessConsoleColumns(word)
				if rowColumns != 0 {
					space := " "
					if parts[i] && j == 0 {
						space = "  "
					}
					if rowColumns+len(space)+wordColumns > columns {
						document.WriteByte('\n')
						rowColumns = 0
					} else {
						document.WriteString(space)
						rowColumns += len(space)
					}
				}
				if wordColumns > columns {
					rows := urHarnessConsoleWrap(word, columns)
					document.WriteString(strings.Join(rows, "\n"))
					rowColumns = urHarnessConsoleColumns(rows[len(rows)-1])
				} else {
					document.WriteString(word)
					rowColumns += wordColumns
				}
			}
		}
		document.WriteByte('\n')
	}
	return document.String()
}
