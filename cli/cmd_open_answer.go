// What a person answers about a file (DESIGN-UI.md CN15, CN16). At the shell a question takes a line, as any command's
// does. In the console each key keeps the one meaning it has everywhere in it, so the answer is read key by key.
package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// Escape at a question returns to the prompt with nothing chosen.
var errUrFilePrompt = errors.New("back to the prompt")

// The line of an answer so far.
type urFileAnswer struct {
	text []rune
}

// Takes one key and answers what the terminal echoes. Only Enter finishes the answer, and Ctrl-C clears it as it
// clears any prompt.
func (self *urFileAnswer) key(key rune) (echo string, done bool, err error) {
	switch key {
	case 3:
		for _, typed := range slices.Backward(self.text) {
			echo += urFileErase(typed)
		}
		self.text = nil
	case 4:
		return "", true, errUrFileDetach
	case 27:
		return "", true, errUrFilePrompt
	case '\r', '\n':
		return "", true, nil
	case 8, 127:
		if last := len(self.text) - 1; 0 <= last {
			echo = urFileErase(self.text[last])
			self.text = self.text[:last]
		}
	default:
		if !unicode.IsControl(key) {
			self.text = append(self.text, key)
			echo = urSearchSafe(string(key))
		}
	}
	return echo, false, nil
}

// Takes back the cells of one echoed character.
func urFileErase(typed rune) string {
	return strings.Repeat("\b \b", urHarnessConsoleRuneColumns(typed))
}

// Asks a question and reads its answer. The error in the console says where the person went instead: errUrFilePrompt
// or errUrFileDetach.
func (self *urFileEditor) ask(ctx context.Context, question string) (string, error) {
	line := func() (string, error) {
		fmt.Fprint(self.tty, question)
		return self.tty.readLine()
	}
	if !self.console {
		return line()
	}
	reader, input, _, err := urFileSurface(self.tty)
	if err != nil {
		// a terminal without raw keys still answers by the line
		return line()
	}
	raw, err := term.MakeRaw(input)
	if err != nil {
		return "", err
	}
	defer term.Restore(input, raw)
	// the keys mean what they mean from the moment the question shows
	fmt.Fprint(self.tty, strings.ReplaceAll(question, "\n", "\r\n"), urConsoleEnablePaste)
	defer fmt.Fprint(self.tty, urConsoleDisablePaste, "\r\n")
	answer := &urFileAnswer{}
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		key, _, err := reader.ReadRune()
		if err != nil {
			return "", err
		}
		keys := []rune{key}
		if key == 27 {
			switch sequence := urFileEscape(reader); sequence {
			case "":
			case "[200~":
				// pasted text never answers by itself, whatever keys it holds
				body, err := urFilePaste(reader, sidecar.DefaultHarnessConsoleSettings().DraftByteCount)
				if err != nil {
					return "", err
				}
				keys = slices.DeleteFunc(body, unicode.IsControl)
			default:
				continue
			}
		}
		if key == 3 {
			self.clearPrompt(ctx)
		}
		for _, key := range keys {
			echo, done, err := answer.key(key)
			if done {
				return string(answer.text), err
			}
			fmt.Fprint(self.tty, echo)
		}
	}
}

// Ctrl-C's one meaning in the console: the text kept for the prompt goes, and the file and its draft stay. A daemon
// that did not take it leaves the text for the next Ctrl-C.
func (self *urFileEditor) clearPrompt(ctx context.Context) {
	if self.clear != nil && self.clear(context.WithoutCancel(ctx)) == nil {
		self.clear = nil
	}
}

// Drops the prompt text the daemon keeps for the console's next window, where it is still this agent's.
func (self *urCli) clearConsoleDraft(ctx context.Context, network, agent string) error {
	var held urHarnessConsoleSession
	if err := self.callDaemon(ctx, urHarnessConsoleSessionMethod, &urHarnessConsoleSessionParams{Network: network}, true, &held); err != nil {
		return err
	}
	if held.Agent != agent || held.Draft == "" {
		return nil
	}
	save := &urHarnessConsoleSession{Agent: held.Agent, Run: held.Run, Task: held.Task}
	return self.callDaemon(ctx, urHarnessConsoleSessionMethod, &urHarnessConsoleSessionParams{Network: network, Save: save}, true, nil)
}
