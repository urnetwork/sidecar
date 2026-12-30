// The controlling terminal, where a person types a pass or confirms (§5.9's Pass, D-CORE-13): /dev/tty on Unix and
// the console on Windows, never stdin, argv or the environment, which an agent driving ur could fill. A pass is read
// with echo off and approves nothing: it only opens U (owner decisions 47, 75). A confirmation is what a Confirm
// method's call carries as ur_confirmed, which any same-uid process can forge (owner decision 47's residual).
//
// What a question quotes, a file's path, a device's or a repo's name, a person's address, a daemon's reason, was
// written by another member, an agent or a server. So the terminal takes no control of theirs (urTerminalText): with
// one a path could move the cursor over the line that says what is destroyed, and the person would answer another
// question than the one asked. A view that draws the screen itself cleans each text it is given (urFileSurface).

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// The longest line read from the terminal: far past any pass a person types, so a stuck input cannot hold memory.
const urTtyMaxLineByteCount = 4 * 1024

// text as a terminal may show it: every control character but the newline and the tab, and every bidi control, left
// out, and a byte that is not UTF-8 as U+FFFD.
func urTerminalText(text string) string {
	if !strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && r != '\t' && urSearchUnsafeRune(r) }) && utf8.ValidString(text) {
		return text
	}
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && urSearchUnsafeRune(r) {
			return -1
		}
		return r
	}, text)
}

// p written to file as a terminal may show it, or as it is where a view draws the screen itself. Counts p as written
// whole, as a writer answers for what it was given.
func writeUrTerminal(file io.Writer, p []byte, drawn bool) (int, error) {
	if drawn {
		return file.Write(p)
	}
	if _, err := io.WriteString(file, urTerminalText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// No terminal to ask: ur will not read a pass or a confirmation anywhere else.
var errUrNoTty = errors.New("this needs a terminal: ur reads a pass or a confirmation only from /dev/tty")

// The controlling terminal, opened for one question.
type urTty interface {
	io.Writer
	// Asks prompt with echo already off, so an answer typed or pasted the moment it shows is never displayed, then
	// one line without its newline. The caller zeroes it.
	readSecretLine(prompt string) ([]byte, error)
	// One line without its newline, echoed.
	readLine() (string, error)
	Close() error
}

// A pass from the terminal, prompt first, echo off. Never stdin: with no terminal this fails (errUrNoTty). An empty
// pass is refused. The caller zeroes what it answers.
func readPassFromTty(cli *urCli, prompt string) ([]byte, error) {
	pass, err := readPassOrNoneFromTty(cli, prompt)
	if err == nil && len(pass) == 0 {
		return nil, errors.New("no pass was typed")
	}
	return pass, err
}

// readPassFromTty where Enter alone answers that there is no pass yet.
func readPassOrNoneFromTty(cli *urCli, prompt string) ([]byte, error) {
	tty, err := cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	pass, err := tty.readSecretLine(prompt)
	fmt.Fprint(tty, "\n")
	if err != nil {
		return nil, err
	}
	return pass, nil
}

// A yes or no from the terminal, for a Confirm method (D-CORE-13): true only for y or yes.
func confirmOnTty(cli *urCli, question string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s [y/N] ", question)
	answer, err := tty.readLine()
	if err != nil {
		return false, err
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

// A question whose answer the person gives, a yes or a no: anything else asks again.
func askOnTty(cli *urCli, question string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	for {
		fmt.Fprintf(tty, "%s [y/n] ", question)
		answer, err := tty.readLine()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
	}
}

// The person's next line at the terminal, waited for as long as they take. wait, nil for none, waits until there is one.
func awaitTtyLine(reader *bufio.Reader, wait func() error) ([]byte, error) {
	return sidecar.AwaitPerson("your answer at the terminal", func() ([]byte, error) {
		if wait != nil && reader.Buffered() == 0 {
			if err := wait(); err != nil {
				return nil, err
			}
		}
		return readTtyLine(reader)
	})
}

// One line from reader, at most urTtyMaxLineByteCount bytes, without its line ending.
func readTtyLine(reader *bufio.Reader) ([]byte, error) {
	line := []byte{}
	for {
		b, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && 0 < len(line) {
				return line, nil
			}
			clear(line)
			return nil, err
		}
		if b == '\n' {
			return bytes.TrimSuffix(line, []byte{'\r'}), nil
		}
		if urTtyMaxLineByteCount <= len(line) {
			clear(line)
			return nil, errors.New("the line is too long")
		}
		line = append(line, b)
	}
}
