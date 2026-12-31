// Package calc is ur calc (CO-270): Excel formulas for files, a subset of Excel and more. It stands by itself and knows nothing
// of networks: who runs it gives it files by their names (Files) and what is piped in.
//
//	promise  a formula that it takes gives the answer that Excel gives. What would give another, or has two readings, isn't
//	         taken, and the answer says how each is written. It never guesses at a number
//	numbers  exact decimals (package decimal). What can't be exact is reckoned with 50 digits and shown with 15, as Excel does
//	tables   a file or an input is read by its content: what parts its cells, whether it has a header, how its numbers are
//	         written. Row 1 is the header, as in a spreadsheet
//	answers  the number alone on standard output, or a table with its header. What the caller should know beside it, cells
//	         that hold no number or the rows of each of several files, on standard error. All of it with --json
//	limits   Settings: length, depth, digits, rows, time. No code is run, and nothing is read but what the call names
//
// lexer.go and parser.go read an expression, evaluate.go, functions*.go and days.go reckon it, table.go and sheet.go read tables,
// words.go tells files and options from the expression, answer.go writes what comes of it.
package calc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/ownline"
)

const (
	statusFailed = 1
	statusUsage  = 2
)

// The files that a call may name.
type Files interface {
	// What a word names. A name that is nothing's is a File that isn't there.
	Find(ctx context.Context, word string) (*File, error)
	Open(ctx context.Context, name string) (io.ReadCloser, error)
}

type File struct {
	// As answers name it, and as Open takes it.
	Name     string
	IsThere  bool
	IsFolder bool
	// Of a file that isn't there, the names of those in the folder that it would be in.
	Neighbours []string
}

type Args struct {
	Words []string
	Files Files
	// Nil where nothing is piped in. It is read only for an expression that needs a table, or for want of one.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Whether the first of a table's rows names its columns, and whether the content tells that at all: the rule that all of
	// ur's tools go by, sidecar.ToolTableHasHeader, which this package can't depend on. With nil no table's content tells it.
	HasHeader func(rows [][]string) (named bool, told bool)
	// The time now in the zone whose day TODAY is, nil for the device's own.
	Now func() time.Time
	// That zone as a sentence has it, with whose it is: "America/Chicago, the network's time zone". Nil, or "", for its name
	// alone.
	ZoneText func() string
	// Hears of a table that was written to Stdout (printed.go), nil for nobody.
	Printed func(table *Printed)
	// What the answers call it, "ur calc" for "".
	Name string
	// Nil for the defaults.
	Settings *Settings
}

// Runs one call and answers its status: 0, 1 for what can't be reckoned or read, 2 for a call that it doesn't take.
func Run(ctx context.Context, args *Args) int {
	settings := args.Settings
	if settings == nil {
		settings = DefaultSettings()
	}
	ctx, cancel := context.WithTimeout(ctx, settings.Timeout)
	defer cancel()
	run := &run{args: args, settings: settings}
	if err := run.run(ctx); err != nil {
		return run.say(err)
	}
	return 0
}

type run struct {
	args     *Args
	settings *Settings
	options  *options
	sheet    *sheet
	// The files that were read, "" for the standard input.
	names []string
	// The standard input was read as a table.
	isPiped bool
}

// Says why there is no answer, with what there is instead.
func (self *run) say(err error) int {
	name := self.args.Name
	if name == "" {
		name = "ur calc"
	}
	status := statusUsage
	wants, given := (*wantsTable)(nil), (*problem)(nil)
	switch {
	case errors.As(err, &given):
		fmt.Fprintf(self.args.Stderr, "%s: %s\n", name, err)
		if given.listsColumns && self.sheet != nil {
			fmt.Fprintf(self.args.Stderr, "columns: %s\n", self.sheet.list())
		}
		if given.listsFunctions {
			fmt.Fprintf(self.args.Stderr, "%s\n", listing())
		}
	case errors.As(err, &wants):
		fmt.Fprintf(self.args.Stderr, "%s: %s\n", name, err)
	default:
		status = statusFailed
		failed := (*failure)(nil)
		if errors.As(err, &failed) {
			if failed.code == failureUnclear {
				fmt.Fprintf(self.args.Stderr, "%s: %s\n", name, failed.text)
				return statusUsage
			}
			fmt.Fprintf(self.args.Stderr, "%s: %s (%s)\n", name, failed.text, failed.code)
			break
		}
		fmt.Fprintf(self.args.Stderr, "%s: %s\n", name, err)
	}
	return status
}

func (self *run) run(ctx context.Context) error {
	if len(self.args.Words) == 1 && (self.args.Words[0] == "--help" || self.args.Words[0] == "-h" || self.args.Words[0] == "help") {
		_, err := io.WriteString(self.args.Stdout, Help())
		return err
	}
	options, err := self.read(ctx)
	if err != nil {
		return err
	}
	self.options = options
	if len(options.files) != 0 {
		if err := self.open(ctx, options.files); err != nil {
			return err
		}
	}
	text := options.expression
	if text == "" {
		return self.withoutExpression()
	}
	if by := strings.Join(options.by, ", "); strings.Contains(by, "(") && !strings.Contains(text, ";") {
		// --by month(day): what stands after by in an expression can be reckoned
		text, options.by = text+" by "+by, nil
	}
	if options.where != "" {
		if strings.Contains(text, ";") {
			return refuse("--where is for one expression. Put a where at the end of each")
		}
		text += " where " + options.where
	}
	statements, err := parse(text, self.sheet, self.settings)
	wants := (*wantsTable)(nil)
	needs := errors.As(err, &wants) || err == nil && len(options.by) != 0
	if self.sheet == nil && self.args.Stdin != nil && (needs || err == nil && slices.ContainsFunc(statements, func(one *statement) bool { return one.saysColumn })) {
		if err := self.open(ctx, []string{standardInput}); err != nil {
			return err
		}
		if len(self.sheet.rows) == 0 && self.sheet.tables[0].header == nil {
			// nothing came
			self.sheet = nil
		} else {
			statements, err = parse(text, self.sheet, self.settings)
		}
	}
	if self.sheet == nil && needs && err == nil {
		return refuse("--by parts a table's rows, and no table is given. Name its file after the expression, or pipe it in")
	}
	if errors.As(err, &wants) && wants.unknown != nil {
		return wants.unknown
	}
	if err != nil {
		return self.hinted(err)
	}
	if len(statements) == 0 {
		return self.withoutExpression()
	}
	return self.answer(ctx, text, statements)
}

// A * that the shell made the names of files of is the likely cause of a call that has files and no sense.
func (self *run) hinted(err error) error {
	if given := (*problem)(nil); errors.As(err, &given) && 1 < len(self.options.files) && 1 < self.options.wordCount && strings.HasPrefix(given.text, "nothing stands between") {
		copied := *given
		copied.text += ". A * outside of quotes is the names of the folder's files: put the expression in quotes"
		return &copied
	}
	return err
}

// The name of the standard input among the files.
const standardInput = "-"

// A call that says no expression: bc's way, with it on standard input, or a table that waits for one.
func (self *run) withoutExpression() error {
	if self.sheet != nil {
		text := "say what to reckon, as in: ur calc 'sum(" + self.sheet.example() + ")'"
		if len(self.options.files) != 0 {
			text += " " + self.options.files[0]
		}
		return &problem{text: text, listsColumns: true}
	}
	return refuse("say what to reckon, as in: ur calc '8.40 + 21.60', or ur calc 'sum(price)' orders.csv. ur calc --help has more")
}

// A column to give an example with: the first with numbers.
func (self *sheet) example() string {
	for i := range self.columns {
		if 0 < self.load(i).numberCount {
			return self.title(i)
		}
	}
	return "A"
}

// Reads the files, or the standard input, as one table.
func (self *run) open(ctx context.Context, names []string) error {
	tables, left := []*table{}, self.settings.TableByteCount
	for _, name := range names {
		var reader io.Reader = self.args.Stdin
		shown := ""
		if name != standardInput {
			file, err := self.args.Files.Open(ctx, name)
			if err != nil {
				return fmt.Errorf("%s: %w", ownline.Name(name), err)
			}
			defer file.Close()
			reader, shown = file, name
		} else {
			self.isPiped = true
		}
		data := []byte{}
		if reader != nil {
			var err error
			if data, err = io.ReadAll(io.LimitReader(reader, int64(left)+1)); err != nil {
				return fmt.Errorf("%s: %w", ownline.Name(name), err)
			}
		}
		if left -= len(data); left < 0 {
			return refuse("the tables are larger than %d MB together", self.settings.TableByteCount/1024/1024)
		}
		one, err := readTable(shown, data, self.options.form, self.settings)
		if err != nil {
			return err
		}
		tables = append(tables, one)
	}
	var err error
	self.sheet, err = newSheet(tables, self.options.form.mark, self.settings)
	return err
}
