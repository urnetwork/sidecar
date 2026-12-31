package calc

import (
	"cmp"
	"context"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/urnetwork/sidecar/ownline"
)

// A call's words, told apart.
type options struct {
	expression string
	// How many words the expression was.
	wordCount int
	files     []string
	// The word that each of them was named by.
	fileWords map[string]string
	by        []string
	as        string
	where     string
	isJson    bool
	form      tableForm
}

// The endings of files that hold tables, by which a word is a file's name even where there is no such file.
var tableEndings = []string{".csv", ".tsv", ".tab", ".txt", ".md", ".json", ".jsonl", ".ndjson", ".xlsx", ".xls", ".ods"}

const optionsText = "options: --by <columns> --where <condition> --as <name> --header --no-header --separator <, ; tab none> --decimal <. or ,> --json"

func (self *run) read(ctx context.Context) (*options, error) {
	made := &options{fileWords: map[string]string{}, form: tableForm{hasHeader: self.args.HasHeader}}
	words, asFile := []string{}, false
	given := self.args.Words
	for i := 0; i < len(given); i++ {
		word := given[i]
		if asFile || !strings.HasPrefix(word, "--") || len(word) == 2 {
			if word == "--" && !asFile {
				asFile = true
				continue
			}
			words = append(words, word)
			continue
		}
		name, value, hasValue := strings.Cut(word, "=")
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if i += 1; len(given) <= i {
				return "", refuse("%s wants a word after it", name)
			}
			return given[i], nil
		}
		var err error
		switch name {
		case "--by", "--group-by", "--groupby", "--group":
			if value, err = next(); err == nil {
				made.by = append(made.by, partNames(value)...)
			}
		case "--where", "--filter":
			made.where, err = next()
		case "--as":
			made.as, err = next()
		case "--json":
			made.isJson = true
		case "--header", "--no-header":
			header := name == "--header"
			made.form.header = &header
		case "--separator", "--delimiter":
			if value, err = next(); err != nil {
				break
			}
			known := map[string]string{",": ",", "comma": ",", ";": ";", "semicolon": ";", "tab": "\t", "\t": "\t", `\t`: "\t", "|": "|", "none": "none"}[strings.ToLower(value)]
			if known == "" {
				return nil, refuse("--separator is one of , ; tab | none")
			}
			made.form.separator = known
		case "--decimal":
			if value, err = next(); err == nil && value != "." && value != "," {
				return nil, refuse("--decimal is . or ,")
			}
			made.form.mark = value
		case "--output", "--out", "--output-file", "--save":
			at := i
			if value, err = next(); err == nil {
				return nil, self.withoutOutput(name, value, slices.Concat(given[:at], given[i+1:]))
			}
		case "--help":
			return nil, refuse("--help stands alone: ur calc --help")
		default:
			return nil, refuse("there is no option %s. %s", name, optionsText)
		}
		if err != nil {
			return nil, err
		}
	}
	if 1 < len(words) && words[0] == "-l" {
		// bc's: its functions are always here
		words = words[1:]
	}
	parts := []string{}
	words = withoutFrom(words)
	for i, word := range words {
		name, err := self.fileOf(ctx, words, i)
		if err != nil {
			return nil, err
		}
		if name == "" {
			parts = append(parts, word)
			continue
		}
		if slices.Contains(made.files, name) {
			return nil, refuse("%s is named twice", name)
		}
		made.files, made.fileWords[name] = append(made.files, name), word
	}
	made.wordCount = len(parts)
	made.expression = strings.TrimSpace(expressionOf(parts))
	if made.expression == "" && len(made.files) == 0 && self.args.Stdin != nil {
		return made, self.expressionInput(made)
	}
	return made, nil
}

// Answers a call that is to write its answer by an option, which it has none for: with the same call as a shell writes it to a
// file. The word after the option may be a kind of file and no name, and then a table is that already, or can't be.
func (self *run) withoutOutput(name string, value string, words []string) error {
	if !strings.ContainsAny(value, "./") {
		return refuse("there is no option %s. A table is written as CSV as it is. For a file, put > and its name at the end", name)
	}
	call := []string{cmp.Or(self.args.Name, "ur calc")}
	for _, word := range words {
		call = append(call, ownline.Word(word))
	}
	return refuse("there is no option %s. To write it into that file: %s > %s", name, strings.Join(call, " "), ownline.Word(value))
}

// The names of a list of columns, each of which may be in quotes or brackets.
func partNames(text string) []string {
	names := []string{}
	cells, _, err := splitRow(text, ',')
	if err != nil {
		cells = strings.Split(text, ",")
	}
	for _, name := range cells {
		name = strings.TrimSpace(name)
		if inner, ok := strings.CutPrefix(name, "["); ok {
			name = strings.TrimSuffix(inner, "]")
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

// The file that a word names, "" for a part of the expression.
func (self *run) fileOf(ctx context.Context, words []string, at int) (string, error) {
	word := words[at]
	if word == standardInput && 1 < len(words) && at == len(words)-1 {
		return standardInput, nil
	}
	if self.args.Files == nil || word == "" {
		return "", nil
	}
	hasEnding := slices.Contains(tableEndings, strings.ToLower(path.Ext(word))) && !strings.HasSuffix(word, ")")
	isRooted := strings.HasPrefix(word, "ur://") || strings.HasPrefix(word, "./") || strings.HasPrefix(word, "../") || strings.HasPrefix(word, "~/") ||
		strings.HasPrefix(word, "evs/") || strings.HasPrefix(word, "/") && strings.Contains(word[1:], "/")
	isPlain := !strings.ContainsAny(word, "()+*^=<>%\"'[],;:!$ ") && strings.ContainsFunc(word, func(c rune) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' || 127 < c })
	if !hasEnding && !isRooted {
		// a plain word is a file's where it is one, but not beside an operator
		joins := func(i int) bool {
			return 0 <= i && i < len(words) && strings.Trim(words[i], "+-*/%^x×÷−=<>(") == ""
		}
		if !isPlain && !strings.HasPrefix(word, "/") || joins(at-1) || joins(at+1) || len(words) == 1 || functionNamed(word) != nil {
			return "", nil
		}
	}
	file, err := self.args.Files.Find(ctx, word)
	if err != nil {
		return "", err
	}
	switch {
	case file.IsThere && file.IsFolder && (hasEnding || isRooted):
		return "", refuse("%s is a folder. Name the files in it that belong together", ownline.Name(file.Name))
	case file.IsThere && !file.IsFolder:
		return file.Name, nil
	case hasEnding && beginsWithCall(word):
		// sum(price) from orders.csv, all in one
		return "", nil
	case hasEnding || isRooted:
		return "", refuse("there is no file %s%s", ownline.Name(file.Name), self.neighbours(file))
	}
	return "", nil
}

// Takes sum(price) from orders.csv where ..., in one word or in several, for the expression with its file apart.
func withoutFrom(words []string) []string {
	made := []string{}
	isTable := func(word string) bool { return slices.Contains(tableEndings, strings.ToLower(path.Ext(word))) }
	for i, word := range words {
		if strings.EqualFold(word, "from") && i+1 < len(words) && isTable(words[i+1]) {
			continue
		}
		at := max(strings.Index(word, " from "), strings.Index(word, " FROM "))
		if at < 0 || strings.Count(word[:at], `"`)%2 != 0 {
			made = append(made, word)
			continue
		}
		name, rest, _ := strings.Cut(strings.TrimSpace(word[at+len(" from "):]), " ")
		if !isTable(name) {
			made = append(made, word)
			continue
		}
		made = append(made, word[:at])
		if rest != "" {
			made = append(made, rest)
		}
		made = append(made, name)
	}
	return made
}

func beginsWithCall(word string) bool {
	name, _, ok := strings.Cut(strings.TrimPrefix(word, "="), "(")
	return ok && functionNamed(name) != nil
}

// The files that a wrong name may have meant: those that hold tables, the nearest first.
func (self *run) neighbours(file *File) string {
	names := []string{}
	for _, name := range file.Neighbours {
		if slices.Contains(tableEndings, strings.ToLower(path.Ext(name))) {
			names = append(names, ownline.Name(name))
		}
	}
	if len(names) == 0 {
		return ""
	}
	base := strings.ToLower(path.Base(file.Name))
	slices.SortStableFunc(names, func(x string, y string) int {
		return editDistance(base, strings.ToLower(x)) - editDistance(base, strings.ToLower(y))
	})
	return ". In its folder: " + named(names, self.settings)
}

// Puts an expression's words together. sum 1 2 3 is SUM(1, 2, 3) and max price is MAX(price), which a shell takes without
// quotes.
func expressionOf(words []string) string {
	if len(words) == 0 {
		return ""
	}
	for at := 0; at+3 <= len(words); at++ {
		if day := strings.Join(words[at:at+3], " "); plainDay(day) != "" {
			words = slices.Concat(words[:at], []string{day}, words[at+3:])
		}
	}
	if one := functionNamed(words[0]); one != nil && 1 < len(words) && 1 < len(words[0]) && !slices.ContainsFunc(words[1:], func(word string) bool { return !isArgument(word) }) {
		return words[0] + "(" + strings.Join(words[1:], ", ") + ")"
	}
	whole := 0
	for _, word := range words {
		if strings.HasSuffix(word, ")") && strings.Count(word, "(") == strings.Count(word, ")") {
			whole += 1
		}
	}
	if whole == len(words) {
		// 'sum(amount)' 'count(amount)' are two results
		return strings.Join(words, ", ")
	}
	return strings.Join(words, " ")
}

// Whether a word can only be an argument: a number, a day, or a name or a range that is no word of an expression's own.
func isArgument(word string) bool {
	if _, ok := readCell(word); ok || plainDay(word) != "" {
		return true
	}
	return !slices.Contains([]string{"x", "of", "by", "as", "where"}, strings.ToLower(word)) && functionNamed(word) == nil &&
		!strings.ContainsFunc(word, func(c rune) bool {
			return c != '_' && c != ':' && c != '$' && !unicode.IsLetter(c) && !unicode.IsDigit(c)
		})
}

// Reads the expression from standard input, at most Settings.TextByteCount and one part more. Lines that start with # are
// remarks.
func (self *run) expressionInput(made *options) error {
	data := make([]byte, 0, 4096)
	for len(data) <= self.settings.TextByteCount {
		part := make([]byte, 4096)
		count, err := self.args.Stdin.Read(part)
		if data = append(data, part[:count]...); err != nil {
			break
		}
	}
	kept := []string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			kept = append(kept, line)
		}
	}
	made.expression = strings.TrimSpace(strings.Join(kept, "\n"))
	lines, numbers := 0, 0
	for line := range strings.SplitSeq(made.expression, "\n") {
		if strings.TrimSpace(line) != "" {
			lines += 1
			if _, ok := readCell(line); ok {
				numbers += 1
			}
		}
	}
	if 1 < lines && lines == numbers {
		return refuse("%d numbers came on standard input. Say what to do with them, as in: ur calc sum", lines)
	}
	return nil
}
