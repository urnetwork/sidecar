package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/expand"
)

// Commands that answer a value or an outcome: true, false, yes, seq, factor, date, sleep, timeout, env, printenv, and
// who and where the script is.
var valueCommands = map[string]Command{
	"true":     answers(0),
	"false":    answers(1),
	"yes":      yes,
	"printf":   formatWords,
	"seq":      sequence,
	"factor":   factor,
	"date":     date,
	"sleep":    sleep,
	"timeout":  timeout,
	"env":      env,
	"printenv": printenv,
	"whoami":   says(func(shell *shell) string { return shell.user }),
	"logname":  loginName,
	"groups":   groupNames,
	"hostname": hostName,
	"arch":     says(func(*shell) string { return "x86_64" }),
	"nproc":    processorCount,
	"tty":      terminalName,
	"id":       identity,
	"uname":    uname,
	"sync":     syncFiles,
}

// A command without an option that answers one line and takes no word.
func says(ask func(shell *shell) string) Command {
	return func(ctx context.Context, call *Call) int {
		if status, ends := call.noOperands(1); ends {
			return status
		}
		return call.print("%s\n", ask(call.shell))
	}
}

// Refuses words after a command that takes none. ends says that the command is done, as after --help.
func (self *Call) noOperands(usage int) (status int, ends bool) {
	parsed, status := self.options(optionSpec{usage: usage})
	if parsed == nil {
		return status, true
	}
	if 0 < len(parsed.operands) {
		self.Fail("extra operand %s", quoteOperand(parsed.operands[0]))
		return usage, true
	}
	return 0, false
}

// Nobody has logged in at a terminal here.
func loginName(ctx context.Context, call *Call) int {
	if status, ends := call.noOperands(1); ends {
		return status
	}
	return call.Fail("no login name")
}

func hostName(ctx context.Context, call *Call) int {
	parsed, _ := call.options(optionSpec{short: "aAdfF:iIsbyVh", long: map[string]string{"alias": "a", "all-fqdns": "A", "domain": "d", "fqdn": "f", "long": "f", "file=": "F", "ip-address": "i",
		"all-ip-addresses": "I", "short": "s", "boot": "b", "yp": "y", "nis": "y"}})
	if parsed == nil {
		return 255
	}
	if parsed.has("F") {
		name := parsed.value("F", "")
		content, err := call.scriptFile(ctx, name)
		if err != nil {
			return call.Fail("%s", errorText(err))
		}
		parsed.operands = []string{strings.TrimSpace(firstLine(content))}
	}
	switch {
	case 1 < len(parsed.operands):
		fmt.Fprintf(call.Stderr, "Usage: hostname [-b] {hostname|-F file}         set host name (from file)\n")
		return 255
	case len(parsed.operands) == 1 && parsed.operands[0] == "":
		return call.Fail("the specified hostname is invalid")
	case len(parsed.operands) == 1:
		return call.Fail("you must be root to change the host name")
	case parsed.has("a", "A", "d", "I"):
		return call.print("\n")
	case parsed.has("i"):
		return call.Fail("Temporary failure in name resolution")
	case parsed.has("y"):
		call.print("%s: Local domain name not set\n", call.Name)
		return 1
	}
	return call.print("%s\n", call.shell.host)
}

func processorCount(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{long: map[string]string{"all": "all", "ignore=": "ignore"}})
	if parsed == nil {
		return status
	}
	ignored := uint64(0)
	for _, given := range parsed.given {
		if given.name != "ignore" {
			continue
		}
		var err error
		if ignored, err = strconv.ParseUint(strings.TrimPrefix(strings.TrimLeft(given.value, " "), "+"), 10, 64); err != nil {
			return call.Fail("invalid number: %s", quoteOperand(given.value))
		}
	}
	if 0 < len(parsed.operands) {
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[0]))
	}
	count := uint64(1)
	if !parsed.has("all") {
		// how many threads a program is asked to have
		threads := func(name string) uint64 {
			text, _, _ := strings.Cut(call.Env(name), ",")
			value, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
			if err != nil {
				return 0
			}
			return value
		}
		if asked := threads("OMP_NUM_THREADS"); asked != 0 {
			count = asked
		}
		if limit := threads("OMP_THREAD_LIMIT"); limit != 0 {
			count = min(count, limit)
		}
	}
	return call.print("%d\n", max(1, count-min(count, ignored)))
}

func terminalName(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "s", usage: StatusUsage, long: map[string]string{"silent": "s", "quiet": "s"}})
	if parsed == nil {
		return status
	}
	if 0 < len(parsed.operands) {
		call.Fail("extra operand %s", quoteOperand(parsed.operands[0]))
		return StatusUsage
	}
	if !parsed.has("s") {
		call.print("not a tty\n")
	}
	return 1
}

func yes(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	text := "y"
	if 0 < len(parsed.operands) {
		text = strings.Join(parsed.operands, " ")
	}
	block := []byte(strings.Repeat(text+"\n", max(1, call.Settings.CopyByteCount/(len(text)+1))))
	for ctx.Err() == nil {
		if _, err := call.Stdout.Write(block); err != nil {
			if isPipeClosed(err) {
				return 0
			}
			return 1
		}
	}
	return 1
}

// One number of seq as it is written: its value, how wide it is and how many digits stand after its point.
type sequenceNumber struct {
	value *big.Rat
	// -1 or 1 for one without an end
	infinite         int
	width, precision int
}

func (self *Call) sequenceNumber(word string) (*sequenceNumber, bool) {
	text := strings.TrimPrefix(strings.TrimLeft(word, " \t\n\v\f\r"), "+")
	lower := strings.ToLower(text)
	switch strings.TrimPrefix(lower, "-") {
	case "inf", "infinity":
		one := &sequenceNumber{value: new(big.Rat), infinite: 1}
		if lower[0] == '-' {
			one.infinite = -1
		}
		return one, true
	case "nan":
		self.Fail("invalid 'not-a-number' argument: %s", quoteOperand(word))
		return nil, false
	}
	isHex := strings.Contains(lower, "x")
	mantissa, exponentText, hasExponent := strings.Cut(lower, "e")
	exponent, exponentErr := strconv.Atoi(exponentText)
	bad := text == "" || strings.ContainsAny(lower, "/_bo") && !isHex || strings.ContainsAny(lower, "/_") || !isHex && hasExponent && (exponentErr != nil || exponent < -maxExponent || maxExponent < exponent)
	if bad {
		self.Fail("invalid floating point argument: %s", quoteOperand(word))
		return nil, false
	}
	one := &sequenceNumber{}
	if isHex {
		if value, ok := parseFloat(text); ok {
			one.value = new(big.Rat).SetFloat64(value)
		}
	} else {
		one.value, _ = new(big.Rat).SetString(text)
	}
	if one.value == nil {
		self.Fail("invalid floating point argument: %s", quoteOperand(word))
		return nil, false
	}
	if isHex {
		return one, true
	}
	whole, fraction, dotted := strings.Cut(mantissa, ".")
	one.width, one.precision = len(mantissa), len(fraction)
	if dotted && fraction == "" {
		one.width -= 1
	} else if dotted && (whole == "" || whole == "-") {
		// a zero comes before the point
		one.width += 1
	}
	if exponent < 0 {
		if !dotted || fraction == "" {
			one.width += 1
		}
		one.precision -= exponent
		one.width -= exponent
	} else if 0 < exponent {
		one.precision -= min(one.precision, exponent)
		if dotted && one.precision == 0 && fraction != "" {
			one.width -= 1
		}
		one.width += exponent - min(len(fraction), exponent)
	}
	return one, true
}

// No number of seq has a longer power of ten.
const maxExponent = 4096

// seq -f's layout: a text with one conversion of a number.
func (self *Call) sequenceLayout(layout string) (before string, one *conversion, after string, ok bool) {
	for at := 0; at < len(layout); at++ {
		if layout[at] != '%' {
			continue
		}
		if strings.HasPrefix(layout[at+1:], "%") {
			at += 1
			continue
		}
		// a length has to be L, which says what the numbers are anyway
		letter := at + 1
		letter += len(layout[letter:]) - len(strings.TrimLeft(layout[letter:], "-+#0 '"))
		letter += len(layout[letter:]) - len(strings.TrimLeft(layout[letter:], "0123456789"))
		if strings.HasPrefix(layout[letter:], ".") {
			letter += 1
			letter += len(layout[letter:]) - len(strings.TrimLeft(layout[letter:], "0123456789"))
		}
		if strings.HasPrefix(layout[letter:], "L") {
			letter += 1
		}
		if letter == len(layout) {
			self.Fail("format %s ends in %%", quoteOperand(layout))
			return "", nil, "", false
		}
		one, after, err := parseConversion(layout[at+1:], "efgaEFGA", nil)
		if err != nil || strings.IndexByte("efgaEFGA", layout[letter]) < 0 {
			self.Fail("format %s has unknown %%%c directive", quoteOperand(layout), layout[letter])
			return "", nil, "", false
		}
		if one.isWiderThan(self.Settings.HoldByteCount) {
			self.Fail("%s", errHoldLimit)
			return "", nil, "", false
		}
		if strings.Contains(strings.ReplaceAll(after, "%%", ""), "%") {
			self.Fail("format %s has too many %% directives", quoteOperand(layout))
			return "", nil, "", false
		}
		return strings.ReplaceAll(layout[:at], "%%", "%"), one, strings.ReplaceAll(after, "%%", "%"), true
	}
	self.Fail("format %s has no %% directive", quoteOperand(layout))
	return "", nil, "", false
}

func sequence(ctx context.Context, call *Call) int {
	// a negative number is an operand, though it begins with a dash
	for i := 0; i < len(call.Args); i++ {
		word := call.Args[i]
		if word == "--" || len(word) < 2 || word[0] != '-' {
			break
		}
		if '0' <= word[1] && word[1] <= '9' || word[1] == '.' {
			call.Args = slices.Insert(slices.Clone(call.Args), i, "--")
			break
		}
		if strings.HasPrefix(word, "--") {
			if !strings.Contains(word, "=") && (strings.HasPrefix("--format", word) || strings.HasPrefix("--separator", word)) {
				i += 1
			}
		} else if at := strings.IndexAny(word, "fs"); at == len(word)-1 {
			i += 1
		}
	}
	parsed, status := call.options(optionSpec{short: "f:s:w", inOrder: true, long: map[string]string{"format=": "f", "separator=": "s", "equal-width": "w"}})
	if parsed == nil {
		return status
	}
	words := parsed.operands
	if len(words) == 0 {
		return call.Fail("missing operand")
	}
	if 3 < len(words) {
		return call.Fail("extra operand %s", quoteOperand(words[3]))
	}
	before, after := "", ""
	var layout *conversion
	if parsed.has("f") {
		var ok bool
		if before, layout, after, ok = call.sequenceLayout(parsed.value("f", "")); !ok {
			return 1
		}
		if parsed.has("w") {
			return call.Fail("format string may not be specified when printing equal width strings")
		}
	}
	numbers := []*sequenceNumber{}
	for _, word := range words {
		one, ok := call.sequenceNumber(word)
		if !ok {
			return 1
		}
		numbers = append(numbers, one)
	}
	first := &sequenceNumber{value: big.NewRat(1, 1), width: 1}
	step, last := first, numbers[len(numbers)-1]
	if 1 < len(numbers) {
		first = numbers[0]
	}
	if len(numbers) == 3 {
		step = numbers[1]
	}
	if step.value.Sign() == 0 && step.infinite == 0 {
		return call.Fail("invalid Zero increment value: %s", quoteOperand(words[1]))
	}
	places := max(first.precision, step.precision)
	write := func(number *big.Rat) string {
		if layout == nil {
			return number.FloatString(places)
		}
		value, _ := number.Float64()
		return before + layout.float(value) + after
	}
	width := 0
	if parsed.has("w") {
		wide := func(one *sequenceNumber) int {
			switch {
			case one.precision == 0 && places != 0:
				return one.width + 1 + places
			case one.precision != 0 && places == 0:
				return one.width - 1 - one.precision
			}
			return one.width + places - one.precision
		}
		width = max(wide(first), wide(last))
	}
	separator := parsed.value("s", "\n")
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	begun := false
	direction := step.value.Sign() + step.infinite
	if first.infinite != 0 || step.infinite != 0 && last.infinite != 0 {
		return 0
	}
	for number := new(big.Rat).Set(first.value); last.infinite == direction || last.infinite == 0 && number.Cmp(last.value)*direction <= 0; number.Add(number, step.value) {
		if ctx.Err() != nil {
			return 1
		}
		if begun {
			if _, err := out.WriteString(separator); err != nil {
				return 0
			}
		}
		begun = true
		text := write(number)
		if missing := width - len(text); 0 < missing {
			sign := ""
			if strings.HasPrefix(text, "-") {
				sign, text = "-", text[1:]
			}
			text = sign + strings.Repeat("0", missing) + text
		}
		out.WriteString(text)
		if step.infinite != 0 {
			break
		}
	}
	if begun {
		out.WriteByte('\n')
	}
	return 0
}

func factor(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "h", long: map[string]string{"exponents": "h"}})
	if parsed == nil {
		return status
	}
	one := func(word string) error {
		digits := strings.TrimPrefix(strings.TrimLeft(word, " "), "+")
		number, ok := new(big.Int).SetString(digits, 10)
		if !ok || !isDigits(digits) {
			status = call.Fail("%s is not a valid positive integer", quoteOperand(word))
			return nil
		}
		factors, err := factorsOf(ctx, number)
		if err != nil {
			return err
		}
		text := strings.Builder{}
		text.WriteString(number.String() + ":")
		for i := 0; i < len(factors); {
			end := i + 1
			for parsed.has("h") && end < len(factors) && factors[end].Cmp(factors[i]) == 0 {
				end += 1
			}
			text.WriteString(" " + factors[i].String())
			if 1 < end-i {
				text.WriteString("^" + strconv.Itoa(end-i))
			}
			i = end
		}
		call.print("%s\n", text.String())
		return nil
	}
	for _, word := range parsed.operands {
		if one(word) != nil {
			return 1
		}
	}
	if 0 < len(parsed.operands) {
		return status
	}
	err := call.lines(call.Stdin, '\n').each(func(line []byte, _ bool) error {
		for _, word := range strings.FieldsFunc(string(line), func(c rune) bool { return c == ' ' || c == '\t' }) {
			if err := one(word); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return call.Fail("error reading input: %s", errorText(err))
	}
	return status
}

// The prime factors of a number, the smallest first. Small ones are tried, and Pollard's rho finds the others.
func factorsOf(ctx context.Context, number *big.Int) ([]*big.Int, error) {
	factors, left := []*big.Int{}, new(big.Int).Set(number)
	one, rest, quotient := big.NewInt(1), new(big.Int), new(big.Int)
	if number.Sign() == 0 {
		return nil, nil
	}
	for divisor := int64(2); divisor < 1<<12; divisor++ {
		by := big.NewInt(divisor)
		for quotient.QuoRem(left, by, rest); rest.Sign() == 0; quotient.QuoRem(left, by, rest) {
			factors = append(factors, by)
			left.Set(quotient)
		}
	}
	var split func(left *big.Int) error
	split = func(left *big.Int) error {
		if left.Cmp(one) == 0 {
			return nil
		}
		if left.ProbablyPrime(20) {
			factors = append(factors, left)
			return nil
		}
		for add := int64(1); ; add++ {
			slow, fast, found := big.NewInt(2), big.NewInt(2), new(big.Int)
			next := func(value *big.Int) {
				value.Mod(value.Add(value.Mul(value, value), big.NewInt(add)), left)
			}
			for step := 0; ; step++ {
				if step&0xff == 0 && ctx.Err() != nil {
					return ctx.Err()
				}
				next(slow)
				next(fast)
				next(fast)
				if found.GCD(nil, nil, rest.Abs(rest.Sub(slow, fast)), left); found.Cmp(one) != 0 {
					break
				}
			}
			if found.Cmp(left) != 0 {
				if err := split(found); err != nil {
					return err
				}
				return split(new(big.Int).Quo(left, found))
			}
		}
	}
	if err := split(left); err != nil {
		return nil, err
	}
	slices.SortFunc(factors, (*big.Int).Cmp)
	return factors, nil
}

func date(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "d:f:I::jr:Rs:uv:", long: map[string]string{"date=": "d", "file=": "f", "iso-8601?": "I", "reference=": "r", "rfc-email": "R", "rfc-822": "R", "rfc-2822": "R",
		"rfc-3339=": "rfc", "resolution": "resolution", "set=": "s", "utc": "u", "uct": "u", "universal": "u", "debug": ""}})
	if parsed == nil {
		return status
	}
	layout, changes := "", []*dateChange{}
	for _, given := range parsed.given {
		form := ""
		switch given.name {
		case "v":
			change, ok := readDateChange(given.value)
			if !ok {
				return call.Fail("%s: Cannot apply date adjustment; -v takes N with y, m, w, d, H, M or S after it, or the name of a day or a month, and + or - before it to move by that", given.value)
			}
			changes = append(changes, change)
		case "I":
			kind := "date"
			if given.value != "" {
				var ok bool
				if kind, ok = call.matchArgument("--iso-8601", given.value, isoKinds); !ok {
					return 1
				}
			}
			form = map[string]string{"date": "%F", "hours": "%FT%H%:z", "minutes": "%FT%H:%M%:z", "seconds": "%FT%T%:z", "ns": "%FT%T,%N%:z"}[kind]
		case "R":
			form = "%a, %d %b %Y %T %z"
		case "rfc":
			kind, ok := call.matchArgument("--rfc-3339", given.value, [][]string{{"date"}, {"seconds"}, {"ns"}})
			if !ok {
				return 1
			}
			form = map[string]string{"date": "%F", "seconds": "%F %T%:z", "ns": "%F %T.%N%:z"}[kind]
		case "resolution":
			form = "%s.%N"
		}
		if form != "" && layout != "" {
			return call.Fail("multiple output formats specified")
		}
		layout += form
	}
	from := 0
	for _, name := range []string{"d", "f", "r", "resolution"} {
		if parsed.has(name) {
			from += 1
		}
	}
	// with -j, as on a Mac, an operand is the date to show, by the form that -f gives where there is one
	isForm, told := parsed.has("j") && parsed.has("f"), []string{}
	if isForm || parsed.has("j") && from == 0 {
		told = slices.DeleteFunc(slices.Clone(parsed.operands), func(operand string) bool { return strings.HasPrefix(operand, "+") })
		parsed.operands = slices.DeleteFunc(parsed.operands, func(operand string) bool { return !strings.HasPrefix(operand, "+") })
	}
	switch {
	case 1 < from:
		return call.Fail("the options to specify dates for printing are mutually exclusive")
	case isForm && len(told) == 0:
		return call.Fail("no date is given for the form %s of -f", quoteOperand(parsed.value("f", "")))
	case 1 < len(told):
		return call.Fail("extra operand %s", quoteOperand(told[1]))
	case from != 0 && parsed.has("s"):
		return call.Fail("the options to print and set the time may not be used together")
	case 1 < len(parsed.operands):
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[1]))
	}
	stamp := ""
	if len(parsed.operands) == 1 {
		if form, ok := strings.CutPrefix(parsed.operands[0], "+"); ok {
			if layout != "" {
				return call.Fail("multiple output formats specified")
			}
			if layout = form; form == "" {
				return call.print("\n")
			}
		} else if from != 0 || parsed.has("s") {
			return call.Fail("the argument %s lacks a leading '+';\nwhen using an option to specify date(s), any non-option\nargument must be a format string beginning with '+'", quoteOperand(parsed.operands[0]))
		} else {
			stamp = parsed.operands[0]
			if stamp == "" {
				return call.Fail("invalid date ''")
			}
		}
	}
	if layout == "" {
		layout = "%a %b %e %H:%M:%S %Z %Y"
	}
	zone := time.UTC
	if !parsed.has("u") {
		zone = call.zone()
	}
	show := func(at time.Time) {
		at = at.In(zone)
		for _, change := range changes {
			changed, ok := change.apply(at)
			if !ok {
				why := "there is no such year"
				if change.sign == 0 {
					why = "without + or - before it, it sets that part of the date"
				}
				status = call.Fail("%s: Cannot apply date adjustment to %s; %s", change.text, at.Format(time.DateOnly), why)
				return
			}
			at = changed
		}
		call.print("%s\n", formatDate(layout, at))
	}
	now := call.now().In(zone)
	switch {
	case isForm:
		at, rest, ok := parseDateByForm(told[0], parsed.value("f", ""), now)
		if !ok {
			return call.Fail("illegal time format: %s can't be read by the form %s", quoteOperand(told[0]), quoteOperand(parsed.value("f", "")))
		}
		if rest != "" {
			fmt.Fprintf(call.Stderr, "Warning: Ignoring %d extraneous characters in date string (%s)\n", len(rest), rest)
		}
		show(at)
	case len(told) != 0:
		at, ok := parseMinuteStamp(told[0], now)
		if !ok {
			return call.Fail("illegal time format: %s isn't [[[mm]dd]HH]MM[[cc]yy][.SS]; -d reads words, and -f before it gives another form", quoteOperand(told[0]))
		}
		show(at)
	case parsed.has("f"):
		name := parsed.value("f", "")
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.Fail("%s: %s", quoteName(name), errorText(err))
		}
		defer reader.Close()
		err = call.lines(reader, '\n').each(func(line []byte, _ bool) error {
			at, err := parseDate(string(line), now, zone)
			if err != nil {
				status = call.Fail("invalid date %s", quoteOperand(string(line)))
				return nil
			}
			show(at)
			return nil
		})
		if err != nil {
			return call.FailFile(name, err)
		}
		return status
	case parsed.has("d"):
		at, err := parseDate(parsed.value("d", ""), now, zone)
		if err != nil {
			return call.Fail("invalid date %s", quoteOperand(parsed.value("d", "")))
		}
		show(at)
	case parsed.has("r"):
		name := parsed.value("r", "")
		info, err := call.Files.Stat(ctx, call.Path(name))
		if seconds, isNumber := strconv.ParseInt(name, 10, 64); isNumber == nil && strconv.FormatInt(seconds, 10) == name && errors.Is(err, fs.ErrNotExist) {
			// on a Mac a number is the seconds since 1970
			show(time.Unix(seconds, 0))
			return status
		}
		if err != nil {
			return call.FailFile(name, err)
		}
		show(info.ModTime())
	case parsed.has("resolution"):
		show(time.Unix(0, 1))
	case parsed.has("s") || stamp != "":
		// the clock is the computer's, and what it would be set to is shown
		at, err := parseDate(parsed.value("s", ""), now, zone)
		given := parsed.value("s", "")
		if stamp != "" {
			given = stamp
			// MMDDhhmm[[CC]YY][.ss], where touch has the year first
			digits, seconds, dotted := strings.Cut(stamp, ".")
			if len(digits) < 8 {
				err = errDate
			} else {
				digits = digits[8:] + digits[:8]
				if dotted {
					digits += "." + seconds
				}
				at, err = parseStamp(digits, now, zone)
			}
		}
		if err != nil {
			return call.Fail("invalid date %s", quoteOperand(given))
		}
		status = call.Fail("cannot set date: Operation not permitted")
		show(at)
	default:
		show(now)
	}
	return status
}

var isoKinds = [][]string{{"hours"}, {"minutes"}, {"date"}, {"seconds"}, {"ns"}}

// The word of a list that an option's value begins, or false with a message that names them all. Each row is one meaning
// under all of its names.
func (self *Call) matchArgument(option string, value string, kinds [][]string) (string, bool) {
	found := []int{}
	for i, names := range kinds {
		for _, name := range names {
			if name == value {
				return names[0], true
			}
			if strings.HasPrefix(name, value) && !slices.Contains(found, i) {
				found = append(found, i)
			}
		}
	}
	if len(found) == 1 {
		return kinds[found[0]][0], true
	}
	trouble := "invalid"
	if 1 < len(found) {
		trouble = "ambiguous"
	}
	self.failArgument(trouble, option, value, kinds)
	return "", false
}

// Says that an option's value is none of the words it may be, and which those are.
func (self *Call) failArgument(trouble string, option string, value string, kinds [][]string) {
	text := strings.Builder{}
	for _, names := range kinds {
		text.WriteString("\n  - '" + strings.Join(names, "', '") + "'")
	}
	self.Fail("%s argument %s for %s\nValid arguments are:%s", trouble, quoteOperand(value), quoteOperand(option), text.String())
}

// Seconds with a unit, as sleep and timeout take them.
func parseWait(text string) (time.Duration, error) {
	unit := time.Second
	if text != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "0x") {
		if given, ok := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[text[len(text)-1]]; ok {
			unit, text = given, text[:len(text)-1]
		}
	}
	value, ok := parseFloat(text)
	if !ok || !(0 <= value) {
		return 0, errNumber
	}
	return time.Duration(min(value*float64(unit), float64(math.MaxInt64/2))), nil
}

// A number as C's strtod reads it: with spaces before it, and a hexadecimal one without its power of two.
func parseFloat(text string) (float64, bool) {
	text = strings.TrimLeft(text, " \t\n\v\f\r")
	if lower := strings.ToLower(text); strings.HasPrefix(strings.TrimLeft(lower, "+-"), "0x") && !strings.Contains(lower, "p") {
		text += "p0"
	}
	value, err := strconv.ParseFloat(text, 64)
	return value, (err == nil || errors.Is(err, strconv.ErrRange)) && !strings.Contains(text, "_")
}

func sleep(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	wait := time.Duration(0)
	for _, word := range parsed.operands {
		one, err := parseWait(word)
		if err != nil {
			status = call.Fail("invalid time interval %s", quoteOperand(word))
			continue
		}
		if wait += one; wait < 0 {
			wait = math.MaxInt64 / 2
		}
	}
	if status != 0 {
		return status
	}
	select {
	case <-ctx.Done():
		return 1
	case <-time.After(min(wait, call.Settings.SleepTimeout)):
		return 0
	}
}

func timeout(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "fk:ps:v", inOrder: true, usage: 125, long: map[string]string{"kill-after=": "k", "signal=": "s", "verbose": "v",
		"preserve-status": "p", "foreground": "f"}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 125
	}
	signal := 15
	for _, given := range parsed.given {
		switch given.name {
		case "k":
			if _, err := parseWait(given.value); err != nil {
				return fail("invalid time interval %s", quoteOperand(given.value))
			}
		case "s":
			name, number, ok := signalOf(given.value)
			if !ok || number < 0 || name == "EXIT" && given.value != "0" {
				return fail("%s: invalid signal", quoteOperand(given.value))
			}
			signal = number
		}
	}
	if len(parsed.operands) < 2 {
		return 125
	}
	wait, err := parseWait(parsed.operands[0])
	if err != nil {
		return fail("invalid time interval %s", quoteOperand(parsed.operands[0]))
	}
	if wait == 0 {
		return call.run(ctx, parsed.operands[1:], nil)
	}
	limited, cancel := context.WithTimeoutCause(ctx, wait, ErrCommandEnded)
	defer cancel()
	// it may be waiting for its input
	goOn := endReads(limited, call.Stdin)
	status = call.run(limited, parsed.operands[1:], func(inner *Call) { inner.Stderr = &watchedErrors{writer: call.Stderr, ctx: limited} })
	goOn()
	if limited.Err() == nil || ctx.Err() != nil {
		return status
	}
	if parsed.has("v") {
		call.Fail("sending signal %s to command %s", signalNames[signal], quoteOperand(parsed.operands[1]))
	}
	if parsed.has("p") || signalNames[signal] == "KILL" {
		return 128 + signal
	}
	return StatusLimit
}

// An environment with some names changed or taken away.
type changedEnviron struct {
	expand.Environ
	empty      bool
	nameValues map[string]string
	gone       map[string]bool
}

func (self *changedEnviron) Get(name string) expand.Variable {
	if value, ok := self.nameValues[name]; ok {
		return expand.Variable{Set: true, Exported: true, Kind: expand.String, Str: value}
	}
	if self.empty || self.gone[name] || self.Environ == nil {
		return expand.Variable{}
	}
	return self.Environ.Get(name)
}

func (self *changedEnviron) Each(visit func(name string, value expand.Variable) bool) {
	for name := range self.nameValues {
		if !visit(name, self.Get(name)) {
			return
		}
	}
	if self.empty || self.Environ == nil {
		return
	}
	self.Environ.Each(func(name string, value expand.Variable) bool {
		if _, changed := self.nameValues[name]; changed || self.gone[name] {
			return true
		}
		return visit(name, value)
	})
}

// The exported names in order, as env prints them.
func exported(environ expand.Environ) []string {
	pairs := map[string]string{}
	if environ != nil {
		environ.Each(func(name string, value expand.Variable) bool {
			if value.Exported && value.IsSet() && value.Kind == expand.String && !strings.HasPrefix(name, shellPrivateName) {
				pairs[name] = name + "=" + value.String()
			} else {
				delete(pairs, name)
			}
			return true
		})
	}
	names := []string{}
	for name := range pairs {
		names = append(names, name)
	}
	slices.Sort(names)
	lines := []string{}
	for _, name := range names {
		lines = append(lines, pairs[name])
	}
	return lines
}

func env(ctx context.Context, call *Call) int {
	spec := optionSpec{short: "iu:C:S:0va:", inOrder: true, usage: 125, long: map[string]string{"ignore-environment": "i", "unset=": "u", "chdir=": "C", "null": "0", "split-string=": "S", "debug": "v",
		"argv0=": "a", "ignore-signal?": "signal", "default-signal?": "signal", "block-signal?": "signal", "list-signal-handling": "list"}}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 125
	}
	args, status := call.splitWords(call.Args)
	if status != 0 {
		return status
	}
	call.Args = args
	parsed, status := call.options(spec)
	if parsed == nil {
		return status
	}
	words := parsed.operands
	changed := &changedEnviron{Environ: call.environ, empty: parsed.has("i"), nameValues: map[string]string{}, gone: map[string]bool{}}
	if 0 < len(words) && words[0] == "-" {
		changed.empty = true
		words = words[1:]
	}
	order := []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "u":
			if given.value == "" || strings.Contains(given.value, "=") {
				return fail("cannot unset %s: Invalid argument", quoteOperand(given.value))
			}
			changed.gone[given.value] = true
		case "signal":
			for _, name := range strings.Split(given.value, ",") {
				if _, number, ok := signalOf(name); given.value != "" && (!ok || number < 0) {
					return fail("%s: invalid signal", quoteOperand(name))
				}
			}
		}
	}
	say := func(format string, values ...any) {
		if parsed.has("v") {
			fmt.Fprintf(call.Stderr, format+"\n", values...)
		}
	}
	for 0 < len(words) && strings.Contains(words[0], "=") {
		name, value, _ := strings.Cut(words[0], "=")
		if _, given := changed.nameValues[name]; !given {
			order = append(order, name)
		}
		changed.nameValues[name] = value
		say("setenv:   %s", words[0])
		words = words[1:]
	}
	if len(words) == 0 {
		if parsed.has("C") {
			return fail("must specify command with --chdir (-C)")
		}
		// what is new stands after what was there
		end := map[bool]string{true: "\x00", false: "\n"}[parsed.has("0")]
		kept := changed.empty
		for _, line := range exported(&changedEnviron{Environ: call.environ, empty: kept, gone: changed.gone}) {
			name, _, _ := strings.Cut(line, "=")
			if value, ok := changed.nameValues[name]; ok {
				line = name + "=" + value
				order = slices.DeleteFunc(order, func(one string) bool { return one == name })
			}
			call.print("%s%s", line, end)
		}
		for _, name := range order {
			call.print("%s=%s%s", name, changed.nameValues[name], end)
		}
		return 0
	}
	if parsed.has("0") {
		return fail("cannot specify --null (-0) with command")
	}
	folder := call.Dir
	if parsed.has("C") {
		name := parsed.value("C", "")
		folder = call.Path(name)
		info, err := call.Files.Stat(ctx, folder)
		if err == nil && !info.IsDir() {
			err = ErrNotDirectory
		}
		if err != nil {
			return fail("cannot change directory to %s: %s", quoteOperand(name), errorText(err))
		}
		say("chdir:    %s", quoteOperand(name))
	}
	say("executing: %s", words[0])
	for i, word := range words {
		say("   arg[%d]= %s", i, quoteOperand(word))
	}
	return call.run(ctx, words, func(inner *Call) {
		inner.environ, inner.Dir = changed, folder
		if parsed.has("a") {
			inner.Name = parsed.value("a", "")
		}
	})
}

// Puts the words of env -S in the place of the option.
func (self *Call) splitWords(args []string) ([]string, int) {
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" || !strings.HasPrefix(word, "-") || word == "-" {
			break
		}
		start, text, before, takes := i, "", []string{}, false
		if value, ok := strings.CutPrefix(word, "--split-string"); ok {
			text, takes = strings.TrimPrefix(value, "="), true
			if value == "" {
				if i+1 == len(args) {
					break
				}
				text, i = args[i+1], i+1
			}
		} else if !strings.HasPrefix(word, "--") {
			for at := 1; at < len(word) && !takes; at++ {
				switch word[at] {
				case 'S':
					if text, takes = word[at+1:], true; 1 < at {
						before = []string{word[:at]}
					}
					if text != "" {
						break
					}
					if i+1 == len(args) {
						return args, 0
					}
					text, i = args[i+1], i+1
				case 'u', 'C', 'a':
					// the rest of the word is its value, or the next word
					if at+1 == len(word) {
						i += 1
					}
					at = len(word)
				}
			}
		}
		if !takes {
			continue
		}
		words, err := splitEnvironmentText(text, self.Env)
		if err != nil {
			self.Fail("%s", err)
			return nil, 125
		}
		return self.splitWords(append(append(append(slices.Clone(args[:start]), before...), words...), args[i+1:]...))
	}
	return args, 0
}

// The words of env -S's text: with quotes, escapes, ${NAME} and a comment after #.
func splitEnvironmentText(text string, value func(name string) string) ([]string, error) {
	words, word, begun := []string{}, strings.Builder{}, false
	end := func() {
		if begun {
			words = append(words, word.String())
		}
		word.Reset()
		begun = false
	}
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && quote == '\'' && i+1 < len(text) && text[i+1] != '\'' && text[i+1] != '\\':
			word.WriteByte(c)
		case c == '\\':
			i += 1
			if i == len(text) {
				return nil, errors.New("invalid backslash at end of string in -S")
			}
			begun = true
			switch at := strings.IndexByte("fnrtv", text[i]); {
			case 0 <= at:
				word.WriteByte("\f\n\r\t\v"[at])
			case text[i] == '_' && quote == 0:
				if word.Len() == 0 {
					begun = 0 < word.Len()
				}
				end()
			case text[i] == '_':
				word.WriteByte(' ')
			case text[i] == 'c' && quote != 0:
				return nil, errors.New("'\\c' must not appear in double-quoted -S string")
			case text[i] == 'c':
				begun = 0 < word.Len()
				end()
				return words, nil
			case strings.IndexByte("\"#$'\\", text[i]) >= 0:
				word.WriteByte(text[i])
			default:
				return nil, fmt.Errorf("invalid sequence '\\%c' in -S", text[i])
			}
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote, begun = c, true
		case quote == 0 && strings.IndexByte(" \t\n\v\f\r", c) >= 0:
			end()
		case quote == 0 && c == '#' && !begun:
			return words, nil
		case c == '$' && quote != '\'':
			name, _, closed := strings.Cut(strings.TrimPrefix(text[i:], "${"), "}")
			if !strings.HasPrefix(text[i:], "${") || !closed || !isVariableName(name) {
				return nil, fmt.Errorf("only ${VARNAME} expansion is supported, error at: %s", text[i:])
			}
			word.WriteString(value(name))
			begun = true
			i += len(name) + 2
		default:
			word.WriteByte(c)
			begun = true
		}
	}
	if quote != 0 {
		return nil, errors.New("no terminating quote in -S string")
	}
	end()
	return words, nil
}

func printenv(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "0", usage: 2, long: map[string]string{"null": "0"}})
	if parsed == nil {
		return status
	}
	end := map[bool]string{true: "\x00", false: "\n"}[parsed.has("0")]
	if len(parsed.operands) == 0 {
		for _, line := range exported(call.environ) {
			call.print("%s%s", line, end)
		}
		return 0
	}
	for _, name := range parsed.operands {
		value := expand.Variable{}
		if call.environ != nil {
			value = call.environ.Get(name)
		}
		if !value.IsSet() || !value.Exported || value.Kind != expand.String {
			status = 1
			continue
		}
		call.print("%s%s", value.String(), end)
	}
	return status
}

// A person's number: the one there is, or root's. ok is false for a name there is none of.
func (self *shell) userNumber(name string) (number string, ok bool) {
	if digits, ok := strings.CutPrefix(name, "+"); ok && isDigits(digits) {
		name = digits
	}
	switch name {
	case self.user, shellUserId:
		return shellUserId, true
	case "root", "0":
		return "0", true
	}
	return "", false
}

func groupNames(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.print("%s\n", call.shell.user)
	}
	for _, name := range parsed.operands {
		if _, ok := call.shell.userNumber(name); !ok || isDigits(name) {
			status = call.Fail("%s: no such user", quoteOperand(name))
			continue
		}
		call.print("%s : %s\n", name, name)
	}
	return status
}

func identity(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "agGnruzZ", long: map[string]string{"user": "u", "group": "g", "groups": "G", "name": "n", "real": "r", "zero": "z", "context": "Z"}})
	if parsed == nil {
		return status
	}
	kinds := 0
	for _, name := range []string{"u", "g", "G"} {
		if parsed.has(name) {
			kinds += 1
		}
	}
	switch {
	case parsed.has("Z"):
		return call.Fail("--context (-Z) works only on an SELinux-enabled kernel")
	case 1 < kinds:
		return call.Fail(`cannot print "only" of more than one choice`)
	case kinds == 0 && parsed.has("n", "r"):
		return call.Fail("printing only names or real IDs requires -u, -g, or -G")
	case kinds == 0 && parsed.has("z"):
		return call.Fail("option --zero not permitted in default format")
	}
	names, end := parsed.operands, map[bool]string{true: "\x00", false: "\n"}[parsed.has("z")]
	if len(names) == 0 {
		names = []string{call.shell.user}
	}
	for _, name := range names {
		number, ok := call.shell.userNumber(name)
		if !ok {
			text := ""
			if name == "" {
				text = ": No such file or directory"
			}
			status = call.Fail("%s: no such user%s", quoteOperand(name), text)
			continue
		}
		person := map[string]string{"0": "root", shellUserId: call.shell.user}[number]
		switch {
		case kinds == 0:
			call.print("uid=%s(%s) gid=%s(%s) groups=%s(%s)%s", number, person, number, person, number, person, end)
		case parsed.has("n"):
			call.print("%s%s", person, end)
		default:
			call.print("%s%s", number, end)
		}
	}
	return status
}

func uname(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "asnrvmpio", long: map[string]string{"all": "a", "kernel-name": "s", "nodename": "n", "kernel-release": "r", "kernel-version": "v",
		"machine": "m", "processor": "p", "hardware-platform": "i", "operating-system": "o"}})
	if parsed == nil {
		return status
	}
	if 0 < len(parsed.operands) {
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[0]))
	}
	parts := []string{}
	for _, one := range [][2]string{{"s", "Linux"}, {"n", call.shell.host}, {"r", "ur"}, {"v", "ur bash"}, {"m", "x86_64"}, {"p", "unknown"}, {"i", "unknown"}, {"o", "GNU/Linux"}} {
		all := parsed.has("a") && one[1] != "unknown"
		if parsed.has(one[0]) || all || one[0] == "s" && len(parsed.given) == 0 {
			parts = append(parts, one[1])
		}
	}
	return call.print("%s\n", strings.Join(parts, " "))
}

// The escapes of printf's format, for stat --printf and find -printf.
func unescape(text string) string {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out.WriteByte(text[i])
			continue
		}
		i += 1
		if at := strings.IndexByte(`abfnrtv\"`, text[i]); 0 <= at {
			out.WriteByte("\a\b\f\n\r\t\v\\\""[at])
			continue
		}
		value, end := 0, i
		for end < len(text) && end < i+3 && '0' <= text[end] && text[end] <= '7' {
			value = value*8 + int(text[end]-'0')
			end += 1
		}
		if end == i {
			out.WriteByte('\\')
			out.WriteByte(text[i])
			continue
		}
		out.WriteByte(byte(value))
		i = end - 1
	}
	return out.String()
}
