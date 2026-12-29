package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
	"logname":  says(func(shell *shell) string { return shell.user }),
	"groups":   says(func(shell *shell) string { return shell.user }),
	"hostname": says(func(shell *shell) string { return shell.host }),
	"arch":     says(func(*shell) string { return "x86_64" }),
	"nproc":    says(func(*shell) string { return "1" }),
	"tty": func(ctx context.Context, call *Call) int {
		call.print("not a tty\n")
		return 1
	},
	"id":    identity,
	"uname": uname,
	"sync":  answers(0),
}

func says(ask func(shell *shell) string) Command {
	return func(ctx context.Context, call *Call) int { return call.print("%s\n", ask(call.shell)) }
}

func yes(ctx context.Context, call *Call) int {
	text := "y"
	if 0 < len(call.Args) {
		text = strings.Join(call.Args, " ")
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

func sequence(ctx context.Context, call *Call) int {
	// a negative number is an operand, though it begins with a dash
	args := []string{}
	for _, word := range call.Args {
		if 1 < len(word) && word[0] == '-' && ('0' <= word[1] && word[1] <= '9' || word[1] == '.') && !slices.Contains(args, "--") {
			args = append(args, "--")
		}
		args = append(args, word)
	}
	call.Args = args
	parsed, status := call.options(optionSpec{short: "f:s:w", inOrder: true, long: map[string]string{"format=": "f", "separator=": "s", "equal-width": "w"}})
	if parsed == nil {
		return status
	}
	words := slices.DeleteFunc(parsed.operands, func(word string) bool { return word == "--" })
	if len(words) == 0 {
		return call.Fail("missing operand")
	}
	if 3 < len(words) {
		return call.Fail("extra operand %s", quoteOperand(words[3]))
	}
	numbers, places := []*big.Rat{}, 0
	for i, word := range words {
		number, ok := new(big.Rat).SetString(word)
		if !ok || strings.Contains(word, "/") {
			return call.Fail("invalid floating point argument: %s", quoteOperand(word))
		}
		numbers = append(numbers, number)
		if _, fraction, dotted := strings.Cut(word, "."); dotted && (i < 2 || len(words) == 1) && (i+1 < len(words) || len(words) == 1) {
			places = max(places, len(fraction))
		}
	}
	first, step, last := big.NewRat(1, 1), big.NewRat(1, 1), numbers[len(numbers)-1]
	if 1 < len(numbers) {
		first = numbers[0]
	}
	if len(numbers) == 3 {
		step = numbers[1]
	}
	if step.Sign() == 0 {
		return call.Fail("invalid Zero increment value: %s", quoteOperand(words[1]))
	}
	write := func(number *big.Rat) string {
		if layout := parsed.value("f", ""); layout != "" {
			value, _ := number.Float64()
			return fmt.Sprintf(layout, value)
		}
		return number.FloatString(places)
	}
	width := 0
	if parsed.has("w") {
		width = max(len(write(first)), len(write(last)))
	}
	separator := parsed.value("s", "\n")
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	begun := false
	for number := new(big.Rat).Set(first); number.Cmp(last)*step.Sign() <= 0; number.Add(number, step) {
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
	words := parsed.operands
	if len(words) == 0 {
		content, err := call.hold(call.Stdin)
		if err != nil {
			return call.Fail("%s", errorText(err))
		}
		words = strings.Fields(string(content))
	}
	for _, word := range words {
		number, err := strconv.ParseUint(strings.TrimPrefix(word, "+"), 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				status = call.Fail("%s is too large", quoteOperand(word))
			} else {
				status = call.Fail("%s is not a valid positive integer", quoteOperand(word))
			}
			continue
		}
		factors, left := []string{}, number
		for divisor := uint64(2); divisor <= left/divisor; divisor++ {
			for left%divisor == 0 {
				factors = append(factors, strconv.FormatUint(divisor, 10))
				left /= divisor
			}
			if divisor&0xffff == 0 && ctx.Err() != nil {
				return 1
			}
		}
		if 1 < left {
			factors = append(factors, strconv.FormatUint(left, 10))
		}
		if parsed.has("h") {
			powers := []string{}
			for i := 0; i < len(factors); {
				end := i
				for end < len(factors) && factors[end] == factors[i] {
					end += 1
				}
				if text := factors[i]; 1 < end-i {
					powers = append(powers, text+"^"+strconv.Itoa(end-i))
				} else {
					powers = append(powers, text)
				}
				i = end
			}
			factors = powers
		}
		call.print("%s\n", strings.Join(append([]string{strconv.FormatUint(number, 10) + ":"}, factors...), " "))
	}
	return status
}

func date(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "d:f:I::r:Rs:u", long: map[string]string{"date=": "d", "file=": "f", "iso-8601?": "I", "reference=": "r", "rfc-email": "R",
		"rfc-3339=": "rfc", "set=": "s", "utc": "u", "universal": "u", "debug": ""}})
	if parsed == nil {
		return status
	}
	if parsed.has("s") {
		return call.Fail("cannot set date: Operation not permitted")
	}
	zone := call.zone()
	if parsed.has("u") {
		zone = time.UTC
	}
	at := call.now().In(zone)
	switch {
	case parsed.has("d"):
		given, err := parseDate(parsed.value("d", ""), at, zone)
		if err != nil {
			return call.Fail("invalid date %s", quoteOperand(parsed.value("d", "")))
		}
		at = given
	case parsed.has("r"):
		name := parsed.value("r", "")
		info, err := call.Files.Stat(ctx, call.Path(name))
		if err != nil {
			return call.FailFile(name, err)
		}
		at = info.ModTime()
	}
	at = at.In(zone)
	layout := "%a %b %e %H:%M:%S %Z %Y"
	switch {
	case parsed.has("I"):
		if layout = isoLayout(parsed.value("I", "")); layout == "" {
			return call.Fail("invalid argument '%s' for '--iso-8601'", parsed.value("I", ""))
		}
	case parsed.has("R"):
		layout = "%a, %d %b %Y %T %z"
	case parsed.has("rfc"):
		if layout = map[string]string{"date": "%F", "seconds": "%F %T%:z", "ns": "%F %T.%N%:z"}[parsed.value("rfc", "")]; layout == "" {
			return call.Fail("invalid argument '%s' for '--rfc-3339'", parsed.value("rfc", ""))
		}
	}
	if 0 < len(parsed.operands) {
		word := parsed.operands[0]
		if 1 < len(parsed.operands) {
			return call.Fail("extra operand %s", quoteOperand(parsed.operands[1]))
		}
		if !strings.HasPrefix(word, "+") {
			return call.Fail("invalid date %s", quoteOperand(word))
		}
		layout = word[1:]
	}
	return call.print("%s\n", formatDate(layout, at))
}

// date -I's layout for a part it is given, or for its first letters.
func isoLayout(part string) string {
	for _, one := range [][2]string{{"date", "%F"}, {"hours", "%FT%H%:z"}, {"minutes", "%FT%H:%M%:z"}, {"seconds", "%FT%T%:z"}, {"ns", "%FT%T,%N%:z"}} {
		if strings.HasPrefix(one[0], part) {
			return one[1]
		}
	}
	return ""
}

// Seconds with a unit, as sleep and timeout take them.
func parseWait(text string) (time.Duration, error) {
	unit := time.Second
	if text != "" {
		if given, ok := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[text[len(text)-1]]; ok {
			unit, text = given, text[:len(text)-1]
		}
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || value < 0 {
		return 0, errNumber
	}
	return time.Duration(value * float64(unit)), nil
}

func sleep(ctx context.Context, call *Call) int {
	if len(call.Args) == 0 {
		return call.Fail("missing operand")
	}
	wait := time.Duration(0)
	for _, word := range call.Args {
		one, err := parseWait(word)
		if err != nil {
			return call.Fail("invalid time interval %s", quoteOperand(word))
		}
		wait += one
	}
	select {
	case <-ctx.Done():
		return 1
	case <-time.After(min(wait, call.Settings.SleepTimeout)):
		return 0
	}
}

func timeout(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "k:s:v", inOrder: true, usage: 125, long: map[string]string{"kill-after=": "k", "signal=": "s", "verbose": "v",
		"preserve-status": "preserve", "foreground": "foreground"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) < 2 {
		call.Fail("missing operand")
		return 125
	}
	wait, err := parseWait(parsed.operands[0])
	if err != nil {
		call.Fail("invalid time interval %s", quoteOperand(parsed.operands[0]))
		return 125
	}
	if wait == 0 {
		return call.run(ctx, parsed.operands[1:], nil)
	}
	limited, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	status = call.run(limited, parsed.operands[1:], nil)
	if limited.Err() != nil && ctx.Err() == nil {
		return StatusLimit
	}
	return status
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
	parsed, status := call.options(optionSpec{short: "iu:C:S:0", inOrder: true, usage: 125, long: map[string]string{"ignore-environment": "i", "unset=": "u", "chdir=": "C", "null": "0", "split-string=": ""}})
	if parsed == nil {
		return status
	}
	changed := &changedEnviron{Environ: call.environ, empty: parsed.has("i"), nameValues: map[string]string{}, gone: map[string]bool{}}
	for _, given := range parsed.given {
		if given.name == "u" {
			changed.gone[given.value] = true
		}
	}
	words := parsed.operands
	if 0 < len(words) && words[0] == "-" {
		changed.empty = true
		words = words[1:]
	}
	for 0 < len(words) && strings.Contains(words[0], "=") {
		name, value, _ := strings.Cut(words[0], "=")
		changed.nameValues[name] = value
		words = words[1:]
	}
	if len(words) == 0 {
		for _, line := range exported(changed) {
			call.print("%s%s", line, map[bool]string{true: "\x00", false: "\n"}[parsed.has("0")])
		}
		return 0
	}
	return call.run(ctx, words, func(call *Call) {
		call.environ = changed
		if parsed.has("C") {
			call.Dir = call.Path(parsed.value("C", ""))
		}
	})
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
		if !value.IsSet() || !value.Exported {
			status = 1
			continue
		}
		call.print("%s%s", value.String(), end)
	}
	return status
}

func identity(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "agGnruz", long: map[string]string{"user": "u", "group": "g", "groups": "G", "name": "n", "real": "r"}})
	if parsed == nil {
		return status
	}
	user := call.shell.user
	switch {
	case parsed.has("u", "g", "G") && parsed.has("n"):
		return call.print("%s\n", user)
	case parsed.has("u", "g", "G"):
		return call.print("1000\n")
	}
	return call.print("uid=1000(%s) gid=1000(%s) groups=1000(%s)\n", user, user, user)
}

func uname(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "asnrvmpio", long: map[string]string{"all": "a", "kernel-name": "s", "nodename": "n", "kernel-release": "r", "kernel-version": "v",
		"machine": "m", "processor": "p", "hardware-platform": "i", "operating-system": "o"}})
	if parsed == nil {
		return status
	}
	parts := []string{}
	for _, one := range [][2]string{{"s", "Linux"}, {"n", call.shell.host}, {"r", "ur"}, {"v", "ur bash"}, {"m", "x86_64"}, {"o", "GNU/Linux"}} {
		if parsed.has(one[0], "a") || one[0] == "s" && len(parsed.given) == 0 {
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
