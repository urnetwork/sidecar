package calc

import (
	"fmt"
	"slices"
	"strings"
)

// The operators that there are, as a list shows them.
const operatorsText = `operators: + - * / ^ ( )  15%  15% of 80  7 % 3 (mod)  "a" & "b"  compare: = <> < <= > >=  after it: where, by, as`

// All that ur calc has, by Excel's kinds, from the table that it reckons with.
func listing() string {
	lines := []string{operatorsText}
	for _, kind := range functionKinds {
		texts := []string{}
		for _, one := range functions() {
			if one.kind == kind && 1 < len(one.name) {
				texts = append(texts, one.shown())
			}
		}
		lines = append(lines, kind+": "+strings.Join(texts, " "))
	}
	habits := []string{}
	for _, short := range []string{"l", "e", "s", "c", "a"} {
		one := functionNamed(short)
		for _, other := range functions() {
			if 1 < len(other.name) && !other.isOurs && other.example != "" && sameFunction(short, other.name) {
				habits = append(habits, one.name+"(x)="+other.name)
			}
		}
	}
	lines[len(lines)-1] += "  as in bc: " + strings.Join(habits, " ") + " scale=2"
	return strings.Join(lines, "\n")
}

// bc's name of a function and Excel's.
var bcNames = map[string]string{"l": "ln", "e": "exp", "s": "sin", "c": "cos", "a": "atan"}

func sameFunction(short string, name string) bool { return bcNames[short] == name }

// A function in a list: its name alone, or how it is called where the name doesn't say it.
func (self *function) shown() string {
	text := self.name
	if others := self.plainAliases(); len(others) != 0 {
		text += "/" + strings.Join(others, "/")
	}
	if 1 < self.most && self.most != anyCount {
		_, arguments, _ := strings.Cut(self.usage, "(")
		text += "(" + strings.ReplaceAll(arguments, ", ", ",")
	}
	return text
}

// Its other names that aren't Excel's own for the same.
func (self *function) plainAliases() []string {
	names := []string{}
	for _, alias := range self.aliases {
		if excelNameKinds()[alias] == "" {
			names = append(names, alias)
		}
	}
	return names
}

func nearestFunction(name string) string {
	names := []string{}
	for _, one := range functions() {
		if 1 < len(one.name) {
			names = append(names, one.name)
			names = append(names, one.aliases...)
		}
	}
	near := nearest(name, names)
	if one := functionNamed(near); one != nil && one.name != near {
		return fmt.Sprintf("%s (the same as %s)", near, one.name)
	}
	return near
}

// What takes the place of a function that isn't here, of Excel's or, without its _, of another program's.
var insteadNames = map[string]string{
	"subtotal": "sum", "aggregate": "sum", "averagea": "average", "rank": "large or small", "rank.eq": "large or small", "unique": "--by, or countunique for how many", "groupby": "--by", "pivotby": "--by",
	"percentile.exc": "percentile", "quartile.exc": "quartile", "stdeva": "stdev", "stdevpa": "stdevp", "vara": "var", "varpa": "varp", "maxa": "max", "mina": "min",
	"now": "today, the day alone", "datedif": "days, which counts days", "datevalue": "a day as it is written, 2025-03-14",
	"dateadd": "edate(start, months), or a day + a number of days", "addmonths": "edate(start, months)", "adddays": "a day + a number of days", "datediff": "days(end, start)",
	"getdate": "today", "currentdate": "today", "mode.mult": "mode", "floor.precise": "floor", "ceiling.precise": "ceiling", "iso.ceiling": "ceiling",
}

// What is said of a function that isn't there: whether Excel has it, what is near, and then all that there are.
func unknownFunction(name string) *problem {
	lower := strings.ToLower(name)
	text := fmt.Sprintf("there is no %q", name)
	if kind := excelNameKinds()[lower]; kind != "" {
		text = fmt.Sprintf("%s is Excel's (%s), and not in ur calc yet", strings.ToUpper(name), kind)
		if instead := insteadNames[lower]; instead != "" {
			text += ". Nearest: " + instead
		}
		return &problem{text: text, listsFunctions: true}
	}
	if instead := insteadNames[strings.ReplaceAll(lower, "_", "")]; instead != "" {
		text += ". Nearest: " + instead
	} else if near := nearestFunction(name); near != "" {
		text += ". Nearest: " + near
	} else {
		near := nearest(lower, slices.Collect(func(yield func(string) bool) {
			for name := range excelNameKinds() {
				if 3 < len(name) && !yield(name) {
					return
				}
			}
		}))
		if near != "" && editDistance(lower, near) < 2 {
			text += fmt.Sprintf(". %s is Excel's, and not in ur calc yet", strings.ToUpper(near))
		}
	}
	return &problem{text: text, listsFunctions: true}
}
