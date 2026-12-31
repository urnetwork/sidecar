//go:build !ios_extension && !sidecar_http

// Amounts: a number with what it counts, in a person's words, in a line of a file and in a named value of one (DESIGN-COMPUTE
// §31.5). The same amount is often written in two units, as 2 days in a text and 48 in the hours of a settings file,
// and a search for one doesn't find the other.
//
//	written    "3 weeks", "20 MB", "1.5 kg", "two days". A letter alone is a unit only where nothing else goes by it
//	asked      the amounts in a person's words. A bare number has the unit of the others in its sentence, where that is one:
//	           "for 3 days now, not 2"
//	named      a line that gives a name a number, as settings files do: "keep_hours: 48". Its unit is a word of its name
//	same       by the value, and a megabyte is either of the two that go by it

package sidecar

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

type harnessUnit struct {
	// "time", and how it is written of many.
	kind, many string
	// How many of the kind's smallest one it is, by each way that it is counted.
	factors []float64
}

// The units by all that they are written as.
var harnessUnits = sync.OnceValue(func() map[string]*harnessUnit {
	units := map[string]*harnessUnit{}
	for _, one := range []struct {
		unit  *harnessUnit
		words string
	}{
		{&harnessUnit{"time", "milliseconds", []float64{1}}, "ms msec msecs millis millisecond milliseconds"},
		{&harnessUnit{"time", "seconds", []float64{1000}}, "s sec secs second seconds"},
		{&harnessUnit{"time", "minutes", []float64{60_000}}, "min mins minute minutes"},
		{&harnessUnit{"time", "hours", []float64{3_600_000}}, "h hr hrs hour hours"},
		{&harnessUnit{"time", "days", []float64{86_400_000}}, "day days"},
		{&harnessUnit{"time", "weeks", []float64{7 * 86_400_000}}, "week weeks"},
		{&harnessUnit{"size", "bytes", []float64{1}}, "byte bytes"},
		{&harnessUnit{"size", "KB", []float64{1000, 1 << 10}}, "kb kib kilobyte kilobytes"},
		{&harnessUnit{"size", "MB", []float64{1e6, 1 << 20}}, "mb mib megabyte megabytes"},
		{&harnessUnit{"size", "GB", []float64{1e9, 1 << 30}}, "gb gib gigabyte gigabytes"},
		{&harnessUnit{"weight", "grams", []float64{1}}, "g gram grams"},
		{&harnessUnit{"weight", "kilograms", []float64{1000}}, "kg kilo kilos kilogram kilograms"},
		{&harnessUnit{"volume", "millilitres", []float64{1}}, "ml millilitre millilitres milliliter milliliters"},
		{&harnessUnit{"volume", "litres", []float64{1000}}, "l litre litres liter liters"},
		{&harnessUnit{"length", "millimetres", []float64{1}}, "mm millimetre millimetres millimeter millimeters"},
		{&harnessUnit{"length", "centimetres", []float64{10}}, "cm centimetre centimetres centimeter centimeters"},
		{&harnessUnit{"length", "metres", []float64{1000}}, "metre metres meter meters"},
		{&harnessUnit{"length", "kilometres", []float64{1e6}}, "km kilometre kilometres kilometer kilometers"},
	} {
		for _, word := range strings.Fields(one.words) {
			units[word] = one.unit
		}
	}
	return units
})

// The numbers that are often written as words.
var harnessNumberWords = map[string]float64{"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "twelve": 12,
	"fifteen": 15, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "ninety": 90}

// A number with its unit.
type harnessAmount struct {
	number float64
	unit   *harnessUnit
	// Where it was written: from its number up to the end of its unit, or of its number where another one gave it the unit.
	from, to int
	isBare   bool
}

// "3 weeks"
func (self *harnessAmount) text() string {
	return harnessNumberText(self.number) + " " + self.unit.name(self.number)
}

func (self *harnessUnit) name(count float64) string {
	if count == 1 && strings.ToLower(self.many) == self.many {
		return strings.TrimSuffix(self.many, "s")
	}
	return self.many
}

func harnessNumberText(number float64) string { return strconv.FormatFloat(number, 'f', -1, 64) }

func harnessSameNumber(a float64, b float64) bool {
	return a == b || math.Abs(a-b) <= 1e-9*max(math.Abs(a), math.Abs(b))
}

// Whether two numbers with their units are as much.
func harnessSameAmount(a float64, aUnit *harnessUnit, b float64, bUnit *harnessUnit) bool {
	return aUnit.kind == bUnit.kind && slices.ContainsFunc(aUnit.factors, func(aFactor float64) bool {
		return slices.ContainsFunc(bUnit.factors, func(bFactor float64) bool { return harnessSameNumber(a*aFactor, b*bFactor) })
	})
}

// A number in one unit as the number that is as much in another one, by the way that turns from into to. false for none that
// is written with a few places.
func harnessInUnit(from float64, fromUnit *harnessUnit, to float64, toUnit *harnessUnit, number float64) (float64, bool) {
	for _, fromFactor := range fromUnit.factors {
		for _, toFactor := range toUnit.factors {
			if fromUnit.kind == toUnit.kind && harnessSameNumber(from*fromFactor, to*toFactor) {
				number = number * fromFactor / toFactor
				return math.Round(number*1000) / 1000, harnessSameNumber(math.Round(number*1000)/1000, number)
			}
		}
	}
	return 0, false
}

var harnessAmountPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)(\d+(?:[.,]\d+)*|\b(?:one|two|three|four|five|six|seven|eight|nine|ten|twelve|fifteen|twenty|thirty|forty|fifty|sixty|ninety)\b)(?:[ \x{00a0}-]?(\pL+))?`)
})

// A number as it is written, and 1,500 is as many as 1500. false for one with more points than a number has.
func harnessNumberOf(text string) (float64, bool) {
	if number, ok := harnessNumberWords[strings.ToLower(text)]; ok {
		return number, true
	}
	if parts := strings.Split(text, ","); 1 < len(parts) {
		if slices.ContainsFunc(parts[1:], func(part string) bool { return len(strings.SplitN(part, ".", 2)[0]) != 3 }) {
			if text = strings.Replace(text, ",", ".", 1); 2 < len(parts) {
				return 0, false
			}
		} else {
			text = strings.Join(parts, "")
		}
	}
	number, err := strconv.ParseFloat(text, 64)
	return number, err == nil
}

// The numbers of a text, with the unit behind each, nil for none.
func harnessNumbersIn(text string) []*harnessAmount {
	amounts := []*harnessAmount{}
	for _, found := range harnessAmountPattern().FindAllStringSubmatchIndex(text, -1) {
		if found[0] != 0 && (strings.ContainsRune("-/.:,_", rune(text[found[0]-1])) && !strings.HasPrefix(text[found[0]-1:], "- ") || unicode.IsLetter(rune(text[found[0]-1]))) {
			// a part of a day, of a time or of a name
			continue
		}
		number, ok := harnessNumberOf(text[found[2]:found[3]])
		if !ok {
			continue
		}
		amount := &harnessAmount{number: number, from: found[2], to: found[3], isBare: true}
		if 0 <= found[4] {
			if unit := harnessUnits()[strings.ToLower(text[found[4]:found[5]])]; unit != nil {
				amount.unit, amount.to, amount.isBare = unit, found[5], false
			}
		}
		if amount.isBare && strings.EqualFold(text[found[2]:found[3]], "one") {
			// the small one
			continue
		}
		if rest := text[amount.to:]; amount.isBare && rest != "" && (strings.ContainsRune("-/:_", rune(rest[0])) || unicode.IsLetter(rune(rest[0]))) {
			continue
		}
		amounts = append(amounts, amount)
	}
	return amounts
}

// The amounts that a line has, each with its unit.
func harnessAmountsIn(line string) []*harnessAmount {
	return slices.DeleteFunc(harnessNumbersIn(line), func(amount *harnessAmount) bool { return amount.unit == nil })
}

var harnessSentenceEnd = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`[.!?;](?:\s+|$)|\n`) })

// The amounts of a person's words.
func harnessAskedAmounts(asked string) []*harnessAmount {
	asked = harnessCutText(asked, harnessAskedAmountByteCount)
	amounts, from := []*harnessAmount{}, 0
	sentence := func(text string) {
		numbers, units := harnessNumbersIn(text), []*harnessUnit{}
		for _, number := range numbers {
			if number.unit != nil && !slices.Contains(units, number.unit) {
				units = append(units, number.unit)
			}
		}
		for _, number := range numbers {
			if number.unit == nil {
				before := strings.Fields(text[:number.from])
				isName := 1 < len(before) && unicode.IsUpper([]rune(before[len(before)-1])[0])
				if len(units) != 1 || isName {
					// Pier 6 counts nothing
					continue
				}
				number.unit = units[0]
			}
			amounts = append(amounts, number)
		}
	}
	for _, end := range harnessSentenceEnd().FindAllStringIndex(asked, -1) {
		sentence(asked[from:end[0]])
		from = end[1]
	}
	sentence(asked[from:])
	return amounts
}

const harnessAskedAmountByteCount = 16 * 1024

// The first bytes of a text, up to the end of a letter.
func harnessCutText(text string, most int) string {
	if len(text) <= most {
		return text
	}
	return strings.ToValidUTF8(text[:most], "")
}

// A line that gives a name a number.
type harnessNamedValue struct {
	// Counted from 1, and without what stands around it.
	number int
	line   string
	name   string
	// The number as it is written, and as it is.
	text  string
	value float64
	// The unit in its name, nil for none.
	unit *harnessUnit
}

var harnessNamedValuePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^\s*(?:-\s+)?(?:(?:export|const|let|var|final|static|set)\s+)*["']?([\pL_][\pL\pN_.-]*)["']?\s*(?::=|[:=])\s*["']?(\d+(?:\.\d+)?)["']?\s*[,;]?\s*(?:(?:#|//).*)?$`)
})

// The named value of a line, nil for none.
func harnessNamedValueOf(line string, number int) *harnessNamedValue {
	found := harnessNamedValuePattern().FindStringSubmatch(line)
	if found == nil {
		return nil
	}
	value, err := strconv.ParseFloat(found[2], 64)
	if err != nil {
		return nil
	}
	named := &harnessNamedValue{number: number, line: strings.TrimRight(strings.TrimSpace(line), ","), name: found[1], text: found[2], value: value}
	words := harnessNameWords(named.name)
	for _, word := range slices.Backward(words) {
		// a letter alone may be anything but s behind another word, as in timeout_s
		if unit := harnessUnits()[word]; unit != nil && (1 < len(word) || word == "s" && 1 < len(words) && word == words[len(words)-1]) {
			named.unit = unit
			break
		}
	}
	return named
}

// The words that a name is made of, in small letters: offAfterSeconds, off_after_seconds.
func harnessNameWords(name string) []string {
	words, word := []string{}, []rune{}
	end := func() {
		if len(word) != 0 {
			words, word = append(words, strings.ToLower(string(word))), nil
		}
	}
	letters := []rune(name)
	for i, letter := range letters {
		if !unicode.IsLetter(letter) {
			end()
			continue
		}
		if unicode.IsUpper(letter) && 0 < i && (unicode.IsLower(letters[i-1]) || i+1 < len(letters) && unicode.IsLower(letters[i+1])) {
			end()
		}
		word = append(word, letter)
	}
	end()
	return words
}

// The named values of a text, up to a bound.
func harnessNamedValuesIn(text string) []*harnessNamedValue {
	values := []*harnessNamedValue{}
	for i, line := range harnessTextLines(text) {
		if value := harnessNamedValueOf(line, i+1); value != nil && len(values) < harnessNamedValueCount {
			values = append(values, value)
		}
	}
	return values
}

const harnessNamedValueCount = 2000

// How a line has an amount: written with its unit, or as a named value whose name has a unit. inUnit is the other unit that it
// is counted in there, "" for the same one.
func harnessHasAmount(line string, amount *harnessAmount) (inUnit string, ok bool) {
	for _, one := range harnessAmountsIn(line) {
		if harnessSameAmount(one.number, one.unit, amount.number, amount.unit) {
			if one.unit != amount.unit {
				inUnit = one.unit.many
			}
			return inUnit, true
		}
	}
	if value := harnessNamedValueOf(line, 0); value != nil && value.unit != nil && harnessSameAmount(value.value, value.unit, amount.number, amount.unit) {
		if value.unit != amount.unit {
			inUnit = value.unit.many
		}
		return inUnit, true
	}
	return "", false
}
