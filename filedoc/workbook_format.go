package filedoc

// workbook_format.go -- a workbook's values: how a number is shown in its cell's form, and what a person's typing means.
//
// The form of a short date depends on each program's country. Here it is always year, month and day, so that 3/4 is never
// taken for the other day.

import (
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type cellValueKind byte

const (
	valueEmpty cellValueKind = iota
	valueNumber
	valueText
	valueBool
	valueError
)

type cellValue struct {
	kind cellValueKind
	// 1 and 0 for a truth
	number float64
	// an error's name for an error
	text string
}

func numberValue(number float64) cellValue {
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return errorValue("#NUM!")
	}
	return cellValue{kind: valueNumber, number: number}
}
func textValue(text string) cellValue  { return cellValue{kind: valueText, text: text} }
func errorValue(name string) cellValue { return cellValue{kind: valueError, text: name} }
func boolValue(is bool) cellValue {
	if is {
		return cellValue{kind: valueBool, number: 1}
	}
	return cellValue{kind: valueBool}
}

// The forms that a workbook names by a number.
var builtInFormats = map[int]string{
	1: "0", 2: "0.00", 3: "#,##0", 4: "#,##0.00", 9: "0%", 10: "0.00%", 11: "0.00E+00", 12: "# ?/?", 13: "# ??/??",
	14: "yyyy-mm-dd", 15: "d-mmm-yy", 16: "d-mmm", 17: "mmm-yy", 18: "h:mm AM/PM", 19: "h:mm:ss AM/PM", 20: "h:mm", 21: "h:mm:ss", 22: "yyyy-mm-dd h:mm",
	37: "#,##0 ;(#,##0)", 38: "#,##0 ;(#,##0)", 39: "#,##0.00;(#,##0.00)", 40: "#,##0.00;(#,##0.00)",
	41: `#,##0;-#,##0;"-";@`, 42: `$#,##0;-$#,##0;"-";@`, 43: `#,##0.00;-#,##0.00;"-";@`, 44: `$#,##0.00;-$#,##0.00;"-";@`,
	45: "mm:ss", 46: "[h]:mm:ss", 47: "mm:ss.0", 48: "##0.0E+0", 49: "@",
	27: "yyyy-mm-dd", 28: "yyyy-mm-dd", 29: "yyyy-mm-dd", 30: "yyyy-mm-dd", 31: "yyyy-mm-dd", 36: "yyyy-mm-dd",
	50: "yyyy-mm-dd", 51: "yyyy-mm-dd", 52: "yyyy-mm-dd", 53: "yyyy-mm-dd", 54: "yyyy-mm-dd", 57: "yyyy-mm-dd", 58: "yyyy-mm-dd",
}

const (
	formatDate     = 14
	formatDateTime = 22
	formatTime     = 20
	formatTimeLong = 21
	formatPercent  = 9
	formatPercents = 10
	formatText     = 49
)

// The digits of a number as a workbook keeps them: 15 of them, with the place of the point.
func decimalDigits(number float64) (string, int) {
	if number == 0 {
		return "0", 1
	}
	text := strconv.FormatFloat(math.Abs(number), 'e', 14, 64)
	mantissa, exponent, _ := strings.Cut(text, "e")
	point, _ := strconv.Atoi(exponent)
	return strings.TrimRight(strings.Replace(mantissa, ".", "", 1), "0"), point + 1
}

// A number without its sign with so many decimals, half a step going up.
func decimalText(number float64, decimals int) (whole string, fraction string) {
	digits, point := decimalDigits(number)
	if point <= 0 {
		digits, point = strings.Repeat("0", 1-point)+digits, 1
	}
	if len(digits) < point {
		digits += strings.Repeat("0", point-len(digits))
	}
	if keep := point + decimals; keep < len(digits) {
		isUp := digits[keep] >= '5'
		held := []byte(digits[:keep])
		for i := len(held) - 1; isUp && i >= 0; i -= 1 {
			if held[i] < '9' {
				held[i] += 1
				isUp = false
			} else {
				held[i] = '0'
			}
		}
		digits = string(held)
		if isUp {
			digits = "1" + digits
			point += 1
		}
	}
	digits += strings.Repeat("0", max(0, point+decimals-len(digits)))
	return digits[:point], digits[point : point+decimals]
}

// A number that has no form of its own: as many digits as 11 letters hold.
func generalText(number float64) string {
	size := math.Abs(number)
	if number == 0 {
		return "0"
	}
	if size >= 1e11 || size < 1e-9 {
		mantissa, exponent, _ := strings.Cut(strconv.FormatFloat(number, 'e', 5, 64), "e")
		if strings.Contains(mantissa, ".") {
			mantissa = strings.TrimRight(strings.TrimRight(mantissa, "0"), ".")
		}
		return mantissa + "E" + exponent
	}
	decimals := 10
	if size >= 1 {
		decimals = max(0, 9-int(math.Floor(math.Log10(size))))
	}
	whole, fraction := decimalText(number, decimals)
	text := whole
	if fraction = strings.TrimRight(fraction, "0"); fraction != "" {
		text += "." + fraction
	}
	if number < 0 && strings.Trim(text, "0.") != "" {
		text = "-" + text
	}
	return text
}

// A number with all of its digits, as it is typed and written.
func exactText(number float64) string {
	text := strconv.FormatFloat(number, 'g', 15, 64)
	if held, _ := strconv.ParseFloat(text, 64); held != number {
		text = strconv.FormatFloat(number, 'g', -1, 64)
	}
	if strings.Contains(text, "e") {
		if size := math.Abs(number); size < 1e15 && size >= 1e-6 {
			text = strconv.FormatFloat(number, 'f', -1, 64)
		}
	}
	return strings.Replace(text, "e", "E", 1)
}

// A date as a workbook counts it, in days, and back. is1904 is the count of old Macs. The first count has a day that
// never was, 29 February 1900.
func dateOf(serial float64, is1904 bool) (time.Time, bool) {
	if serial < 0 || serial >= 2958466 {
		return time.Time{}, false
	}
	days, part := math.Modf(serial)
	first := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	if is1904 {
		first = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
	} else if days < 60 {
		first = time.Date(1899, 12, 31, 0, 0, 0, 0, time.UTC)
	}
	return first.AddDate(0, 0, int(days)).Add(time.Duration(math.Round(part*86400000)) * time.Millisecond), true
}

func serialOf(date time.Time, is1904 bool) float64 {
	date = time.Date(date.Year(), date.Month(), date.Day(), date.Hour(), date.Minute(), date.Second(), date.Nanosecond(), time.UTC)
	first := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	if is1904 {
		first = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	// a Duration ends after 292 years
	seconds := float64(date.Unix()-first.Unix()) + float64(date.Nanosecond())/1e9
	days := seconds / 86400
	if !is1904 && days < 61 {
		days -= 1
	}
	return days
}

type formatPiece struct {
	// '0' '#' '?' for a digit, '.', ',', '%', 'E', '/', '@', 'G' for a number's own form, 'l' for letters, 'd' for a part of
	// a date
	kind byte
	text string
}

// The parts of a form between its ;
// The longest form of a number: 255 letters are what other programs take.
const formatByteCount = 4 * 255

func formatSections(format string) []string {
	sections := []string{}
	start := 0
	for i := 0; i < len(format); i += 1 {
		switch format[i] {
		case '"':
			if end := strings.IndexByte(format[i+1:], '"'); end >= 0 {
				i += end + 1
			}
		case '\\', '_', '*':
			i += 1
		case ';':
			sections = append(sections, format[start:i])
			start = i + 1
		}
	}
	return append(sections, format[start:])
}

func formatPieces(section string) (pieces []formatPiece, isDate bool) {
	add := func(kind byte, text string) {
		if last := len(pieces) - 1; kind == 'l' && last >= 0 && pieces[last].kind == 'l' {
			pieces[last].text += text
			return
		}
		pieces = append(pieces, formatPiece{kind: kind, text: text})
	}
	for i := 0; i < len(section); {
		c := section[i]
		rest := section[i:]
		switch {
		case c == '"':
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				end = len(rest) - 1
			}
			add('l', rest[1:1+end])
			i += min(end+2, len(rest))
		case c == '\\' && len(rest) > 1:
			_, size := utf8.DecodeRuneInString(rest[1:])
			add('l', rest[1:1+size])
			i += 1 + size
		case (c == '_' || c == '*') && len(rest) > 1:
			_, size := utf8.DecodeRuneInString(rest[1:])
			if c == '_' {
				add('l', " ")
			}
			i += 1 + size
		case c == '[':
			end := strings.IndexByte(rest, ']')
			if end < 0 {
				return nil, false
			}
			inside := rest[1:end]
			switch low := strings.ToLower(inside); {
			case strings.HasPrefix(inside, "$"):
				symbol, _, _ := strings.Cut(inside[1:], "-")
				add('l', symbol)
			case low != "" && (strings.Trim(low, "h") == "" || strings.Trim(low, "m") == "" || strings.Trim(low, "s") == ""):
				add('d', "["+low[:1]+"]"+formatInt(len(low)))
				isDate = true
			}
			i += end + 1
		case len(rest) >= 7 && strings.EqualFold(rest[:7], "general"):
			add('G', "")
			i += 7
		case len(rest) >= 5 && strings.EqualFold(rest[:5], "am/pm"):
			add('d', "a")
			isDate = true
			i += 5
		case len(rest) >= 3 && strings.EqualFold(rest[:3], "a/p"):
			add('d', "a")
			isDate = true
			i += 3
		case strings.IndexByte("yYmMdDhHsSeEbBgG", c) >= 0:
			if (c == 'E' || c == 'e') && len(rest) > 1 && (rest[1] == '+' || rest[1] == '-') {
				add('E', rest[:2])
				i += 2
				continue
			}
			count := 1
			for count < len(rest) && rest[count]|0x20 == c|0x20 {
				count += 1
			}
			letter := c | 0x20
			if letter == 'e' || letter == 'b' {
				letter, count = 'y', 4
			}
			if letter != 'g' {
				add('d', string(letter)+formatInt(count))
				isDate = true
			}
			i += len(rest[:1])
			for i < len(section) && section[i]|0x20 == c|0x20 {
				i += 1
			}
		case strings.IndexByte("0#?.,%/@", c) >= 0:
			add(c, rest[:1])
			i += 1
		default:
			_, size := utf8.DecodeRuneInString(rest)
			add('l', rest[:size])
			i += size
		}
	}
	if isDate {
		for i := range pieces {
			if kind := pieces[i].kind; kind == '.' && i+1 < len(pieces) && pieces[i+1].kind == '0' {
				continue
			} else if strings.IndexByte("#?.,%/", kind) >= 0 {
				pieces[i].kind = 'l'
			}
		}
	}
	return pieces, isDate
}

// Whether a form shows dates or times.
func isDateFormat(format string) bool {
	_, isDate := formatPieces(formatSections(format)[0])
	return isDate
}

// [<=99] at the start of a part.
func formatCondition(section string) (func(number float64) bool, bool) {
	for strings.HasPrefix(section, "[") {
		end := strings.IndexByte(section, ']')
		if end < 0 {
			return nil, false
		}
		inside := section[1:end]
		for _, sign := range []string{"<=", ">=", "<>", "<", ">", "="} {
			if rest, ok := strings.CutPrefix(inside, sign); ok {
				limit, err := strconv.ParseFloat(rest, 64)
				if err != nil {
					return nil, false
				}
				return func(number float64) bool {
					switch sign {
					case "<=":
						return number <= limit
					case ">=":
						return number >= limit
					case "<>":
						return number != limit
					case "<":
						return number < limit
					case ">":
						return number > limit
					}
					return number == limit
				}, true
			}
		}
		section = section[end+1:]
	}
	return nil, false
}

// A value as a cell of that form shows it.
func formattedText(value cellValue, format string, is1904 bool) string {
	if len(format) > formatByteCount {
		format = ""
	}
	switch value.kind {
	case valueEmpty:
		return ""
	case valueError:
		return value.text
	case valueBool:
		if value.number != 0 {
			return "TRUE"
		}
		return "FALSE"
	case valueText:
		sections := formatSections(format)
		if len(sections) == 4 && strings.Contains(sections[3], "@") {
			if int64(strings.Count(sections[3], "@"))*int64(len(value.text)) > cellByteCount {
				return value.text
			}
			text := strings.Builder{}
			pieces, _ := formatPieces(sections[3])
			for _, piece := range pieces {
				if piece.kind == '@' {
					text.WriteString(value.text)
				} else if piece.kind == 'l' {
					text.WriteString(piece.text)
				}
			}
			return text.String()
		}
		return value.text
	}
	if format == "" || strings.EqualFold(format, "general") || format == "@" {
		return generalText(value.number)
	}
	return formattedNumber(value.number, format, is1904)
}

func formattedNumber(number float64, format string, is1904 bool) string {
	sections := formatSections(format)
	if len(sections) > 3 {
		sections = sections[:3]
	}
	section, isNegativeOwn := sections[0], false
	if condition, ok := formatCondition(sections[0]); ok {
		if !condition(number) && len(sections) > 1 {
			section = sections[1]
			if condition, ok := formatCondition(sections[1]); len(sections) > 2 && (ok && !condition(number) || !ok && number < 0) {
				section = sections[2]
			}
		}
	} else if number < 0 && len(sections) > 1 {
		section, isNegativeOwn = sections[1], true
	} else if number == 0 && len(sections) > 2 {
		section = sections[2]
	}
	pieces, isDate := formatPieces(section)
	if isDate {
		if text, ok := formattedDate(number, pieces, is1904); ok {
			return text
		}
		return generalText(number)
	}
	sign := ""
	if number < 0 && !isNegativeOwn {
		sign = "-"
	}
	size := math.Abs(number)
	first, last, point, exponent, slash := -1, -1, -1, -1, -1
	for i, piece := range pieces {
		switch piece.kind {
		case '0', '#', '?':
			if first < 0 {
				first = i
			}
			last = i
		case '.':
			if point < 0 && exponent < 0 {
				point = i
			}
		case 'E':
			if exponent < 0 {
				exponent = i
			}
		case '/':
			slash = i
		case '%':
			size *= 100
		case 'G', '@':
			pieces[i] = formatPiece{kind: 'l', text: generalText(size)}
		}
	}
	if first < 0 {
		text := strings.Builder{}
		text.WriteString(sign)
		for _, piece := range pieces {
			if piece.kind == 'l' || piece.kind == '%' {
				text.WriteString(piece.text)
			}
		}
		return text.String()
	}
	if slash >= 0 && exponent < 0 && point < 0 {
		return sign + formattedFraction(size, pieces, slash)
	}
	hasThousands := false
	for i, piece := range pieces {
		if piece.kind != ',' {
			continue
		}
		if i > first && i < last && (point < 0 || i < point) {
			hasThousands = true
		} else if i > last || point >= 0 && i == point-1 {
			size /= 1000
		}
	}
	wholeEnd := len(pieces)
	if exponent >= 0 {
		wholeEnd = exponent
	}
	if point >= 0 {
		wholeEnd = point
	}
	decimals, wholeCount := 0, 0
	for i, piece := range pieces {
		if strings.IndexByte("0#?", piece.kind) < 0 || exponent >= 0 && i > exponent {
			continue
		}
		if i < wholeEnd {
			wholeCount += 1
		} else {
			decimals += 1
		}
	}
	power := 0
	if exponent >= 0 && size > 0 {
		_, place := decimalDigits(size)
		power = place - 1
		if wholeCount > 1 {
			power -= ((power % wholeCount) + wholeCount) % wholeCount
		}
		size /= math.Pow(10, float64(power))
		if whole, _ := decimalText(size, decimals); wholeCount == 1 && len(whole) > 1 {
			power += 1
			size /= 10
		}
	}
	whole, fraction := decimalText(size, min(decimals, 30))
	fraction += strings.Repeat("0", decimals-len(fraction))
	whole = strings.TrimLeft(whole, "0")
	// from the right, each place takes a digit and the first takes the rest
	parts := []string{}
	taken := 0
	put := func(digit string) {
		if hasThousands && taken > 0 && taken%3 == 0 && digit != "" && digit != " " {
			digit += ","
		}
		parts = append(parts, digit)
		taken += 1
	}
	for i := wholeEnd - 1; i >= 0; i -= 1 {
		piece := pieces[i]
		switch piece.kind {
		case 'l', '%':
			parts = append(parts, piece.text)
		case '0', '#', '?':
			if whole != "" {
				put(whole[len(whole)-1:])
				whole = whole[:len(whole)-1]
			} else if piece.kind == '0' {
				put("0")
			} else if piece.kind == '?' {
				put(" ")
			}
			if i == first {
				for whole != "" {
					put(whole[len(whole)-1:])
					whole = whole[:len(whole)-1]
				}
			}
		}
	}
	text := strings.Builder{}
	text.WriteString(sign)
	for i := len(parts) - 1; i >= 0; i -= 1 {
		text.WriteString(parts[i])
	}
	if whole != "" && first >= wholeEnd {
		// .00 has no place for what is before the point
		text.WriteString(whole)
	}
	shown := len(strings.TrimRight(fraction, "0"))
	place := 0
	for i := wholeEnd; i < len(pieces); i += 1 {
		piece := pieces[i]
		switch piece.kind {
		case '.':
			text.WriteByte('.')
		case 'l', '%':
			text.WriteString(piece.text)
		case 'E':
			if power < 0 {
				text.WriteString("E-")
			} else {
				text.WriteString("E" + strings.TrimPrefix(piece.text[1:], "-"))
			}
			digits := formatInt(max(power, -power))
			count := 0
			for _, one := range pieces[i+1:] {
				if one.kind == '0' {
					count += 1
				}
			}
			text.WriteString(strings.Repeat("0", max(0, count-len(digits))) + digits)
			for _, one := range pieces[i+1:] {
				if one.kind == 'l' {
					text.WriteString(one.text)
				}
			}
			return text.String()
		case '0', '#', '?':
			if place >= len(fraction) {
				continue
			}
			if piece.kind == '0' || place < shown {
				text.WriteString(fraction[place : place+1])
			} else if piece.kind == '?' {
				text.WriteByte(' ')
			}
			place += 1
		}
	}
	return text.String()
}

// 1 3/4: the nearest that the places under the line hold.
func formattedFraction(size float64, pieces []formatPiece, slash int) string {
	most, fixed, hasWhole := 1, 0, false
	for _, piece := range pieces[slash+1:] {
		if strings.IndexByte("0#?", piece.kind) >= 0 {
			most = min(most*10, 100000)
		} else if piece.kind == 'l' {
			if number, err := strconv.Atoi(strings.TrimSpace(piece.text)); err == nil && number > 0 {
				fixed = min(number, 100000)
			}
		}
	}
	isGap := false
	for _, piece := range pieces[:slash] {
		if piece.kind == 'l' {
			isGap = true
		} else if isGap && strings.IndexByte("0#?", piece.kind) >= 0 {
			hasWhole = true
		}
	}
	whole, part := 0.0, size
	if hasWhole {
		whole, part = math.Modf(size)
	}
	above, under := 0, 1
	if fixed > 0 {
		above, under = int(math.Round(part*float64(fixed))), fixed
	} else {
		best := math.Inf(1)
		for i := 1; i < most; i += 1 {
			held := math.Round(part * float64(i))
			if off := math.Abs(part - held/float64(i)); off < best-1e-12 {
				best, above, under = off, int(held), i
			}
		}
	}
	if hasWhole && above == under {
		whole, above = whole+1, 0
	}
	if hasWhole && above == 0 {
		return exactText(whole)
	}
	text := formatInt(above) + "/" + formatInt(under)
	if hasWhole && whole > 0 {
		text = exactText(whole) + " " + text
	}
	return text
}

func formattedDate(serial float64, pieces []formatPiece, is1904 bool) (string, bool) {
	// what is shown is cut, not rounded, but for the smallest part
	decimals, hasSeconds, isHalfDay, isElapsed := 0, false, false, false
	for i, piece := range pieces {
		if piece.kind == '.' {
			for _, one := range pieces[i+1:] {
				if one.kind != '0' {
					break
				}
				decimals += 1
			}
		}
		if piece.kind == 'd' {
			hasSeconds = hasSeconds || piece.text[0] == 's' || strings.HasPrefix(piece.text, "[s")
			isHalfDay = isHalfDay || piece.text == "a"
			isElapsed = isElapsed || piece.text[0] == '['
		}
	}
	step := math.Pow(10, float64(min(decimals, 3)))
	seconds := math.Round(math.Abs(serial)*86400*step) / step
	if !hasSeconds {
		seconds = math.Floor(seconds + 0.5)
	}
	date, ok := dateOf(math.Max(serial, 0), is1904)
	if !ok || serial < 0 && !isElapsed {
		return "", false
	}
	date = date.Add(time.Duration(500/step) * time.Millisecond)
	text := strings.Builder{}
	if serial < 0 {
		text.WriteByte('-')
	}
	pad := func(value int, count int) {
		digits := formatInt(value)
		text.WriteString(strings.Repeat("0", max(0, count-len(digits))) + digits)
	}
	isMinutes := func(at int) bool {
		for i := at - 1; i >= 0; i -= 1 {
			if pieces[i].kind == 'd' {
				if pieces[i].text[0] == 'h' || strings.HasPrefix(pieces[i].text, "[h") {
					return true
				}
				break
			}
		}
		for i := at + 1; i < len(pieces); i += 1 {
			if pieces[i].kind == 'd' {
				return pieces[i].text[0] == 's'
			}
		}
		return false
	}
	for i := 0; i < len(pieces); i += 1 {
		piece := pieces[i]
		if piece.kind == 'l' {
			text.WriteString(piece.text)
			continue
		}
		if piece.kind == '.' {
			text.WriteByte('.')
			fraction := int(math.Round((seconds - math.Floor(seconds)) * math.Pow(10, float64(decimals))))
			pad(fraction, decimals)
			i += decimals
			continue
		}
		if piece.kind != 'd' {
			continue
		}
		if piece.text[0] == '[' {
			count, _ := strconv.Atoi(piece.text[3:])
			value := seconds
			switch piece.text[1] {
			case 'h':
				value = math.Floor(seconds / 3600)
			case 'm':
				value = math.Floor(seconds / 60)
			}
			pad(int(math.Floor(value)), count)
			continue
		}
		if piece.text == "a" {
			if date.Hour() < 12 {
				text.WriteString("AM")
			} else {
				text.WriteString("PM")
			}
			continue
		}
		count, _ := strconv.Atoi(piece.text[1:])
		switch piece.text[0] {
		case 'y':
			if count <= 2 {
				pad(date.Year()%100, 2)
			} else {
				pad(date.Year(), 4)
			}
		case 'm':
			if count <= 2 && isMinutes(i) {
				pad(date.Minute(), count)
				continue
			}
			switch count {
			case 1, 2:
				pad(int(date.Month()), count)
			case 3:
				text.WriteString(date.Month().String()[:3])
			case 5:
				text.WriteString(date.Month().String()[:1])
			default:
				text.WriteString(date.Month().String())
			}
		case 'd':
			switch count {
			case 1, 2:
				pad(date.Day(), count)
			case 3:
				text.WriteString(date.Weekday().String()[:3])
			default:
				text.WriteString(date.Weekday().String())
			}
		case 'h':
			hour := date.Hour()
			if isHalfDay {
				hour = (hour+11)%12 + 1
			}
			pad(hour, min(count, 2))
		case 's':
			if decimals > 0 {
				pad(int(math.Floor(seconds))%60, min(count, 2))
			} else {
				pad(date.Second(), min(count, 2))
			}
		}
	}
	return text.String(), true
}

// What a person typed in a cell. format is a form that the value brings, 0 for none: a cell that has no form takes it.
func readInput(typed string, is1904 bool) (value cellValue, format int) {
	text := strings.TrimSpace(typed)
	if text == "" {
		if typed != "" {
			return textValue(typed), 0
		}
		return cellValue{}, 0
	}
	if strings.EqualFold(text, "true") || strings.EqualFold(text, "false") {
		return boolValue(strings.EqualFold(text, "true")), 0
	}
	for _, one := range formulaErrors {
		if strings.EqualFold(text, one) {
			return errorValue(one), 0
		}
	}
	if number, format, ok := readNumber(text); ok {
		return numberValue(number), format
	}
	if serial, format, ok := readDate(text, is1904); ok {
		return numberValue(serial), format
	}
	return textValue(typed), 0
}

func readNumber(text string) (float64, int, bool) {
	if len(text) > 40 {
		return 0, 0, false
	}
	isNegative := false
	if strings.HasPrefix(text, "(") && strings.HasSuffix(text, ")") {
		isNegative, text = true, text[1:len(text)-1]
	}
	if rest, ok := strings.CutPrefix(text, "-"); ok && !isNegative {
		isNegative, text = true, strings.TrimSpace(rest)
	} else {
		text = strings.TrimPrefix(text, "+")
	}
	format := 0
	if rest, ok := strings.CutSuffix(text, "%"); ok {
		format, text = formatPercent, strings.TrimSpace(rest)
	}
	for _, symbol := range []string{"$", "€", "£", "¥"} {
		text = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, symbol), symbol))
	}
	if text == "" || !('0' <= text[0] && text[0] <= '9' || text[0] == '.') {
		return 0, 0, false
	}
	whole, fraction, hasPoint := strings.Cut(text, ".")
	if strings.Contains(whole, ",") {
		groups := strings.Split(whole, ",")
		isGrouped := len(groups[0]) > 0 && len(groups[0]) <= 3
		for _, group := range groups[1:] {
			isGrouped = isGrouped && len(group) == 3 && strings.Trim(group, "0123456789") == ""
		}
		switch {
		case isGrouped:
			whole = strings.Join(groups, "")
		case !hasPoint && len(groups) == 2 && groups[1] != "" && strings.Trim(groups[1], "0123456789") == "":
			// 12,5 as much of the world writes it
			whole, fraction, hasPoint = groups[0], groups[1], true
		default:
			return 0, 0, false
		}
	}
	plain := whole
	if hasPoint {
		plain += "." + fraction
	}
	if strings.Trim(plain, "0123456789.eE+-") != "" {
		return 0, 0, false
	}
	number, err := strconv.ParseFloat(plain, 64)
	if err != nil || math.IsInf(number, 0) {
		return 0, 0, false
	}
	if format == formatPercent {
		if number /= 100; strings.Trim(fraction, "0") != "" {
			format = formatPercents
		}
	}
	if isNegative {
		number = -number
	}
	return number, format, true
}

func readDate(text string, is1904 bool) (float64, int, bool) {
	if len(text) > 40 || !strings.ContainsAny(text, "0123456789") {
		return 0, 0, false
	}
	times := []struct {
		layout string
		format int
	}{{"15:04", formatTime}, {"15:04:05", formatTimeLong}, {"3:04 PM", 18}, {"3:04PM", 18}, {"3:04:05 PM", 19}, {"3 PM", 18}, {"3PM", 18}}
	upper := strings.ToUpper(text)
	for _, one := range times {
		if at, err := time.Parse(one.layout, upper); err == nil {
			return (float64(at.Hour())*3600 + float64(at.Minute())*60 + float64(at.Second())) / 86400, one.format, true
		}
	}
	dates := []string{"2006-1-2", "2006/1/2", "1/2/2006", "1/2/06", "2.1.2006", "2.1.06", "2 Jan 2006", "2 January 2006", "2-Jan-2006", "2-Jan-06", "Jan 2, 2006", "January 2, 2006", "Jan 2 2006"}
	for _, layout := range dates {
		if at, err := time.Parse(layout, text); err == nil && at.Year() >= 1900 {
			return serialOf(at, is1904), formatDate, true
		}
	}
	for _, layout := range dates[:5] {
		for _, one := range times[:3] {
			for _, between := range []string{" ", "T"} {
				if at, err := time.Parse(layout+between+one.layout, upper); err == nil && at.Year() >= 1900 {
					return serialOf(at, is1904), formatDateTime, true
				}
			}
		}
	}
	return 0, 0, false
}

// A value as it is typed again: a date as a date, a percentage with its sign, and a text that would mean something else
// with a ' before it.
func inputText(value cellValue, format string, is1904 bool) string {
	switch value.kind {
	case valueNumber:
		if format == "" {
			break
		}
		if isDateFormat(format) {
			_, part := math.Modf(value.number)
			shown := "yyyy-mm-dd"
			if value.number < 1 && value.number >= 0 {
				shown = "h:mm:ss"
			} else if part != 0 {
				shown = "yyyy-mm-dd h:mm:ss"
			}
			if strings.HasPrefix(format, "[") || value.number < 0 {
				break
			}
			return strings.TrimSuffix(formattedNumber(value.number, shown, is1904), ":00")
		}
		if strings.Contains(formatSections(format)[0], "%") {
			if percent := exactText(math.Round(value.number*1e14) / 1e12); !strings.Contains(percent, "E") {
				return percent + "%"
			}
		}
	case valueText:
		if format != "@" {
			if held, _ := readInput(value.text, is1904); held.kind != valueText || strings.HasPrefix(value.text, "=") || strings.HasPrefix(value.text, "'") {
				return "'" + value.text
			}
		}
		return value.text
	case valueEmpty:
		return ""
	}
	if value.kind == valueNumber {
		return exactText(value.number)
	}
	return formattedText(value, "", is1904)
}
