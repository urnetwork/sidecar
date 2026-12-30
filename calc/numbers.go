package calc

import (
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/decimal"
)

// What a text of digits, points and commas means as a number, in each of the two ways of the world: 1,234.50 and 1.234,50.
// Where only one of them reads it, that is its meaning. Where both do and differ, as for 1,234, nothing here decides.
type numberReading struct {
	number decimal.Number
	places int
	ok     bool
}

func (self numberReading) same(other numberReading) bool {
	return self.ok && other.ok && self.number.Compare(other.number) == 0
}

func readNumber(text string) (point numberReading, comma numberReading) {
	return readNumberWith(text, '.', ','), readNumberWith(text, ',', '.')
}

// Reads digits with at most one mark before the decimals, and thousands parted by the other mark, all of them or none.
func readNumberWith(text string, mark byte, thousands byte) numberReading {
	whole, fraction, hasFraction := strings.Cut(text, string(mark))
	if hasFraction && !allDigits(fraction) || whole == "" && fraction == "" {
		return numberReading{}
	}
	if groups := strings.Split(whole, string(thousands)); 1 < len(groups) {
		if len(groups[0]) == 0 || 3 < len(groups[0]) || groups[0][0] == '0' ||
			slices.ContainsFunc(groups[1:], func(group string) bool { return len(group) != 3 }) {
			return numberReading{}
		}
		whole = strings.Join(groups, "")
	}
	if !allDigits(whole) {
		return numberReading{}
	}
	return numberReading{number: digitsNumber(whole, fraction), places: len(fraction), ok: true}
}

func digitsNumber(whole string, fraction string) decimal.Number {
	digits := whole + fraction
	if len(digits) <= 18 {
		small, _ := strconv.ParseInt("0"+digits, 10, 64)
		return decimal.Number{Value: big.NewInt(small), Scale: len(fraction)}
	}
	value, _ := new(big.Int).SetString(digits, 10)
	return decimal.Number{Value: value, Scale: len(fraction)}
}

func allDigits(text string) bool {
	for i := range len(text) {
		if text[i] < '0' || '9' < text[i] {
			return false
		}
	}
	return true
}

// A number times a power of ten, as 1.5e3 writes it.
func powered(reading numberReading, exponent int) numberReading {
	if exponent < 0 {
		reading.number = decimal.Number{Value: reading.number.Value, Scale: reading.number.Scale - exponent}
		reading.places = 0
		return reading
	}
	reading.number = trimmed(decimal.Number{Value: new(big.Int).Mul(reading.number.Value, decimal.Power10(exponent)), Scale: reading.number.Scale}, 0)
	reading.places = 0
	return reading
}

// The signs and codes that stand beside an amount of money.
var moneySigns = []string{"$", "€", "£", "¥", "₹", "₽", "₩", "₺", "₪", "฿"}

// Those of countries that write 1,250.00.
var pointMoney = []string{"$", "£", "¥", "₹", "₩", "USD", "GBP", "JPY", "AUD", "NZD", "INR", "CNY", "SGD", "HKD", "KRW", "MXN"}

var moneyCodes = []string{"USD", "EUR", "GBP", "CHF", "JPY", "CAD", "AUD", "NZD", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF", "INR", "CNY", "BRL", "MXN", "ZAR", "SGD",
	"HKD", "KRW", "TRY", "ILS"}

// What a cell says as a number, as a person writes one in a table: with a sign, money's sign or code, thousands, a percent sign, or
// in brackets for a number below 0.
type cellReading struct {
	point, comma numberReading
	money        string
}

func readCell(text string) (cellReading, bool) {
	text = strings.TrimSpace(text)
	if text == "" || 100 < len(text) || !strings.ContainsAny(text, "0123456789") {
		return cellReading{}, false
	}
	reading, negative, percent := cellReading{}, false, false
	if inner, ok := strings.CutPrefix(text, "("); ok && strings.HasSuffix(inner, ")") {
		text, negative = strings.TrimSpace(inner[:len(inner)-1]), true
	}
	signed := negative
	for {
		first, size := utf8.DecodeRuneInString(text)
		if first == '-' || first == '−' || first == '+' {
			if signed {
				return cellReading{}, false
			}
			signed, negative = true, first != '+'
			text = strings.TrimLeft(text[size:], " \u00a0\u202f")
			continue
		}
		rest, money := cutMoney(text)
		if money == "" {
			break
		}
		if reading.money != "" {
			return cellReading{}, false
		}
		text, reading.money = rest, money
	}
	if rest, ok := strings.CutSuffix(text, "%"); ok {
		text, percent = strings.TrimSpace(rest), true
	}
	digits, exponent := withoutSpaces(text), 0
	if at := strings.IndexAny(digits, "eE"); 0 < at {
		power, err := strconv.Atoi(digits[at+1:])
		if err != nil || 400 < max(power, -power) {
			return cellReading{}, false
		}
		digits, exponent = digits[:at], power
	}
	reading.point, reading.comma = readNumber(digits)
	if !strings.ContainsAny(digits, "0123456789") || !reading.point.ok && !reading.comma.ok {
		return cellReading{}, false
	}
	for _, one := range []*numberReading{&reading.point, &reading.comma} {
		if !one.ok {
			continue
		}
		if exponent != 0 {
			*one = powered(*one, exponent)
		}
		if percent {
			one.number, one.places = decimal.Number{Value: one.number.Value, Scale: one.number.Scale + 2}, 0
		}
		if negative {
			one.number = one.number.Negate()
		}
	}
	return reading, true
}

// The text without money's sign or code at one of its ends, and which it was.
func cutMoney(text string) (rest string, money string) {
	for _, sign := range moneySigns {
		if rest, ok := strings.CutPrefix(text, sign); ok {
			return strings.TrimSpace(rest), sign
		}
		if rest, ok := strings.CutSuffix(text, sign); ok {
			return strings.TrimSpace(rest), sign
		}
	}
	if len(text) < 4 {
		return text, ""
	}
	if code := strings.ToUpper(text[:3]); slices.Contains(moneyCodes, code) && !isLetter(text[3:]) {
		return strings.TrimSpace(text[3:]), code
	}
	if code := strings.ToUpper(text[len(text)-3:]); slices.Contains(moneyCodes, code) && !unicode.IsLetter(rune(text[len(text)-4])) {
		return strings.TrimSpace(text[:len(text)-3]), code
	}
	return text, ""
}

func isLetter(text string) bool {
	first, _ := utf8.DecodeRuneInString(text)
	return unicode.IsLetter(first)
}

// Takes the spaces out of 1 234 567,50, where each parts three digits. Any other text stays.
func withoutSpaces(text string) string {
	if !strings.ContainsAny(text, " \u00a0\u202f\u2009'’") {
		return text
	}
	groups := strings.FieldsFunc(text, func(c rune) bool { return strings.ContainsRune(" \u00a0\u202f\u2009'’", c) })
	last := len(groups) - 1
	for i, group := range groups {
		size := len(group)
		if i == last {
			if at := strings.IndexAny(group, ".,"); 0 <= at {
				size = at
			}
		}
		if i == 0 && (3 < size || group == "" || group[0] == '0') || i != 0 && size != 3 {
			return text
		}
	}
	return strings.Join(groups, "")
}

// Whether a text is a day as the standard writes it, with or without a time.
func isDay(text string) bool {
	if len(text) < 10 || text[4] != '-' || text[7] != '-' || !allDigits(text[:4]) || !allDigits(text[5:7]) || !allDigits(text[8:10]) {
		return false
	}
	if 10 < len(text) && !strings.ContainsRune("T ", rune(text[10])) {
		return false
	}
	return "00" < text[5:7] && text[5:7] < "13" && "00" < text[8:10] && text[8:10] < "32"
}
