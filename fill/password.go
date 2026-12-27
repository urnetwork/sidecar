package fill

// A new password for a site, drawn from the system's randomness.

import (
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

var ErrPasswordLength = errors.New("a password's length is out of its bounds")

// The symbols of a drawn password where the site names none: those that sites take most, so that a drawn password is rarely
// refused.
const passwordSymbols = "!#$%&*+-.:=?@_"

const (
	passwordLowercase = "abcdefghijklmnopqrstuvwxyz"
	passwordUppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	passwordDigits    = "0123456789"
)

// What a drawn password has.
type PasswordSettings struct {
	// 24 characters, as every app's fill draws.
	Length int
	// The bounds on what a site may ask for: 8 and 64. A site that wants less than MinLength gets MinLength.
	MinLength int
	MaxLength int
	// The characters it is drawn from, by class, each of which it has at least once.
	Classes []string
	// The most of one character in a row, 0 for no bound.
	MaxConsecutive int
}

// The one default.
func DefaultPasswordSettings() *PasswordSettings {
	return &PasswordSettings{
		Length: 24, MinLength: 8, MaxLength: 64,
		Classes: []string{passwordLowercase, passwordUppercase, passwordDigits, passwordSymbols},
	}
}

// The settings with a site's own password rules on top, as the passwordrules attribute writes them ("minlength: 20;
// required: lower; required: upper; allowed: [-_]; max-consecutive: 2"). A rule that this doesn't know, or one out of
// bounds, changes nothing.
func (self *PasswordSettings) WithRules(rules string) *PasswordSettings {
	next := *self
	required := []string{}
	allowed := []string{}
	leastLength, mostLength := 0, next.MaxLength
	for _, rule := range passwordRulesOf(rules) {
		name, value, _ := strings.Cut(rule, ":")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		count, err := strconv.Atoi(value)
		isCount := err == nil && 0 < count
		switch name {
		case "minlength":
			if isCount {
				leastLength = max(leastLength, count)
			}
		case "maxlength":
			if isCount {
				mostLength = min(mostLength, count)
			}
		case "max-consecutive":
			if isCount {
				next.MaxConsecutive = count
			}
		case "required", "allowed":
			// the classes that one rule lists count as one: any of them will do
			characters := passwordCharactersOf(value)
			if characters == "" {
				continue
			}
			if name == "required" {
				required = append(required, characters)
			} else {
				allowed = append(allowed, characters)
			}
		}
	}
	if 0 < len(required)+len(allowed) {
		next.Classes = required
		if len(required) == 0 {
			next.Classes = allowed
		} else if extra := strings.Join(allowed, ""); extra != "" {
			// allowed and not needed: it widens the first class, which a password has anyway
			next.Classes = append([]string{required[0] + extra}, required[1:]...)
		}
	}
	next.Length = min(max(next.Length, leastLength, next.MinLength), max(mostLength, next.MinLength))
	return &next
}

// A site's rules, split at the semicolons outside a set of characters.
func passwordRulesOf(rules string) []string {
	parts := []string{}
	start, inSet := 0, false
	for index := range len(rules) {
		switch {
		case rules[index] == '[':
			inSet = true
		case rules[index] == ']':
			inSet = false
		case rules[index] == ';' && !inSet:
			parts = append(parts, rules[start:index])
			start = index + 1
		}
	}
	return append(parts, rules[start:])
}

// The printable ASCII characters that a rule's value names, each once: classes by name and sets in brackets.
func passwordCharactersOf(value string) string {
	characters := ""
	add := func(more string) {
		for _, character := range []byte(more) {
			if '!' <= character && character <= '~' && strings.IndexByte(characters, character) < 0 {
				characters += string(character)
			}
		}
	}
	if start, end := strings.IndexByte(value, '['), strings.LastIndexByte(value, ']'); 0 <= start && start < end {
		add(value[start+1 : end])
		value = value[:start] + value[end+1:]
	}
	for _, name := range strings.Split(value, ",") {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "lower":
			add(passwordLowercase)
		case "upper":
			add(passwordUppercase)
		case "digit":
			add(passwordDigits)
		case "special":
			add(passwordSymbols)
		case "ascii-printable", "unicode":
			add(passwordLowercase + passwordUppercase + passwordDigits + passwordSymbols)
		}
	}
	return characters
}

// Draws a password that has every class at least once. A draw that breaks a rule is thrown away whole, so all the others
// stay equally likely.
func Password(settings *PasswordSettings) (string, error) {
	if settings == nil || settings.Length < max(1, settings.MinLength, len(settings.Classes)) || settings.MaxLength < settings.Length {
		return "", ErrPasswordLength
	}
	characters := ""
	for _, class := range settings.Classes {
		for _, character := range []byte(class) {
			if strings.IndexByte(characters, character) < 0 {
				characters += string(character)
			}
		}
	}
	if characters == "" || slices.Contains(settings.Classes, "") {
		return "", ErrPasswordLength
	}
	if 0 < settings.MaxConsecutive && len(characters) == 1 {
		return "", ErrPasswordLength
	}
	size := big.NewInt(int64(len(characters)))
	password := make([]byte, settings.Length)
	for {
		for position := range password {
			index, err := rand.Int(rand.Reader, size)
			if err != nil {
				return "", err
			}
			password[position] = characters[index.Int64()]
		}
		if settings.holds(password) {
			return string(password), nil
		}
	}
}

// Whether a draw has every class, and no character too often in a row.
func (self *PasswordSettings) holds(password []byte) bool {
	for _, class := range self.Classes {
		if !strings.ContainsAny(class, string(password)) {
			return false
		}
	}
	run := 1
	for position := 1; position < len(password); position += 1 {
		if password[position] != password[position-1] {
			run = 1
			continue
		}
		run += 1
		if 0 < self.MaxConsecutive && self.MaxConsecutive < run {
			return false
		}
	}
	return true
}
