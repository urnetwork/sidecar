//go:build !ios_extension

// AN-9's password generator for mail vault entries (B7's preview and redraw). Each draw uses system randomness
// and returns a password directly to its caller. The caller names the length and the classes; the bounds on the
// length are MailPasswordSettings, which a MailClient reads from its MailSettings' Password
// (mail_password_book.go).

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
)

// Selects a combination of character classes that a password must cover.
type mailPasswordClass uint8

const (
	mailPasswordLowercase mailPasswordClass = 1 << iota
	mailPasswordUppercase
	mailPasswordDigits
	mailPasswordSymbols

	mailPasswordSupportedClasses = mailPasswordLowercase | mailPasswordUppercase | mailPasswordDigits | mailPasswordSymbols
)

// The generator's bounds, supplied by the component using it (MailSettings' Password). Both must be positive, and
// nil or a non-positive bound refuses every draw.
type MailPasswordSettings struct {
	// The fewest bytes a draw takes, raised to the number of requested classes if necessary: 4.
	MinLength int
	// The most bytes a draw takes: 64.
	MaxLength int
}

// The one default.
func DefaultMailPasswordSettings() *MailPasswordSettings {
	return &MailPasswordSettings{
		MinLength: 4,
		MaxLength: 64,
	}
}

// Whether every value is in range.
func (self *MailPasswordSettings) valid() bool {
	return self != nil && 0 < self.MinLength && self.MinLength <= self.MaxLength
}

// The requested length and enabled character classes for one draw.
type mailPasswordPolicy struct {
	length  int
	classes mailPasswordClass
}

var (
	errMailPasswordClasses = errors.New("mail password policy requires one or more supported character classes")
	errMailPasswordLength  = errors.New("mail password length outside allowed range")
	errMailPasswordRandom  = errors.New("mail password randomness unavailable")
)

// Draws a password for the requested length and distinct character classes from system randomness, within the
// settings' bounds. The caller owns the result and the context that bounds the draw.
func GenerateMailPassword(ctx context.Context, settings *MailPasswordSettings, length int, classNames []string) (string, error) {
	policy := mailPasswordPolicy{length: length, classes: mailPasswordClassesOf(classNames)}
	password, err := generateMailPassword(ctx, settings, policy, rand.Reader)
	switch err {
	case errMailPasswordClasses, errMailPasswordLength:
		return "", fmt.Errorf("%w: %w", ErrMailClientInvalid, err)
	default:
		return password, err
	}
}

// Maps the policy names to the generator's classes. A repeated or unknown name makes the policy invalid.
func mailPasswordClassesOf(classNames []string) mailPasswordClass {
	var classes mailPasswordClass
	for _, name := range classNames {
		var class mailPasswordClass
		switch name {
		case "lowercase":
			class = mailPasswordLowercase
		case "uppercase":
			class = mailPasswordUppercase
		case "digits":
			class = mailPasswordDigits
		case "symbols":
			class = mailPasswordSymbols
		default:
			return 0
		}
		if classes&class != 0 {
			return 0
		}
		classes |= class
	}
	return classes
}

// Draws within the caller's lifetime and withholds a result if that lifetime ends during the draw.
func generateMailPassword(ctx context.Context, settings *MailPasswordSettings, policy mailPasswordPolicy, random io.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	password, err := generateMailPasswordFromReader(settings, policy, mailPasswordRandomReader{ctx: ctx, reader: random})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	return password, err
}

// Stops further entropy reads when the caller's context ends.
type mailPasswordRandomReader struct {
	ctx    context.Context
	reader io.Reader
}

// Checks cancellation before fetching the next random sample.
func (self mailPasswordRandomReader) Read(buffer []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(buffer)
}

// Filters uniform draws by class coverage, which leaves all valid passwords equally likely. Settings out of range
// refuse the draw as a length outside its bounds.
func generateMailPasswordFromReader(settings *MailPasswordSettings, policy mailPasswordPolicy, random io.Reader) (string, error) {
	if policy.classes == 0 || policy.classes&^mailPasswordSupportedClasses != 0 {
		return "", errMailPasswordClasses
	}
	if !settings.valid() {
		return "", errMailPasswordLength
	}
	minLength := max(settings.MinLength, bits.OnesCount8(uint8(policy.classes)))
	if policy.length < minLength || settings.MaxLength < policy.length {
		return "", errMailPasswordLength
	}

	classAlphabets := [...]struct {
		class      mailPasswordClass
		characters string
	}{
		{class: mailPasswordLowercase, characters: "abcdefghijklmnopqrstuvwxyz"},
		{class: mailPasswordUppercase, characters: "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{class: mailPasswordDigits, characters: "0123456789"},
		{class: mailPasswordSymbols, characters: "!\"#$%&'()*+,-./:;<=>?@[\\]^_\x60{|}~"},
	}
	type character struct {
		value byte
		class mailPasswordClass
	}
	var alphabet []character
	for _, classAlphabet := range classAlphabets {
		if policy.classes&classAlphabet.class == 0 {
			continue
		}
		for index := range len(classAlphabet.characters) {
			alphabet = append(alphabet, character{
				value: classAlphabet.characters[index],
				class: classAlphabet.class,
			})
		}
	}

	alphabetSize := big.NewInt(int64(len(alphabet)))
	password := make([]byte, policy.length)
	for {
		var observedClasses mailPasswordClass
		for position := range password {
			index, err := rand.Int(random, alphabetSize)
			if err != nil {
				return "", errMailPasswordRandom
			}
			chosen := alphabet[index.Int64()]
			password[position] = chosen.value
			observedClasses |= chosen.class
		}
		if observedClasses == policy.classes {
			return string(password), nil
		}
	}
}
