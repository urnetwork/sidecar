//go:build !ios_extension

// AN-9's password generator for mail vault entries. Each draw uses system randomness
// and returns a password directly to its caller.

package sidecar

import (
	"crypto/rand"
	"errors"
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

// The generator's configured bounds, supplied by the component using it.
type mailPasswordSettings struct {
	minLength int
	maxLength int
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

// Draws a fresh password from the system's cryptographic random source.
func generateMailPassword(settings mailPasswordSettings, policy mailPasswordPolicy) (string, error) {
	return generateMailPasswordFromReader(settings, policy, rand.Reader)
}

// Filters uniform draws by class coverage, which leaves all valid passwords equally likely.
func generateMailPasswordFromReader(settings mailPasswordSettings, policy mailPasswordPolicy, random io.Reader) (string, error) {
	if policy.classes == 0 || policy.classes&^mailPasswordSupportedClasses != 0 {
		return "", errMailPasswordClasses
	}
	minLength := max(settings.minLength, bits.OnesCount8(uint8(policy.classes)))
	if settings.minLength <= 0 || policy.length < minLength || settings.maxLength < policy.length {
		return "", errMailPasswordLength
	}

	classAlphabets := [...]struct {
		class      mailPasswordClass
		characters string
	}{
		{mailPasswordLowercase, "abcdefghijklmnopqrstuvwxyz"},
		{mailPasswordUppercase, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{mailPasswordDigits, "0123456789"},
		{mailPasswordSymbols, "!\"#$%&'()*+,-./:;<=>?@[\\]^_\x60{|}~"},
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
