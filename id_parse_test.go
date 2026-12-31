package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// A text and whether it is an id: the one table that each reader of an id's text is held against, here and, where connect
// is linked, connect's and operator-core's (owner decision 1740).
type idTextCase struct {
	text string
	isId bool
}

const (
	testIdDigits = "0123456789abcdeffedcba9876543210"
	testIdDashed = "01234567-89ab-cdef-fedc-ba9876543210"
)

// The id of each good text.
var testIdOfTexts = Id{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}

func testIdTexts() []idTextCase {
	cases := []idTextCase{}
	for _, text := range []string{
		testIdDigits, testIdDashed, strings.ToUpper(testIdDigits), strings.ToUpper(testIdDashed), "01234567-89AB-cdef-FEDC-ba9876543210",
	} {
		cases = append(cases, idTextCase{text: text, isId: true})
	}
	for _, text := range []string{
		"", testIdDigits[1:], testIdDigits + "0", " " + testIdDigits, testIdDigits + "\n", "{" + testIdDigits + "}", "0x" + testIdDigits[2:],
		"g" + testIdDigits[1:], "id:" + testIdDigits, testIdDashed[1:], testIdDashed + "0", "g" + testIdDashed[1:],
		// no dash, or not at its places
		strings.ReplaceAll(testIdDashed, "-", "_"), strings.ReplaceAll(testIdDashed, "-", "0"),
		"01234567x89ab-cdef-fedc-ba9876543210", "01234567-89abxcdef-fedc-ba9876543210",
		"01234567-89ab-cdefxfedc-ba9876543210", "01234567-89ab-cdef-fedcxba9876543210",
		"0123456-789ab-cdef-fedc-ba9876543210", "01234567-89ab-cdef-fedcba9876543210", "0123456789abcdef-fedcba9876543210",
		"--------------------------------", "----" + testIdDigits,
	} {
		cases = append(cases, idTextCase{text: text})
	}
	return cases
}

// Holds read against the table. A refusal gives the zero id.
func checkIdReader(t *testing.T, name string, read func(text string) (Id, error)) {
	t.Helper()
	for _, c := range testIdTexts() {
		id, err := read(c.text)
		if c.isId && (err != nil || id != testIdOfTexts) || !c.isId && (err == nil || id != (Id{})) {
			t.Errorf("%s reads %q as %v, %v", name, c.text, id, err)
		}
	}
}

func TestEachReaderOfAnIdTakesTheSameTexts(t *testing.T) {
	checkIdReader(t, "ParseId", ParseId)
	checkIdReader(t, "Id's JSON", func(text string) (id Id, err error) {
		encoded, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		return id, json.Unmarshal(encoded, &id)
	})
}
