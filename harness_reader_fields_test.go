//go:build !ios_extension && !sidecar_http

// Reject duplicate decoded keys and preserve exact decimals in reader receipts.
package sidecar

import "testing"

// Duplicate names must fail even when the final value alone would pass.
func TestHarnessReaderUniqueNames(t *testing.T) {
	if reader, err := harnessCompileReader(nil, 8); reader != nil || err != nil {
		t.Fatal("an omitted schema must remain optional")
	}
	for _, raw := range []string{
		`{"type":"string","type":"boolean"}`,
		`{"type":"boolean","t\u0079pe":"boolean"}`,
		`{"type":"object","properties":{"ok":{"type":"string"},"\u006fk":{"type":"boolean"}}}`,
		`{"type":"object","properties":{"ok":{"type":"string","type":"boolean"}}}`,
		`{"type":"object","properties":{"n":{"type":"number","minimum":1,"maximum":0,"maximum":2}}}`,
	} {
		if reader, err := harnessCompileReader([]byte(raw), 8); reader != nil || err != errHarnessReaderSchema {
			t.Fatal("ambiguous schema was admitted or exposed in the error")
		}
	}
	reader, err := harnessCompileReader([]byte(`{"type":"object","properties":{"ok":{"type":"boolean"}}}`), 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		`{"ok":true,"ok":false}`,
		`{"ok":"private","ok":true}`,
		`{"ok":true,"\u006fk":true}`,
		`{"ok":true} {"ok":false}`,
	} {
		if answer, values, err := reader.answer(raw); answer != "" || values != nil || err != errHarnessReaderAnswer {
			t.Fatal("ambiguous answer exposed text or target values")
		}
	}
	if answer, values, err := reader.answer(` { "\u006fk" : true } `); err != nil || answer != `{"ok":true}` || len(values) != 1 || values[0] != "true" {
		t.Fatal("a single escaped field should round-trip by its decoded name")
	}
}

// A validity check must leave the exact decimal comparison and receipt intact.
func TestHarnessReaderDecimalReceipt(t *testing.T) {
	const raw = `{"type":"number","minimum":9007199254740993.01,"maximum":9007199254740993.02}`
	reader, err := harnessCompileReader([]byte(raw), 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"9007199254740993.01", "9007199254740993.02", "9007199254740993015e-3"} {
		if answer, values, err := reader.answer(value); err != nil || answer != value || len(values) != 1 || values[0] != value {
			t.Fatal("valid decimal was rounded or refused")
		}
	}
	for _, value := range []string{"9007199254740993.009", "9007199254740993.021"} {
		if answer, values, err := reader.answer(value); answer != "" || values != nil || err != errHarnessReaderAnswer {
			t.Fatal("an out-of-range decimal passed the reader")
		}
	}
}
