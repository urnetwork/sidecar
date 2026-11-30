package sidecartest

import (
	"bytes"
	"io"
	"slices"
	"testing"
)

func TestPrivacyCapturesTheMailForwardCodeInItsContexts(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.ExpectMailForwardCode()
	capture.AddSecret(privacyMailForwardCodeHook, []byte("123456"))
	capture.Add(PrivacyClassHandler, "message body", []byte(mailForwardCodeSentence+"123456\r\n"))
	capture.Add(PrivacyClassLog, "typed log value", []byte(privacyMailForwardCodeHook+"=123456"))
	encoded := []byte(`{"params":{"code"  : "123\u003456","other":"x"}}`)
	// The field splits across chunks when an object is read as a stream.
	body := append(bytes.Repeat([]byte{' '}, privacyStreamChunkByteCount-20), encoded...)
	capture.AddItem(&PrivacyItem{
		Class: PrivacyClassObject, Name: "escaped JSON field",
		Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
	})
	capture.Add(PrivacyClassLog, "unrelated small numbers", []byte(`{"ref":"123456","code_suffix":"123456","code":1234560}`))
	var sources []string
	for _, finding := range capture.Scan() {
		if finding.Needle != privacyMailForwardCodeHook {
			t.Errorf("unexpected finding %v", finding)
		}
		sources = append(sources, finding.Source)
	}
	if !slices.Equal(sources, []string{"message body", "typed log value", "escaped JSON field"}) {
		t.Fatalf("short-code findings came from %v", sources)
	}
}

func TestPrivacyStillRefusesShortKeysWhenScanningAMailForwardCode(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.AddSecret(privacyMailForwardCodeHook, []byte("123456"))
	capture.ExpectMailForwardCode()
	capture.AddSecret("K_mail_key", []byte("222222"))
	capture.AddSecret(privacyMailForwardCodeHook, []byte("12x456"))
	findings := capture.Scan()
	if len(findings) != 3 {
		t.Fatalf("found %d forbidden short secrets", len(findings))
	}
	for _, finding := range findings {
		if finding.NeedleKind != privacyNeedleRefused {
			t.Errorf("unexpected finding %v", finding)
		}
	}
}
