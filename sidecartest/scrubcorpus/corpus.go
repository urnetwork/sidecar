// Package scrubcorpus is the synthetic corpus the redactor is held to (DESIGN-COMPUTE §37.22, D-SCRUB-12): a specimen of
// each kind of secret its rules know, the benign text most often taken for one, and the encoded forms each is met in. It
// imports nothing of sidecar, so the redactor's own tests and the harness bench read the same one. It stores no
// credential, real or token-shaped: a specimen's characters are drawn from a seed.
package scrubcorpus

import (
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mathrand "math/rand/v2"
	"regexp"
	"strconv"
	"strings"
)

// corpus.json, compiled in, so that a test binary reads it wherever it runs.
//
//go:embed corpus.json
var corpusJson []byte

// One text that holds a secret of Rule's kind between « and ».
type Specimen struct {
	Rule string `json:"rule"`
	Text string `json:"text"`
}

// The specimens, and the benign texts that hold none.
type Corpus struct {
	// The matches in the benign texts a rule may have before its allowlist has to grow.
	FalsePositiveCap int        `json:"false_positive_cap"`
	Positives        []Specimen `json:"positives"`
	Negatives        []string   `json:"negatives"`
}

// Reads the corpus.
func Load() (*Corpus, error) {
	corpus := &Corpus{}
	if err := json.Unmarshal(corpusJson, corpus); err != nil {
		return nil, fmt.Errorf("read the corpus: %w", err)
	}
	return corpus, nil
}

// The character classes a placeholder names.
var classes = map[string]string{
	"alnum":    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
	"lower":    "abcdefghijklmnopqrstuvwxyz0123456789",
	"upper":    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
	"letters":  "abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"b32":      "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
	"b32lower": "abcdefghijklmnopqrstuvwxyz234567",
	"b64":      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
	"b64url":   "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
	"digits":   "0123456789",
	"age":      "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
}

// A placeholder, {class:count}.
var placeholder = regexp.MustCompile(`\{([a-z0-9]+):([0-9]+)\}`)

// Fills every placeholder of text from seed, and answers where the secret between « and » then stands, both -1
// where text marks none.
func Expand(text string, seed uint64) (expanded string, start int, end int, err error) {
	// a specimen is made up, no secret, and the same seed gives the same one to every run
	random := mathrand.New(mathrand.NewPCG(seed, 0x5eed))
	expanded = placeholder.ReplaceAllStringFunc(text, func(match string) string {
		groups := placeholder.FindStringSubmatch(match)
		class, found := classes[groups[1]]
		if !found {
			err = fmt.Errorf("the corpus names no class %s", groups[1])
			return match
		}
		count, _ := strconv.Atoi(groups[2])
		filled := make([]byte, count)
		for i := range filled {
			filled[i] = class[random.IntN(len(class))]
		}
		return string(filled)
	})
	if err != nil {
		return "", -1, -1, err
	}
	start = strings.Index(expanded, "«")
	if start < 0 {
		return expanded, -1, -1, nil
	}
	expanded = strings.Replace(expanded, "«", "", 1)
	end = strings.Index(expanded, "»")
	return strings.Replace(expanded, "»", "", 1), start, end, nil
}

// An ASCII text as written and in each encoding the redactor decodes. The base64 forms put it at each of the
// three byte alignments of a run.
func Forms(text string) map[string][]byte {
	data := []byte(text)
	forms := map[string][]byte{"raw": data, "hex": []byte(hex.EncodeToString(data))}
	for i := range 3 {
		forms[fmt.Sprintf("base64-%d", i)] = []byte(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + text)))
	}
	forms["base64url"] = []byte(base64.RawURLEncoding.EncodeToString(data))
	for _, b := range data {
		forms["percent"] = fmt.Appendf(forms["percent"], "%%%02x", b)
		forms["unicode"] = fmt.Appendf(forms["unicode"], "\\u%04x", b)
		forms["html"] = fmt.Appendf(forms["html"], "&#x%x;", b)
		forms["utf16le"] = append(forms["utf16le"], b, 0)
		forms["utf16be"] = append(forms["utf16be"], 0, b)
	}
	return forms
}
