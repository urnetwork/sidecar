//go:build !ios_extension

// ripgrep's -E: the encoding of the files a search reads, by the labels the web uses.

package sidecar

import (
	"errors"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/encoding/unicode"
)

// The encoding a label names; nil for auto and none, and for UTF-8, whose bytes are searched as they are.
func rgEncodingOf(label string) (encoding.Encoding, error) {
	switch label {
	case "", "auto", "none":
		return nil, nil
	}
	named, err := htmlindex.Get(label)
	if err != nil {
		return nil, errors.New("grep config error: unknown encoding: " + label)
	}
	switch name, _ := htmlindex.Name(named); name {
	case "utf-8":
		return nil, nil
	case "utf-16le":
		return unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM), nil
	case "utf-16be":
		return unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM), nil
	}
	return named, nil
}
