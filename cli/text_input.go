// A text that a command takes from a file or from its standard input, so that it never stands in ur's arguments, which
// other programs of the computer can read.

package cli

import (
	"errors"
	"io"
	"os"
	"unicode/utf8"
)

var errUrTextNotUtf8 = errors.New("the text is not UTF-8")

// The text of path's file, "" and "-" naming stdin; tooLong where it holds more than maxByteCount bytes. No error holds
// a word of the text.
func readUrTextInput(cli *urCli, path string, maxByteCount int64, tooLong error) (string, error) {
	reader := cli.stdin
	if path != "" && path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer file.Close()
		reader = file
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err != nil {
		return "", err
	}
	if maxByteCount < int64(len(data)) {
		return "", tooLong
	}
	if !utf8.Valid(data) {
		return "", errUrTextNotUtf8
	}
	return string(data), nil
}
