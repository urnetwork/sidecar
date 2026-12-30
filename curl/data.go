package curl

import (
	"context"
	"encoding/base64"
	"strings"
)

// -d and those like it: each adds to what is sent.
func (self *run) addData(ctx context.Context, operation *operation, option string, value string) error {
	data := []byte(value)
	name, isFile := strings.CutPrefix(value, "@")
	switch {
	case option == "data-urlencode":
		encoded, err := self.encodeData(ctx, value)
		if err != nil {
			return err
		}
		data = []byte(encoded)
	case isFile && option != "data-raw":
		read, err := self.readNamed(ctx, name)
		if err != nil {
			return err
		}
		if data = read; option != "data-binary" && option != "json" {
			data = withoutLineEnds(read)
		}
	}
	if option == "json" {
		operation.isJson = true
	} else if 0 < len(operation.data) {
		operation.data = append(operation.data, '&')
	}
	operation.data, operation.hasData = append(operation.data, data...), true
	if self.args.Settings.DataByteCount < int64(len(operation.data)) {
		self.fail("the data is larger than the %s that curl holds here. -T name sends a file as it is read", shownSize(self.args.Settings.DataByteCount))
		return errTooLarge
	}
	return nil
}

func (self *run) readNamed(ctx context.Context, name string) ([]byte, error) {
	data, err := self.readFile(ctx, name)
	if err != nil {
		if reason := reasonText(err); reason == "No such file or directory" {
			self.fail("Failed to open %s", name)
		} else {
			self.fail("Failed to open %s: %s", name, reason)
		}
		return nil, errReading
	}
	return data, nil
}

// --data-urlencode's five forms: content, =content, name=content, @file and name@file.
func (self *run) encodeData(ctx context.Context, value string) (string, error) {
	name, content := "", value
	if before, after, ok := strings.Cut(value, "="); ok {
		name, content = before, after
	} else if before, file, ok := strings.Cut(value, "@"); ok {
		data, err := self.readNamed(ctx, file)
		if err != nil {
			return "", err
		}
		name, content = before, string(data)
	}
	encoded := strings.ReplaceAll(encodeAll(content), "%20", "+")
	if name != "" {
		return name + "=" + encoded, nil
	}
	return encoded, nil
}

func (self *run) addQuery(ctx context.Context, operation *operation, value string) error {
	query, isPlain := strings.CutPrefix(value, "+")
	if !isPlain {
		encoded, err := self.encodeData(ctx, value)
		if err != nil {
			return err
		}
		query = encoded
	}
	if operation.hasQuery {
		query = operation.query + "&" + query
	}
	operation.query, operation.hasQuery = query, true
	return nil
}

// A file as -d sends it: its line ends and null bytes are left out.
func withoutLineEnds(data []byte) []byte {
	kept := make([]byte, 0, len(data))
	for _, b := range data {
		if b != '\r' && b != '\n' && b != 0 {
			kept = append(kept, b)
		}
	}
	return kept
}

func basicCredentials(user string, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}
