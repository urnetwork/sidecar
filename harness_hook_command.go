// The hook commands ur installs into a harness, as they are told from anyone else's (§16.7).
package sidecar

import (
	"path/filepath"
	"strings"
)

// HarnessCloudKeyFileFlag is ur connect's flag of the cloud profile's session-start step (§16.9).
const HarnessCloudKeyFileFlag = "--token-file"

// The program's name, whatever folder it is in.
const harnessUrBinaryName = "ur"

// HarnessShellWords is a shell command's words, by POSIX quoting: single quotes literal, double quotes with \ escaping
// $ ` " \ and a newline, a bare \ escaping the next byte. Enough to read ur's own commands and the first word of anyone's.
func HarnessShellWords(command string) []string {
	words := []string{}
	word := strings.Builder{}
	inWord := false
	for i := 0; i < len(command); i += 1 {
		c := command[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		case c == '\'':
			inWord = true
			end := strings.IndexByte(command[i+1:], '\'')
			if end < 0 {
				word.WriteString(command[i+1:])
				i = len(command)
				continue
			}
			word.WriteString(command[i+1 : i+1+end])
			i += end + 1
		case c == '"':
			inWord = true
			i += 1
			for ; i < len(command) && command[i] != '"'; i += 1 {
				if command[i] == '\\' && i+1 < len(command) && strings.ContainsRune("$`\"\\\n", rune(command[i+1])) {
					i += 1
				}
				word.WriteByte(command[i])
			}
		case c == '\\' && i+1 < len(command):
			inWord = true
			i += 1
			word.WriteByte(command[i])
		default:
			inWord = true
			word.WriteByte(c)
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

// HarnessUrStepWords is whether words, a command's, are a step ur installs: ur hook, or the cloud profile's session-start
// step, which begins ur connect --token-file.
func HarnessUrStepWords(words []string) bool {
	if len(words) < 2 {
		return false
	}
	return words[1] == "hook" || (words[1] == "connect" && 3 <= len(words) && words[2] == HarnessCloudKeyFileFlag)
}

// HarnessUrCommand is whether a hook command is any ur's step: its first word's base name ur, then hook, or the cloud
// profile's connect. The install replaces every one of these, an older ur's included.
func HarnessUrCommand(command string) bool {
	words := HarnessShellWords(command)
	if !HarnessUrStepWords(words) {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(words[0], `\`, "/")))
	return strings.TrimSuffix(base, ".exe") == harnessUrBinaryName
}
