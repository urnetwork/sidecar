// Terminal variants of §15.1's commands shared with the Harness. Commands with their own daemon
// APIs keep those routes. No subcommand receives a second chance after a usage or handler refusal.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// Only a daemon serving network Sidecars can resolve the process binding for a command.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		if hosted, ok := target.(interface {
			hosted() []sidecar.DaemonNetwork
		}); ok {
			return []*sidecar.DaemonMethod{sidecar.HarnessCommandDaemonMethod(hosted.hosted)}
		}
		return nil
	})
}

// Remove terminal flags only before a literal --. The shared command parser checks the resulting
// argv against the same native tool schema the model gets.
func urHarnessCommandParams(args []string) (*sidecar.HarnessCommandParams, bool, error) {
	params := &sidecar.HarnessCommandParams{}
	wantJson, flags := false, true
	usage := errors.New("ur: invalid terminal option")
	for len(args) > 0 {
		word := args[0]
		args = args[1:]
		if !utf8.ValidString(word) {
			return nil, false, usage
		}
		switch {
		case flags && word == "--json":
			if wantJson {
				return nil, false, usage
			}
			wantJson = true
		case flags && (word == "--network" || strings.HasPrefix(word, "--network=")):
			if params.Network != "" {
				return nil, false, usage
			}
			if word == "--network" {
				if len(args) == 0 {
					return nil, false, usage
				}
				params.Network, args = args[0], args[1:]
			} else {
				params.Network = strings.TrimPrefix(word, "--network=")
			}
			if params.Network == "" || !utf8.ValidString(params.Network) || strings.HasPrefix(params.Network, "-") {
				return nil, false, usage
			}
		default:
			if word == "--" {
				flags = false
			}
			params.Words = append(params.Words, word)
		}
	}
	return params, wantJson, nil
}

// Only commands whose grammar declares an input consume stdin. Even a pipe has a finite upper
// bound, taken from the same local transport that will carry the request.
func (self *urCli) runHarnessCommand(ctx context.Context, args []string, usage string, readsStdin bool) int {
	params, wantJson, err := urHarnessCommandParams(args)
	if err != nil {
		return self.wrongUse(args)
	}
	if readsStdin {
		if self.stdin == nil || self.stdinIsTerminal() {
			fmt.Fprintf(self.stderr, "ur %s %s reads its text from stdin, as in: %s\n", args[0], args[1], usage)
			return urExitUsage
		}
		maxLength := sidecar.DefaultSidecarSettings().LocalSettings.RequestByteCount
		content, err := io.ReadAll(io.LimitReader(self.stdin, maxLength+1))
		if err != nil || !utf8.Valid(content) || int64(len(content)) > maxLength {
			fmt.Fprintln(self.stderr, "ur: could not read the input within the daemon request limit")
			return urExitUsage
		}
		text := string(content)
		params.Stdin = &text
		encoded, err := json.Marshal(params)
		if err != nil || int64(len(encoded)) > maxLength {
			fmt.Fprintln(self.stderr, "ur: the command exceeds the daemon request limit")
			return urExitUsage
		}
	}
	reply := &sidecar.HarnessCommandReply{}
	if err := self.callDaemon(ctx, sidecar.HarnessDaemonMethodCommand, params, false, reply); err != nil {
		if refused, ok := errors.AsType[*sidecar.DaemonRpcError](err); ok && strings.HasPrefix(refused.Message, "Usage: ") {
			return self.wrongUse(args)
		}
		return self.commandExit(args[0], err)
	}
	if err := urPrintHarnessCommand(self.stdout, reply, wantJson); err != nil {
		return self.commandExit(args[0], err)
	}
	return urExitOk
}

// The repo that a mail command's details name for the record and the apps, in 32 digits.
var urHarnessDetailsRepo = regexp.MustCompile(`"repo_id":"[0-9a-f]{32}"`)

// Preserve line breaks and strip terminal escapes on every line, regardless of the writer.
func urPrintHarnessCommand(out io.Writer, reply *sidecar.HarnessCommandReply, wantJson bool) error {
	if wantJson {
		// the form that ur writes ids in, in its JSON as in its lines (DESIGN-COMPUTE §31.5); a text's own quotes are escaped
		var value any = json.RawMessage(urHarnessDetailsRepo.ReplaceAllFunc(reply.Details, func(member []byte) []byte {
			id := len(member) - 33
			return []byte(string(member[:id]) + sidecar.ToolIdTextOf(string(member[id:id+32])) + `"`)
		}))
		if len(reply.Details) == 0 {
			value = reply.Text
		}
		data, err := urSearchJson(value)
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	}
	if reply.Text == "" {
		return nil
	}
	for _, line := range strings.Split(strings.TrimSuffix(reply.Text, "\n"), "\n") {
		if _, err := fmt.Fprintln(out, urSearchSafe(line)); err != nil {
			return err
		}
	}
	return nil
}
