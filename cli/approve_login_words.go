// What two of ur's own commands let in, for ur approve login to say it in plain words beside the command itself, as
// ur.io's page does (mmm's auth/commandBody.js, the same rule and the same words): ur login's own key, which lets one
// computer into the network, and the person's own sign-in for one command.

package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
)

// Says it of a command of exactly the form that ur sends, "" of any other, also of one of these with a field more or
// another value: the person then sees the command alone.
func urCommandLetsIn(method string, path string, body map[string]json.RawMessage) string {
	names := []string{}
	for name := range body {
		names = append(names, name)
	}
	slices.Sort(names)
	number := func(name string) int {
		value := 0
		if json.Unmarshal(body[name], &value) != nil {
			return -1
		}
		return value
	}
	switch {
	case method != http.MethodPost:
	case path == "/network/auth-keys" && slices.Equal(names, []string{"duration_seconds", "max_uses"}) && number("duration_seconds") == 300 && number("max_uses") == 1:
		return "ur asks for a key that lets one computer in, once, in the next 5 minutes. In a network with other devices, one of them still has to let it in."
	case path == urTerminalSignInPath && slices.Equal(names, []string{"minutes"}) && 1 <= number("minutes") && number("minutes") <= 60:
		return fmt.Sprintf("Your terminal wants to sign in as you. Until its command ends, and no longer than %d minutes, it can do in your account what ur can do for you: "+
			"read, change, buy and delete, even the whole account. What it changes or makes stays, also a new key to your network.", number("minutes"))
	}
	return ""
}
