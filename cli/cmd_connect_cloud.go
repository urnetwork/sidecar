// ur connect's key (§16.9; QD-041's rule; MCP-M4-02): a key comes from ur's own argument, --token, or from a file,
// --token-file, never from the environment. The file is what a cloud environment's setup step leaves for a session's
// committed SessionStart step, `ur connect --token-file <path> --ephemeral`: ur reads it once, removes it and enrolls,
// so the key is gone from the VM before the agent's first turn (mcp's harness_cloud.go). While an auth key's prefix
// appears anywhere in ur's own environment ur enrolls nothing, since the agent's processes inherit that environment.

package main

import (
	"errors"
	"os"
	"strings"

	"github.com/urnetwork/sidecar/mcp"
)

// ur's own environment, for each command that takes it whole and reads no variable by name (ur connect's key check,
// the daemon's, ur claude's launch), so mcp's TestNoKeyInAgentEnv finds one reader here. A test replaces it.
var urEnviron = os.Environ

// Both of --token and --token-file were given.
var errUrConnectTwoKeys = errors.New("ur connect takes --token or --token-file, not both")

// A pre-approved key on the command line. Its text admits devices after this enrollment spent the key's use, until its
// Delegation ends, and a command line stays in the shell's history and in the process list; it is not said back.
var errUrConnectBundleOnArgv = errors.New("a pre-approved auth key is not taken on the command line, where a copy of it stays and admits devices: write it to a file only you can read and run ur connect --token-file=<path>, and end the key on the device that made it, since this copy is in your shell's history")

// The auth key `ur connect` enrolls with: token as given, or the key tokenFile holds, read once and the file removed. A
// key with a #<bundle>, a pre-approved one, comes from a file alone (§7.8, D-TEAM-22). Refused while an auth key is in
// ur's environment, before any file is read.
func urConnectAuthKey(token string, tokenFile string) (string, error) {
	if mcp.HarnessCloudEnvironmentHoldsKey(urEnviron()) {
		return "", mcp.ErrHarnessCloudKeyEnvironment
	}
	if strings.Contains(token, "#") {
		return "", errUrConnectBundleOnArgv
	}
	if tokenFile == "" {
		return token, nil
	}
	if token != "" {
		return "", errUrConnectTwoKeys
	}
	key, err := mcp.TakeHarnessCloudKeyFile(tokenFile, nil)
	if err != nil {
		return "", err
	}
	// the file's bytes are erased; the string handed to the daemon lives until the call ends
	defer clear(key)
	return string(key), nil
}
