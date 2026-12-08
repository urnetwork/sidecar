//go:build js

// Distinguishes Node from the browser that actually ran the Wasm test binary.
package signbench

import "syscall/js"

func benchRuntime() (string, string) {
	if process := js.Global().Get("process"); process.Type() == js.TypeObject {
		if versions := process.Get("versions"); versions.Type() == js.TypeObject {
			if node := versions.Get("node"); node.Type() == js.TypeString {
				return "Node " + node.String(), ""
			}
		}
	}
	if navigator := js.Global().Get("navigator"); navigator.Type() == js.TypeObject {
		if agent := navigator.Get("userAgent"); agent.Type() == js.TypeString {
			return "browser", agent.String()
		}
	}
	return "JavaScript host", ""
}
