// Writes every help text of ur as one JSON file on standard output, for ur.io's docs: package urhelp's texts with the usage
// lines that the commands register (urhelp.Data says what is in it). It is no command of ur, and nobody's but the docs'.
//
//	cd cli && go run ./ur-help-data > ur-commands.json
package main

import (
	"fmt"
	"os"

	"github.com/urnetwork/sidecar/cli"
)

func main() {
	if err := cli.HelpData().Write(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ur-help-data:", err)
		os.Exit(1)
	}
}
