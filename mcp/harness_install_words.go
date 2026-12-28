//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Who reads what a harness reads through ur, said where ur attaches to it (DESIGN-COMPUTE §47.7; D-FL-4, D-FL-7; CO-112,
// CO-115, Q-FL-2): once ur's MCP server is in a harness, its company reads whatever its model asks ur's tools for, so
// `ur install <binary>` names that company, and that the harness reads the computer's files without ur too, after its
// diff and above its question.
//
//	words   each install adapter's DESIGN-COMPUTE §2.8 fills for its binary, <harness>, <vendor> and <readers>, the
//	        same words harness:<binary>'s text is filled with, so the install and the disclosure name one company.
//	        They are not the registry's name or ownModels (harnesses.go): §2.8 names Grok Build without "formerly
//	        Cursor", and its readers are companies, not models
//	line    "<vendor> reads what <harness> reads through ur: the files, mail and history it opens with ur's tools,
//	        under your <vendor> account's terms. <harness> also reads this computer's files without ur." Where
//	        <readers> names more than the vendor (Grok Build, Antigravity, Copilot CLI), the line's subject is all of
//	        them, set off by commas: "SpaceXSI, and for another company's model, that company, reads what Grok Build
//	        reads through ur", the account's terms staying the vendor's
//	later   the line D-FL-2's floor adds where TEE only or a network's floor holds, and the checklist's line in §38.8's
//	        one preview with §38.9's --yes and --dry-run, are the second pass's (§47.16): nothing here says what TEE
//	        only keeps from a harness

package mcp

import (
	"fmt"
	"strings"
)

// One binary's DESIGN-COMPUTE §2.8 fills.
type harnessWords struct {
	// <harness>: the harness as a person reads it, such as "Grok Build".
	harness string
	// <vendor>: the company whose account the person runs it under.
	vendor string
	// <readers>: who reads what it reads, the vendor first, then the company whose model it runs where it runs another
	// company's.
	readers string
}

// The who-reads line, without a line ending.
func (self harnessWords) whoReadsLine() string {
	subject := self.vendor
	if self.readers != self.vendor {
		subject = self.readers + ","
	}
	return fmt.Sprintf("%s reads what %s reads through ur: the files, mail and history it opens with ur's tools, under "+
		"your %s account's terms. %s also reads this computer's files without ur.", subject, self.harness, self.vendor, self.harness)
}

// Whether every fill is there and the readers name the vendor first.
func (self harnessWords) complete() bool {
	return self.harness != "" && self.vendor != "" &&
		(self.readers == self.vendor || strings.HasPrefix(self.readers, self.vendor+", "))
}
