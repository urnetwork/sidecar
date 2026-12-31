// ur licenses: what this ur is made of, each part with its license, as the apps show it under Settings. MIT, BSD and
// Apache ask that their texts come with every copy of a program, and ur carries them itself.
//
//	ur licenses [--json]           a line each: name, version, license. ur's own is the first
//	ur licenses <name> [--json]    one part's texts. ur's own are LICENSE and NOTICE
//
// The list is licenses.json.gz, which `go run ./licenses -ur` in the sdk makes from every module that ur links on any
// system and the parts of others that it carries; `-check ur` there, which a release runs, fails where the file is
// behind. Its form is that of the apps' own list: entries, and the texts by their id, since many share one.

package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

//go:embed licenses.json.gz
var urLicensesPacked []byte

// ur's own entry, which the list begins with. It has no version there: the one that runs has it.
const urLicensesOwnName = "ur"

func init() {
	registerUrCommand(&urCommand{
		name:    "licenses",
		usage:   "  ur licenses [<name>] [--json]",
		summary: "what this ur is made of, each part with its license and the license's text",
		run:     runUrLicenses,
	})
}

// One part of ur. Text is left out of the list.
type urLicense struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	// an SPDX expression
	License   string `json:"license"`
	Url       string `json:"url,omitempty"`
	Copyright string `json:"copyright,omitempty"`
	// what the part's makers want said, word for word
	Notice string `json:"notice,omitempty"`
	Text   string `json:"text,omitempty"`
}

// What ur licenses --json prints.
type urLicenseList struct {
	Licenses []*urLicense `json:"licenses"`
}

// Every part with its text, ur's own first.
var urLicenses = sync.OnceValues(func() ([]*urLicense, error) {
	reader, err := gzip.NewReader(bytes.NewReader(urLicensesPacked))
	if err != nil {
		return nil, err
	}
	file := &struct {
		Entries []*struct {
			Name      string `json:"name"`
			Version   string `json:"version"`
			Spdx      string `json:"spdx"`
			Url       string `json:"url"`
			Copyright string `json:"copyright"`
			Notice    string `json:"notice"`
			Text      string `json:"text"`
		} `json:"entries"`
		Texts map[string]string `json:"texts"`
	}{}
	if err := json.NewDecoder(reader).Decode(file); err != nil {
		return nil, err
	}
	licenses := []*urLicense{}
	for _, entry := range file.Entries {
		license := &urLicense{Name: entry.Name, Version: entry.Version, License: entry.Spdx, Url: entry.Url,
			Copyright: entry.Copyright, Notice: entry.Notice, Text: strings.TrimRight(file.Texts[entry.Text], "\n")}
		if license.Name == urLicensesOwnName {
			license.Version = sidecar.Version
		}
		licenses = append(licenses, license)
	}
	return licenses, nil
})

func runUrLicenses(ctx context.Context, cli *urCli, options docopt.Opts) error {
	licenses, err := urLicenses()
	if err != nil {
		return err
	}
	jsonOut := urOptionBool(options, "--json")
	if name := urOptionString(options, "<name>"); name != "" {
		license, err := urLicenseNamed(licenses, name)
		if err != nil {
			return err
		}
		if jsonOut {
			return printUrLicensesJson(cli, license)
		}
		cli.printf("%s\n", license.whole())
		return nil
	}
	if jsonOut {
		list := &urLicenseList{}
		for _, license := range licenses {
			listed := *license
			listed.Text = ""
			list.Licenses = append(list.Licenses, &listed)
		}
		return printUrLicensesJson(cli, list)
	}
	lines := &strings.Builder{}
	for _, license := range licenses {
		fmt.Fprintf(lines, "%s  %s\n", license.title(), license.License)
	}
	cli.printf("%s", lines)
	return nil
}

func printUrLicensesJson(cli *urCli, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cli.stdout, "%s\n", sidecar.HarnessJsonTerminalSafe(encoded))
	return err
}

// The part of that name, or the only one whose name has it in it: gojq is github.com/itchyny/gojq.
func urLicenseNamed(licenses []*urLicense, name string) (*urLicense, error) {
	wanted := strings.ToLower(name)
	names := []string{}
	var found *urLicense
	for _, license := range licenses {
		one := strings.ToLower(license.Name)
		if one == wanted {
			return license, nil
		}
		if strings.Contains(one, wanted) {
			names = append(names, license.Name)
			found = license
		}
	}
	switch len(names) {
	case 0:
		return nil, fmt.Errorf("no part of ur is called %s: ur licenses lists them all", name)
	case 1:
		return found, nil
	}
	return nil, fmt.Errorf("%d parts of ur have %s in their name: %s", len(names), name, strings.Join(names, ", "))
}

func (self *urLicense) title() string {
	return strings.TrimSpace(self.Name + "  " + self.Version)
}

// All that has to be said of a part: a text that is a form for everybody doesn't have the copyright line itself.
func (self *urLicense) whole() string {
	parts := []string{self.title() + "  " + self.License}
	if self.Url != "" {
		parts[0] += "\n" + self.Url
	}
	if self.Copyright != "" && !strings.Contains(self.Text, strings.Split(self.Copyright, "\n")[0]) {
		parts = append(parts, self.Copyright)
	}
	if self.Notice != "" {
		parts = append(parts, self.Notice)
	}
	return strings.Join(append(parts, self.Text), "\n\n")
}
