package cli

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The list is ur's own line and one for each part, with no daemon, terminal or network.
func TestUrLicensesListsEveryPart(t *testing.T) {
	run := newTestUrHelpCli(t)
	code, stdout, stderr := run("licenses")
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	licenses, err := urLicenses()
	if err != nil {
		t.Fatal(err)
	}
	if code != urExitOk || stderr != "" || len(lines) != len(licenses) {
		t.Fatalf("exit %d, %d lines for %d parts, said %q", code, len(lines), len(licenses), stderr)
	}
	if !regexp.MustCompile(`^ur  (\S+  )?MPL-2\.0$`).MatchString(lines[0]) {
		t.Errorf("the first line is %q", lines[0])
	}
	for _, want := range []string{"Go standard library  BSD-3-Clause", "ripgrep  15.2.0  MIT"} {
		if !strings.Contains(stdout, "\n"+want+"\n") {
			t.Errorf("no line %q", want)
		}
	}
	for i, license := range licenses {
		if license.License == "" || len(license.Text) < 100 || !strings.HasPrefix(lines[i], license.Name+"  ") || !strings.HasSuffix(lines[i], "  "+license.License) {
			t.Errorf("%s: %q, a text of %d bytes, printed as %q", license.Name, license.License, len(license.Text), lines[i])
		}
	}
}

// One part prints whole, by its name or by a piece that no other has.
func TestUrLicensesPrintsOnePart(t *testing.T) {
	run := newTestUrHelpCli(t)
	for _, one := range []struct {
		name string
		want []string
	}{
		{"ur", []string{"  MPL-2.0\n", "Mozilla Public License Version 2.0", "URnetwork sidecar", "The third-party modules named in this repository's go.mod files"}},
		{"gojq", []string{"github.com/itchyny/gojq  v", "\nhttps://github.com/itchyny/gojq\n", "itchyny", "Permission is hereby granted"}},
		{"GitHub.com/BENHOYT/goawk", []string{"github.com/benhoyt/goawk  v", "Permission is hereby granted"}},
		// a form for everybody, whose copyright line stands beside it
		{"gitleaks", []string{"\n\nCopyright (c) 2019 Zachary Rice\n\n", "Permission is hereby granted"}},
		{"spamhaus", []string{"This product uses the DROP and DROPv6 lists of The Spamhaus Project"}},
	} {
		code, stdout, stderr := run("licenses", one.name)
		if code != urExitOk || stderr != "" {
			t.Errorf("%s: exit %d, said %q", one.name, code, stderr)
		}
		for _, want := range one.want {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in\n%.400s", one.name, want, stdout)
			}
		}
		if strings.Count(stdout, "Copyright (c) 2019 Zachary Rice") > 1 && one.name == "gitleaks" {
			t.Errorf("%s: its copyright twice", one.name)
		}
	}
	for name, want := range map[string]string{
		"pion/": "github.com/pion/webrtc/v4", "no-such-part": "no part of ur is called no-such-part: ur licenses lists them all",
	} {
		if code, stdout, stderr := run("licenses", name); code != urExitFailed || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, printed %q, said %q", name, code, stdout, stderr)
		}
	}
}

func TestUrLicensesJson(t *testing.T) {
	run := newTestUrHelpCli(t)
	_, stdout, _ := run("licenses", "--json")
	list := &urLicenseList{}
	if err := json.Unmarshal([]byte(stdout), list); err != nil {
		t.Fatal(err)
	}
	if len(list.Licenses) < 50 || list.Licenses[0].Name != "ur" || list.Licenses[0].License != "MPL-2.0" || strings.Contains(stdout, `"text"`) {
		t.Errorf("%d parts, the first %+v", len(list.Licenses), list.Licenses[0])
	}
	code, stdout, _ := run("licenses", "gojq", "--json")
	license := &urLicense{}
	if err := json.Unmarshal([]byte(stdout), license); err != nil || code != urExitOk || license.Name != "github.com/itchyny/gojq" || !strings.Contains(license.Text, "Permission is hereby granted") {
		t.Errorf("exit %d, %v, %+v", code, err, license)
	}
}

// A module that go.mod has moved since the list was made. The whole check is the sdk's: go run ./licenses -check ur.
func TestUrLicensesHaveTheVersionsOfGoMod(t *testing.T) {
	content, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, match := range regexp.MustCompile(`(?m)^\t(\S+) (v\S+)`).FindAllStringSubmatch(string(content), -1) {
		versions[match[1]] = match[2]
	}
	licenses, err := urLicenses()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, license := range licenses {
		version := versions[license.Name]
		if license.Version == "" || version == "" {
			continue
		}
		count += 1
		if license.Version != version {
			t.Errorf("%s is %s in go.mod and %s in licenses.json.gz: go run ./licenses -ur in the sdk", license.Name, version, license.Version)
		}
	}
	if count < 40 {
		t.Errorf("only %d modules of the list are in go.mod", count)
	}
}
