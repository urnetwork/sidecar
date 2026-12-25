//go:build !ios_extension && !sidecar_http

package sidecar

// The gate's lines in a repository's code owners file (program_template_owners.go).

import "testing"

// The gate's lines decide only over the repository's line for every file. An owner any narrower line names keeps what it
// had, by the path itself, a folder above it or a pattern.
func TestTemplateOwnersMergeTakesNoPathFromItsOwner(t *testing.T) {
	owned := []string{"/.github/workflows/", "/.ur/", "/CODEOWNERS", "/.config/nextest.toml"}
	block := func(names ...string) string {
		text := templateOwnersNote + "\n"
		for _, name := range names {
			text += name + " @acme/build\n"
		}
		return text
	}
	for name, one := range map[string]struct{ before, was, want string }{
		"empty":           {want: block(owned...)},
		"after a default": {before: "* @acme/all", want: "* @acme/all\n" + block(owned...)},
		"named already":   {before: "* @acme/all\n/.github/workflows/** @acme/sec\nCODEOWNERS @dana\n", want: "* @acme/all\n" + block("/.ur/", "/.config/nextest.toml") + "/.github/workflows/** @acme/sec\nCODEOWNERS @dana\n"},
		"a parent":        {before: "* @acme/all\n/.github/ @acme/sec\n*.toml @dana\n", want: "* @acme/all\n" + block(owned...) + "/.github/ @acme/sec\n*.toml @dana\n"},
		"no default":      {before: "/docs/ @dana\n", want: block(owned...) + "/docs/ @dana\n"},
		"a late default":  {before: "/docs/ @dana\n* @acme/all\n/web/ @cleo\n", want: "/docs/ @dana\n* @acme/all\n" + block(owned...) + "/web/ @cleo\n"},
		"a section":       {before: "* @acme/all\n[Docs]\n* @dana\n", want: "* @acme/all\n" + block(owned...) + "[Docs]\n* @dana\n"},
		"written already": {before: block(owned...), was: "@acme/build", want: block(owned...)},
		"a comment":       {before: "* @acme/all\n# /.ur/ @nobody\n", want: "* @acme/all\n" + block(owned...) + "# /.ur/ @nobody\n"},
	} {
		if got := templateOwnersMerge(one.before, "@acme/build", one.was, owned); got != one.want {
			t.Errorf("%s: the file became\n%swant\n%s", name, got, one.want)
		}
	}
	// an update that names another owner changes the lines the program wrote, and no line of a person's
	before := "/.ur/ @dana\n" + templateOwnersNote + "\n/.github/workflows/ @acme/build\n/CODEOWNERS @acme/build @dana\n/.config/nextest.toml @acme/build\n"
	want := "/.ur/ @dana\n" + templateOwnersNote + "\n/.github/workflows/ @acme/ci\n/CODEOWNERS @acme/build @dana\n/.config/nextest.toml @acme/ci\n"
	if got := templateOwnersMerge(before, "@acme/ci", "@acme/build", owned); got != want {
		t.Errorf("the update made\n%swant\n%s", got, want)
	}
}

// An owner is one account or team, never an email address, a second word or a line of its own.
func TestTemplateCodeOwnerName(t *testing.T) {
	for name, want := range map[string]bool{"@dana": true, "@acme/build": true, "@acme/build.tools-2": true, "@octo_corp": true,
		"dana": false, "@": false, "@acme/": false, "@acme/a/b": false, "dana@example.org": false, "@dana @cleo": false, "@dana\n* @cleo": false, "@-dana": false} {
		if got := templateCodeOwnerName().MatchString(name); got != want {
			t.Errorf("%q is an owner: %t, want %t", name, got, want)
		}
	}
}
