//go:build sidecar_check

// The planted violations of the rule of one reader for an id, one per way of taking an id's text apart, and what the
// rule leaves alone.

package check

import (
	"strings"
	"testing"
)

// A file of the root whose function planted has body.
func plantedIdReader(body string) string {
	return "package sidecar\n\nimport (\n\t\"encoding/hex\"\n\t\"errors\"\n\t\"regexp\"\n\t\"strings\"\n)\n\nconst plantedIdByteCount = 16\n\n" +
		"func planted(text string) (id Id, err error) {\n" + body + "}\n"
}

func TestIdRuleFailsOnHexMadeAnId(t *testing.T) {
	for name, planted := range map[string]struct {
		body string
		want string
	}{
		"IdFromBytes": {body: "\tdecoded, err := hex.DecodeString(text)\n\tif err != nil {\n\t\treturn Id{}, err\n\t}\n\treturn IdFromBytes(decoded)\n",
			want: "planted.go:17: planted makes an id of hex itself"},
		"a conversion": {body: "\tdecoded, _ := hex.DecodeString(text)\n\treturn Id(decoded), nil\n",
			want: "planted.go:14: planted makes an id of hex itself"},
		"into the id": {body: "\t_, err = hex.Decode(id[:], []byte(text))\n\treturn id, err\n",
			want: "planted.go:13: planted makes an id of hex itself"},
		"a named count": {body: "\tif decoded, err := hex.DecodeString(text); err != nil || len(decoded) != plantedIdByteCount {\n\t\treturn Id{}, errors.New(\"no id\")\n\t}\n\treturn id, nil\n",
			want: "planted.go:13: planted holds hex to an id's 16 bytes itself"},
		"another reader": {body: "\tdecoded, _ := plantedHex(text, len(Id{}))\n\tcopy(id[:], decoded)\n\treturn id, nil\n",
			want: "planted.go:13: planted asks a reader of hex for an id's 16 bytes itself"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixture(t)
			fixture.write("planted.go", plantedIdReader(planted.body))
			wantFindings(t, fixture.open().idReaderFindings(t), planted.want)
		})
	}
}

func TestIdRuleFailsOnAnIdsLength(t *testing.T) {
	for name, planted := range map[string]struct {
		body string
		want string
	}{
		"its digits": {body: "\tif len(text) != 2*len(Id{}) {\n\t\treturn Id{}, errors.New(\"no id\")\n\t}\n\treturn ParseId(text)\n",
			want: "planted.go:13: planted holds a text to an id's length itself"},
		"32 before the reader": {body: "\tif len(text) != 32 {\n\t\treturn Id{}, errors.New(\"no id\")\n\t}\n\treturn ParseId(text)\n",
			want: "planted.go:13: planted holds a text to an id's length itself"},
		"36 beside hex": {body: "\tif len(text) == 36 && strings.Trim(text, \"0123456789abcdef-\") == \"\" {\n\t\treturn id, nil\n\t}\n\treturn Id{}, errors.New(\"no id\")\n",
			want: "planted.go:13: planted holds a text to an id's length itself"},
		"a pattern": {body: "\tif !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(text) {\n\t\treturn Id{}, errors.New(\"no id\")\n\t}\n\treturn ParseId(text)\n",
			want: "planted.go:13: planted matches an id's text itself"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newFixture(t)
			fixture.write("planted.go", plantedIdReader(planted.body))
			wantFindings(t, fixture.open().idReaderFindings(t), planted.want)
		})
	}
}

// An exception is one function's: another of its file, and one of its name in another file, fail. An engine, mcp and the
// command are bound as the root is.
func TestIdRuleFailsBesideAListedException(t *testing.T) {
	fixture := newFixture(t)
	read := "(text string) Id {\n\tdecoded, _ := hex.DecodeString(text)\n\treturn Id(decoded)\n}\n"
	head := "import \"encoding/hex\"\n\n"
	fixture.write("id.go", "package sidecar\n\n"+head+"func ParseId"+read+"\nfunc parseOther"+read)
	fixture.write("id_planted.go", "package sidecar\n\n"+head+"func ParseId"+read)
	fixture.write("evsservice/planted.go", "package evsservice\n\n"+head+"func planted"+strings.ReplaceAll(read, "Id", "sidecar.Id"))
	fixture.write("cli/planted.go", "package cli\n\n"+head+"func planted"+strings.ReplaceAll(read, "Id", "sidecar.Id"))
	wantFindings(t, fixture.open().idReaderFindings(t),
		"cli/planted.go:7: planted makes an id of hex",
		"evsservice/planted.go:7: planted makes an id of hex",
		"id.go:12: parseOther makes an id of hex",
		"id_planted.go:7: ParseId makes an id of hex",
	)
}

// Hex of another length, an id through the readers, and a test are none of the rule's.
func TestIdRuleAllowsTheReadersAndOtherHex(t *testing.T) {
	fixture := newFixture(t)
	fixture.write("planted.go", plantedIdReader("\tdigest, err := hex.DecodeString(text)\n\tif err != nil || len(digest) != 32 || len(text) != 64 {\n\t\treturn Id{}, errors.New(\"no hash\")\n\t}\n\tif id, err = ParseIdDigits(text); err == nil {\n\t\treturn id, nil\n\t}\n\treturn ParseId(strings.TrimSpace(text))\n"))
	fixture.write("planted_hash.go", "package sidecar\n\nimport \"encoding/hex\"\n\nfunc plantedHash(text string) []byte {\n\tcheckId, _ := hex.DecodeString(ToolIdDigits(text))\n\tif len(checkId) != 16 {\n\t\treturn nil\n\t}\n\treturn checkId\n}\n")
	fixture.write("planted_test.go", "package sidecar\n\nimport \"encoding/hex\"\n\nfunc plantedInATest(text string) Id {\n\tdecoded, _ := hex.DecodeString(text)\n\treturn Id(decoded)\n}\n")
	wantFindings(t, fixture.open().idReaderFindings(t))
}
