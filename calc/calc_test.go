package calc

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"math/big"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

type heldFiles map[string]string

func (self heldFiles) Find(_ context.Context, word string) (*File, error) {
	_, ok := self[word]
	isFolder := slices.ContainsFunc(slices.Collect(maps.Keys(self)), func(name string) bool { return strings.HasPrefix(name, word+"/") })
	return &File{Name: word, IsThere: ok || isFolder, IsFolder: isFolder}, nil
}

func (self heldFiles) Open(_ context.Context, name string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(self[name])), nil
}

type reckoned struct {
	out    string
	err    string
	status int
}

// Stands for the rule of ur's tools, which has its own tests: words are a header over any number, and nothing else tells.
func wordsOverNumbers(rows [][]string) (named bool, told bool) {
	isNumber := func(cell string) bool { _, ok := readCell(cell); return ok }
	hasNumber := slices.ContainsFunc(rows[1:], func(row []string) bool { return slices.ContainsFunc(row, isNumber) })
	return hasNumber && !slices.ContainsFunc(rows[0], isNumber), hasNumber
}

// Runs a call as a shell gives it, with an input unless that is "".
func reckon(input string, files heldFiles, words ...string) reckoned {
	return reckonAt(time.Date(2025, 3, 14, 9, 30, 0, 0, time.UTC), input, files, words...)
}

func reckonAt(now time.Time, input string, files heldFiles, words ...string) reckoned {
	out, err := bytes.Buffer{}, bytes.Buffer{}
	args := &Args{Words: words, Files: files, Stdout: &out, Stderr: &err, HasHeader: wordsOverNumbers, Now: func() time.Time { return now }}
	if input != "" {
		args.Stdin = strings.NewReader(input)
	}
	status := Run(context.Background(), args)
	return reckoned{out: out.String(), err: err.String(), status: status}
}

func TestExpressions(t *testing.T) {
	for _, one := range [][2]string{
		{"40.00 + 112.50 + 61.90", "214.40"},
		{"0.1 + 0.2", "0.3"},
		{"10/4", "2.5"},
		{"1/3", "0.333333333333333"},
		{"2/3", "0.666666666666667"},
		{"1/3*3", "1"},
		{"2 + 3 * 4", "14"},
		{"(2 + 3) * 4", "20"},
		{"10 - 4 - 3", "3"},
		{"100/10/5", "2"},
		{"-3 + 5", "2"},
		{"2 - -3", "5"},
		{"2^-2", "0.25"},
		{"(-2)^2", "4"},
		{"-(2^2)", "-4"},
		{"2^0.5", "1.4142135623731"},
		{"27^(1/3)", "3"},
		{"5!", "120"},
		{"3 × 4 ÷ 2 − 1", "5"},
		{"2**8", "256"},
		{"3 x 4", "12"},
		{"15%", "0.15"},
		{"15% of 80", "12"},
		{"80 * (1 + 15%)", "92"},
		{"7 % 3", "1"},
		{"MOD(-7, 3)", "2"},
		{"=SUM(1, 2, 3)", "6"},
		{"Mean(2, 4)", "3"},
		{"avg(2, 4)", "3"},
		{"1e3 + 1", "1001"},
		{"1.5e-3", "0.0015"},
		{"1,234.50 + 1", "1235.50"},
		{"214,40 + 1", "215.40"},
		{"round(1,234.567, 2)", "1234.57"},
		{"1 = 1.0", "TRUE"},
		{"2 <> 3", "TRUE"},
		{"\"ab\" = \"AB\"", "TRUE"},
		{"if(1 > 2, \"more\", \"less\")", "less"},
		{"round(2.5)", "3"},
		{"round(-2.5, 0)", "-3"},
		{"0.1 * 3", "0.3"},
		{"1.10 * 3", "3.30"},
		{"1200 * 0.0725 / 12", "7.25"},
		{"10.00 / 4", "2.50"},
		{"1.250 + 1", "2.250"},
		{"3 + 4 =", "7"},
		{"$40 + $12.50", "52.50"},
		{"99999999999999999999 + 1", "100000000000000000000"},
		{"min()", ""},
		{"scale=2; 10/4", "2.50"},
		{"scale=20; 1/3", "0.33333333333333333333"},
		{"scale=4; 2/3", "0.6666"},
		{"scale=10; 4*a(1)", "3.1415926532"},
		{"x=5; x*2", "10"},
		{"s(0) + c(0)", "1"},
		{"l(e(1))", "1"},
		{"e", "2.71828182845905"},
		{"pi", "3.14159265358979"},
	} {
		answer := reckon("", nil, one[0])
		if strings.TrimSpace(answer.out) != one[1] || (one[1] != "") != (answer.status == 0) {
			t.Errorf("%s = %q %q (%d), expected %s", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
}

// Words that a shell parted are one expression, a function with its numbers, or several results.
func TestAnExpressionInSeveralWords(t *testing.T) {
	for _, one := range []struct {
		words    []string
		expected string
	}{
		{[]string{"2", "+", "3"}, "5\n"},
		{[]string{"40.00", "+", "112.50"}, "152.50\n"},
		{[]string{"sum", "1", "2", "3"}, "6\n"},
		{[]string{"mean", "2", "4"}, "3\n"},
		{[]string{"sum(1, 2)", "max(3, 4)"}, "3\n4\n"},
		{[]string{"-l", "l(1)"}, "0\n"},
		{[]string{"-5", "+", "2"}, "-3\n"},
	} {
		if answer := reckon("", nil, one.words...); answer.out != one.expected {
			t.Errorf("%q = %q %q, expected %q", one.words, answer.out, answer.err, one.expected)
		}
	}
}

// What has two meanings, or another in Excel than elsewhere, isn't reckoned. The answer says how each is written.
func TestWhatIsUnclearIsAsked(t *testing.T) {
	for _, one := range [][]string{
		{"-2^2", "(-2)^2", "-(2^2)"},
		{"2^3^2", "(2^3)^2", "2^(3^2)"},
		{"80 + 15%", "80 + (15%)", "80 * (1 + 15%)"},
		{"-7 % 3", "MOD(-7, 3)"},
		{"1,234 + 1", "1234", "1.234"},
		{"sum(1,234.50, 2)", "1234.50", "a space after each comma"},
		{"2026-10-14", "2026-10-14 + 30", "edate(2026-10-14, 1)", "spaces around the sign"},
		{"100 - 2026-10-14", "takes a day from a number", "spaces around the sign"},
		{"2026-05-04 + 2026-05-05", "adds two days", "spaces around the sign"},
		{"2026-05-04 + 0.5", "a part of a day is a time"},
		{"4/5/2026 + 1", "can be two days", "2025-03-14"},
		{"date(25, 3, 14)", "the year 25 is 1925 in Excel"},
		{"12:30 - 11:00", "time"},
		{"€40 + $12.50", "in € and in $"},
		{"sum(orders.csv)", "stands after the expression"},
	} {
		answer := reckon("", nil, one[0])
		if answer.status != statusUsage || answer.out != "" {
			t.Errorf("%s = %q (%d)", one[0], answer.out, answer.status)
		}
		for _, part := range one[1:] {
			if !strings.Contains(answer.err, part) {
				t.Errorf("%s: %q doesn't have %q", one[0], answer.err, part)
			}
		}
	}
	for _, text := range []string{"80 + (15%)", "1 + 15%"} {
		if answer := reckon("", nil, text); answer.status != 0 {
			t.Errorf("%s: %q", text, answer.err)
		}
	}
}

func TestAnUnknownFunctionIsAnsweredWithAllThatThereAre(t *testing.T) {
	for _, one := range [][2]string{
		{"avrage(1, 2)", `there is no "avrage". Nearest: average`},
		{"maen(1, 2)", `there is no "maen". Nearest: mean (the same as average)`},
		{"XLOOKUP(1, 2)", "XLOOKUP is Excel's (lookup), and not in ur calc yet"},
		{"subtotal(9, 2)", "SUBTOTAL is Excel's (math), and not in ur calc yet. Nearest: sum"},
		{"frobnicate(2)", `there is no "frobnicate"`},
	} {
		answer := reckon("", nil, one[0])
		first, rest, _ := strings.Cut(answer.err, "\n")
		if first != "ur calc: "+one[1] || rest != listing()+"\n" || answer.status != statusUsage || answer.out != "" {
			t.Errorf("%s: %q (%d)", one[0], answer.err, answer.status)
		}
	}
}

// An error names the part that it is in, with Excel's word for it.
func TestErrorsNameTheirPart(t *testing.T) {
	for _, one := range [][2]string{
		{"1 + 10/(5-5)", "division by zero in 10/(5-5) (#DIV/0!)"},
		{"mod(3, 0)", "(#DIV/0!)"},
		{"2 * sqrt(-4)", "sqrt(-4) is the root of a number below 0 (#NUM!)"},
		{"ln(0)", "ln(0)"},
		{"2^(10^10)", "2^(10^10) is too large or too small (#NUM!)"},
		{"fact(100000)", "(#NUM!)"},
		{"combin(100000000, 50000000)", "(#NUM!)"},
		{"exp(100000)", "(#NUM!)"},
	} {
		answer := reckon("", nil, one[0])
		if !strings.Contains(answer.err, one[1]) || answer.status != statusFailed || answer.out != "" {
			t.Errorf("%s: %q %q (%d)", one[0], answer.out, answer.err, answer.status)
		}
	}
}

// Sums, differences and products of decimals are exact: math/big says the same.
func TestDecimalsAreExact(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		places := random.IntN(5)
		texts, sum, product := []string{}, new(big.Rat), big.NewRat(1, 1)
		for range 2 + random.IntN(5) {
			text := big.NewRat(random.Int64N(2_000_000)-1_000_000, 1000).FloatString(places)
			number, _ := new(big.Rat).SetString(text)
			texts = append(texts, "("+text+")")
			sum.Add(sum, number)
			product.Mul(product, number)
		}
		if answer := reckon("", nil, strings.Join(texts, " + ")); strings.TrimSpace(answer.out) != sum.FloatString(places) {
			t.Fatalf("%s = %q, expected %s", strings.Join(texts, " + "), answer.out, sum.FloatString(places))
		}
		answer := reckon("", nil, strings.Join(texts, " * "))
		if found, ok := new(big.Rat).SetString(strings.TrimSpace(answer.out)); !ok || found.Cmp(product) != 0 {
			t.Fatalf("%s = %q, expected %s", strings.Join(texts, " * "), answer.out, product.FloatString(places*7))
		}
	}
}

// Whatever comes ends soon, without a panic, and with an answer or a reason.
func TestHostileExpressions(t *testing.T) {
	texts := []string{
		strings.Repeat("(", 100_000), strings.Repeat("(", 90) + "1" + strings.Repeat(")", 90), strings.Repeat("-", 5000) + "1", strings.Repeat("abs(", 5000) + "1",
		strings.Repeat("9", 100_000), strings.Repeat("9^", 500) + "9", "9^9^9^9", "((9^999)^999)^999", "0.0000001^100000", "1.000001^999999999999", "(-1)^99999999999999999999",
		"1^99999999999999999999", "fact(fact(fact(9)))", "170!!!!!!", "exp(exp(exp(9)))", "ln(1e-999999999)", "1e999999999", "sin(1e900)", "round(1, 999999999999)",
		"round(1, -999999999999)", "\x00", "\xff\xfe", "\"", "[", "[a", "'", "$", "$$1", ":", "A1:", ":A1", "A1:B2:C3", ",", ",,", "sum(,)", "sum(1,,2)", ";", ";;;", "=", "==1",
		"scale=", "scale=-1; 1", "scale=99999999999; 1/3", "scale=1000; pi()", "x=x; x", "()", "1 2 3", "%", "%%", "1%%%%%%", "of", "15 of", "5 5", "e e", "1 +", "+", "sum", "sum(",
		"lcm(" + strings.Repeat("99999999999999999999999,", 500) + "7)", "pi()^(pi()^pi())", "0^0", "0^-1", "atan2(0,0)", "--", "٣ + ٤", "１+１", "𝟙", "ℯ",
	}
	for _, text := range texts {
		answer := reckon("", nil, text)
		if (answer.status == 0) != (answer.out != "") || answer.status != 0 && answer.err == "" || 6000 < len(answer.err) {
			t.Errorf("%.60q: %.100q %.200q (%d)", text, answer.out, answer.err, answer.status)
		}
	}
	random := rand.New(rand.NewPCG(3, 4))
	parts := []string{"1", "2.5", "1,234", "price", "A2", "C:C", "A2:B3", "sum(", "if(", ")", "(", "+", "-", "*", "/", "^", "%", "=", "<", ",", ";", " ", "e", "[", "]", "\"", "$", ":", "x", "!", "of", "by", "as", "--"}
	table := "name,day,price\nIlse,2026-05-04,40.00\nMarek,,112.50\n"
	for range 20_000 {
		text := ""
		for range 1 + random.IntN(12) {
			text += parts[random.IntN(len(parts))]
		}
		if answer := reckon(table, nil, text); (answer.status == 0) != (answer.out != "") && !strings.Contains(text, "--") {
			t.Fatalf("%q: %q %q (%d)", text, answer.out, answer.err, answer.status)
		}
	}
}

func TestJsonHasTheAnswerAsText(t *testing.T) {
	answer := reckon("", nil, "2/3", "--json")
	found := answerJson{}
	if err := json.Unmarshal([]byte(answer.out), &found); err != nil || found.Value == nil || *found.Value != "0.666666666666667" || !found.About {
		t.Errorf("%q %v", answer.out, err)
	}
	if answer := reckon("", nil, "1.10 + 2", "--json"); answer.out != `{"expression":"1.10 + 2","value":"3.10"}`+"\n" {
		t.Errorf("%q", answer.out)
	}
}

func TestExpressionsOnStandardInput(t *testing.T) {
	for _, one := range [][2]string{
		{"2 + 3\n4 * 5\n", "5\n20\n"},
		{"scale=2\n10/4\n", "2.50\n"},
		{"# a remark\n1 + 1\n", "2\n"},
	} {
		if answer := reckon(one[0], nil); answer.out != one[1] {
			t.Errorf("%q = %q %q", one[0], answer.out, answer.err)
		}
	}
	if answer := reckon("4\n5\n", nil); answer.status != statusUsage || !strings.Contains(answer.err, "ur calc sum") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("", nil); answer.status != statusUsage || !strings.Contains(answer.err, "say what to reckon") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

// The examples of the help are what the tool does.
func TestTheHelpSaysWhatIsTrue(t *testing.T) {
	text := Help()
	if answer := reckon("", nil, "--help"); answer.out != text || answer.status != 0 {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if !strings.HasPrefix(text, "Excel formulas for your files: a subset of Excel, and more: columns by name, groups, and any CSV or piped table.\n") {
		t.Errorf("%.200q", text)
	}
	if !strings.HasSuffix(text, listing()+"\n") {
		t.Errorf("the help doesn't end with the listing")
	}
	files := heldFiles{"orders.csv": "customer,day,price\nIlse,2026-05-04,40.00\nMarek,2026-05-05,112.50\n"}
	count := 0
	for line := range strings.SplitSeq(text, "\n") {
		words, ok := strings.CutPrefix(line, "  ur calc '")
		if !ok {
			continue
		}
		expression, rest, _ := strings.Cut(words, "'")
		given, input := []string{expression}, ""
		fields := strings.Fields(rest)
		for i, word := range fields {
			if word == "orders.csv" || word == "--by" || 0 < i && fields[i-1] == "--by" {
				given = append(given, word)
			}
		}
		answer := reckon(input, files, given...)
		if answer.status != 0 || len(given) == 1 && strings.TrimSpace(answer.out) != fields[0] {
			t.Errorf("%s: %q %q", line, answer.out, answer.err)
		}
		count += 1
	}
	if count != 5 {
		t.Errorf("%d examples were found", count)
	}
}
