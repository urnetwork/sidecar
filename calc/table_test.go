package calc

import (
	"encoding/json"
	"strings"
	"testing"
)

// Made up, as every table here is.
const ordersCsv = "customer,day,price,note\nIlse,2026-05-04,40.00,\nMarek,2026-05-05,112.50,\"two boxes, blue\"\nIlse,2026-05-07,61.90,late\nMarek,2026-05-09,\"1,200.00\",\nOda,2026-05-11,n/a,\nOda,2026-05-12,,\n"

const ordersLeftOut = `ur calc: left out 2 cells without a number: C6 "n/a", C7 (empty)` + "\n"

func TestAColumnByItsNameOrItsLetter(t *testing.T) {
	files := heldFiles{"orders.csv": ordersCsv}
	for _, expression := range []string{
		"sum(price)", "SUM(Price)", "=SUM(C:C)", "sum(C)", "sum(c)", "sum(C2:C7)", "sum(C2:C)", "sum(c2:c)", "sum($C$2:$C$7)", "sum(C7:C2)", "sum(price2:price7)", "sum(price2:price)",
		"sum(price2:7)", "sum([price]2:[price]7)", "sum([price])", `sum("price")`, `sum("price"2:"price"7)`, "sum(C1:C7)", "sum(C1:C99)", "sum(C2:C5, C6, C7)", "sum(C2:C3) + sum(C4:C7)", "sum price",
	} {
		words := []string{expression, "orders.csv"}
		if expression == "sum price" {
			words = []string{"sum", "price", "orders.csv"}
		}
		if answer := reckon("", files, words...); answer.out != "1414.40\n" || answer.status != 0 || !strings.HasPrefix(answer.err, "ur calc: left out") && !strings.Contains(expression, "C6, C7") {
			t.Errorf("%s = %q %q", expression, answer.out, answer.err)
		}
	}
	// the same from standard input, and with the file named in other places
	for _, answer := range []reckoned{
		reckon(ordersCsv, nil, "sum(price)"), reckon(ordersCsv, files, "sum(price)", "-"), reckon("", files, "orders.csv", "sum(price)"), reckon("", files, "sum(price)", "--", "orders.csv"),
	} {
		if answer.out != "1414.40\n" || answer.err != ordersLeftOut {
			t.Errorf("%q %q", answer.out, answer.err)
		}
	}
}

func TestCellsAndRanges(t *testing.T) {
	table := "a,b,c\n1,10,100\n2,20,200\n3,30,300\n"
	for _, one := range [][2]string{
		{"A2", "1"}, {"$B$3", "20"}, {"a2", "1"}, {"b1", "b"}, {"sum(A2:B3)", "33"}, {"sum(A:B)", "66"}, {"sum(B3:A2)", "33"}, {"sum(A2:A3, C4)", "303"}, {"A2 + B2 * C2", "1001"},
		{"sum(a) / count(a)", "2"}, {"a*b", "10\n40\n90"}, {"sum(a*b)", "140"}, {"sumproduct(a, b)", "140"}, {"max(A2:C4) - min(A2:C4)", "299"}, {"count(*)", "3"}, {"rows(A2:C3)", "2"}, {"rows(b)", "3"}, {"a2:a3", "1\n2"}, {"A2:B3", "1,10\n2,20"},
		{"if(a > 1, b, 0)", "0\n20\n30"}, {"sum(a > 1)", "0"}, {"sumproduct((a > 1) * b)", "50"}, {"percentile(b, 0.5)", "20"}, {"round(average(c) * 15%, 1)", "30.0"},
	} {
		if answer := reckon(table, nil, one[0]); strings.TrimSpace(answer.out) != one[1] || answer.status != 0 {
			t.Errorf("%s = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
	for _, one := range [][3]string{
		{"sum(A50:A60)", "0", "A50:A60 is empty"}, {"max(A50:A60)", "0", "A50:A60 is empty"},
	} {
		if answer := reckon(table, nil, one[0]); strings.TrimSpace(answer.out) != one[1] || !strings.Contains(answer.err, one[2]) {
			t.Errorf("%s = %q %q", one[0], answer.out, answer.err)
		}
	}
	for _, one := range [][2]string{{"average(A50:A60)", "(#DIV/0!)"}, {"median(A50:A60)", "(#NUM!)"}} {
		if answer := reckon(table, nil, one[0]); answer.status != statusFailed || !strings.Contains(answer.err, one[1]) {
			t.Errorf("%s = %q %q", one[0], answer.out, answer.err)
		}
	}
	answer := answerJson{}
	json.Unmarshal([]byte(reckon(table, nil, "sum(A1:A99)", "--json").out), &answer)
	if notes := strings.Join(answer.Notes, "; "); answer.Value == nil || *answer.Value != "6" || !strings.Contains(notes, "header in row 1 isn't part of A1:A99") || !strings.Contains(notes, "ends with the table, at row 4") {
		t.Errorf("%+v", answer)
	}
}

// amount2 is a cell, but where a header is called so. With both it is asked.
func TestAHeaderThatEndsInANumber(t *testing.T) {
	quarters := "q1,q2,q3,q4\n1,10,100,1000\n2,20,200,2000\n"
	for _, one := range [][2]string{{"sum(q1)", "3"}, {"sum(q1:q4)", "3333"}, {"sum(q2) + [q4]2", "1030"}, {"sum([q1]2:[q1]3)", "3"}} {
		if answer := reckon(quarters, nil, one[0]); strings.TrimSpace(answer.out) != one[1] {
			t.Errorf("%s = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
	both := "amount,amount2\n1,10\n2,20\n"
	for _, one := range [][2]string{{"sum(amount)", "3"}, {"sum([amount2])", "30"}, {"[amount]2", "1"}, {"sum([amount]2:[amount]3)", "3"}} {
		if answer := reckon(both, nil, one[0]); strings.TrimSpace(answer.out) != one[1] {
			t.Errorf("%s = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
	for _, expression := range []string{"sum(amount2)", "amount2 + 1", "sum(amount2:amount3)"} {
		if answer := reckon(both, nil, expression); answer.status != statusUsage || !strings.Contains(answer.err, "[amount2]") || !strings.Contains(answer.err, "[amount]2") {
			t.Errorf("%s = %q %q", expression, answer.out, answer.err)
		}
	}
	alone := "name,amount2\nIlse,10\nOda,20\n"
	if answer := reckon(alone, nil, "sum(amount2)"); answer.out != "30\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	years := "region,2024,2025\nnorth,1,10\nsouth,2,20\n"
	if answer := reckon(years, nil, "sum(2025) - sum([2024])", "--header"); answer.out != "27\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon(years, nil, "sum([2024]) * 2025", "--header"); answer.status != statusUsage || !strings.Contains(answer.err, "[2025]") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

// bc's functions of one letter, a column's letter and the constant e.
func TestOneLetterIsAFunctionBeforeABracketAndAColumnElsewhere(t *testing.T) {
	table := "h1,h2,h3,h4,h5\n0,1,2,3,4\n"
	for _, one := range [][2]string{
		{"a(0)", "0"}, {"c(0)", "1"}, {"s(0)", "0"}, {"l(1)", "0"}, {"e(0)", "1"}, {"sum(a)", "0"}, {"sum(C)", "2"}, {"e * 2", "8"}, {"sum(E)", "4"}, {"e(A2) + c(0)", "2"},
	} {
		if answer := reckon(table, nil, one[0], "--header"); strings.TrimSpace(answer.out) != one[1] {
			t.Errorf("%s = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
	if answer := reckon("h1,h2,h3\n5,6,7\n", nil, "sum(A) + e", "--header"); answer.status != statusUsage || !strings.Contains(answer.err, "no column") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("", nil, "round(e, 3)"); answer.out != "2.718\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

func TestGroups(t *testing.T) {
	files := heldFiles{"orders.csv": ordersCsv}
	expected := "customer,sum(price)\nIlse,101.90\nMarek,1312.50\nOda,0\n"
	for _, words := range [][]string{
		{"sum(price)", "orders.csv", "--by", "customer"}, {"sum(price)", "--by=customer", "orders.csv"}, {"--by", "A", "sum(price)", "orders.csv"}, {"sum(price) by customer", "orders.csv"},
		{"sum(price)", "orders.csv", "--group-by", "Customer"},
	} {
		if answer := reckon("", files, words...); answer.out != expected || answer.err != ordersLeftOut {
			t.Errorf("%q = %q %q", words, answer.out, answer.err)
		}
	}
	for _, one := range []struct {
		words    []string
		expected string
	}{
		{[]string{"sum(price), count(price)", "--by", "customer"}, "customer,sum(price),count(price)\nIlse,101.90,2\nMarek,1312.50,2\nOda,0,0\n"},
		{[]string{"count(price)", "--by", "customer,note"}, "customer,note,count(price)\nIlse,,1\nIlse,late,1\nMarek,,1\nMarek,\"two boxes, blue\",1\nOda,,0\n"},
		{[]string{"max(price)", "--by", "customer", "--as", "dearest"}, "customer,dearest\nIlse,61.90\nMarek,1200.00\nOda,0\n"},
		{[]string{"average(price)", "--by", "customer"}, "customer,average(price)\nIlse,50.95\nMarek,656.25\nOda,#DIV/0!\n"},
	} {
		if answer := reckon(ordersCsv, nil, one.words...); answer.out != one.expected || answer.status != 0 {
			t.Errorf("%q = %q %q", one.words, answer.out, answer.err)
		}
	}
	numbered := "week,sum\n10,1\n9,2\n10,3\n"
	if answer := reckon(numbered, nil, "sum(sum)", "--by", "week"); answer.out != "week,sum(sum)\n9,2\n10,4\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	alike := "who,n\nIlse,1\nilse,2\n"
	if answer := reckon(alike, nil, "sum(n)", "--by", "who"); !strings.Contains(answer.err, `"Ilse" and "ilse" are two groups`) {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon(ordersCsv, nil, "price", "--by", "customer"); answer.status != statusUsage || answer.out != "" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("", nil, "2 + 3", "--by", "customer"); answer.status != statusUsage {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

func TestAnUnknownColumnIsAnsweredWithTheColumns(t *testing.T) {
	columns := `columns: A customer (Ilse), B day (2026-05-04), C price (40.00), D note (two boxes, blue)` + "\n"
	for _, one := range []struct {
		words []string
		first string
	}{
		{[]string{"sum(prise)"}, `there is no column "prise". Nearest: price`},
		{[]string{"sum(K:K)"}, `there is no column "K"`},
		{[]string{"sum(price)", "--by", "costumer"}, `there is no column "costumer". Nearest: customer`},
	} {
		answer := reckon(ordersCsv, nil, one.words...)
		first, rest, _ := strings.Cut(answer.err, "\n")
		if !strings.HasPrefix(first, "ur calc: "+one.first) || rest != columns || answer.status != statusUsage || answer.out != "" {
			t.Errorf("%q: %q %q", one.words, answer.out, answer.err)
		}
	}
}

func TestSeveralFilesAreOneTable(t *testing.T) {
	files := heldFiles{
		"may.csv":  "day,who,price\n2026-05-04,Ilse,40.00\n2026-05-31,Marek,2.50\n",
		"june.csv": "day,price,who\n2026-06-02,7.50,Oda\n",
		"bare.csv": "1,2\n3,4\n",
	}
	answer := reckon("", files, "sum(price)", "may.csv", "june.csv")
	if answer.out != "50.00\n" || answer.err != "ur calc: 2 files as one table: may.csv has 2 rows, 2026-05-04 to 2026-05-31; june.csv has 1 row, 2026-06-02 to 2026-06-02\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("", files, "sum(price)", "may.csv", "june.csv", "--by", "file"); answer.out != "file,sum(price)\njune.csv,7.50\nmay.csv,42.50\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	for _, words := range [][]string{{"sum(price)", "may.csv", "bare.csv"}, {"sum(price)", "may.csv", "may.csv"}, {"price2", "may.csv", "june.csv"}, {"sum(price)", "may.csv", "july.csv"}} {
		if answer := reckon("", files, words...); answer.status != statusUsage || answer.out != "" {
			t.Errorf("%q = %q %q", words, answer.out, answer.err)
		}
	}
}

func TestWhatIsLeftOutIsSaid(t *testing.T) {
	for _, one := range []struct{ table, expression, expected, note string }{
		{"who,n\nIlse,1\nwho,n\nOda,2\n", "sum(n)", "3", "left out row 3, where the header stands again"},
		{"who,n\nIlse,1\nOda,1,234.50\n", "sum(n)", "1", "left out row 3 (Oda | 1 | 234.50): more cells than the header's 2"},
		{"who,n\nIlse,1\nTotal,1\n", "sum(n)", "2", `row 3 is "Total", and counts here like any other`},
		{"who,n\nIlse,1\n\nOda,x\n", "sum(n)", "1", `left out 1 cell without a number: B4 "x"`},
		{"who,town\nIlse,Quay\nOda,Mill\n", "counta(who)", "2", "row 1 (who | town) was taken for the header"},
	} {
		if answer := reckon(one.table, nil, one.expression); strings.TrimSpace(answer.out) != one.expected || !strings.Contains(answer.err, one.note) {
			t.Errorf("%q: %q %q", one.table, answer.out, answer.err)
		}
	}
	// a number in the first row is never lost to a header
	if answer := reckon("Ilse,5\nOda,x\n", nil, "sum(B)"); answer.out != "5\n" || !strings.Contains(answer.err, "--header") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon(ordersCsv, nil, "sum(customer)"); answer.status != statusUsage || !strings.Contains(answer.err, "customer has no numbers") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

// What parts the cells and the decimals is told by the content.
func TestTablesAsTheyAreWritten(t *testing.T) {
	for _, one := range []struct{ table, expression, expected string }{
		{"who;n\nIlse;214,40\nMarek;1.200,00\n", "sum(n)", "1414.40"},
		{"who\tn\nIlse\t1,234.50\nMarek\t2\n", "sum(n)", "1236.50"},
		{"\ufeffwho,n\r\nIlse,1\r\nMarek,2\r\n", "sum(n)", "3"},
		{"who,n\nIlse,€1.50\nMarek,€2.25\n", "sum(n)", "3.75"},
		{"who,share\nIlse,15%\nMarek,5%\n", "sum(share)", "0.2"},
		{"who,n\nIlse,(3.00)\nMarek,5.00\n", "sum(n)", "2.00"},
		{"\"unit price\",\"a \"\"b\"\"\"\n1,2\n3,4\n", "sum(unit price)", "4"},
		{"4\n5\n6\n", "sum", "15"},
		{"4\n5\n6\n", "average(A)", "5"},
		{"1,234.50\n12.00\n", "sum", "1246.50"},
		{"n\n4\n5\n", "sum(n)", "9"},
	} {
		answer := reckon(one.table, nil, one.expression)
		if strings.TrimSpace(answer.out) != one.expected {
			t.Errorf("%q: %s = %q %q, expected %s", one.table, one.expression, answer.out, answer.err, one.expected)
		}
	}
	// 1,234 is one number or another, unless another cell of the column tells
	if answer := reckon("who,n\nIlse,\"1,234\"\n", nil, "sum(n)"); answer.status != statusUsage || !strings.Contains(answer.err, "--decimal") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("who,n\nIlse,\"1,234\"\n", nil, "sum(n)", "--decimal", "."); answer.out != "1234\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	for table, note := range map[string]string{"PK\x03\x04rest": "Excel workbook", "\xff\xfea\x00": "UTF-16", "a,b\n1,\x00\n": "UTF-8"} {
		if answer := reckon("", heldFiles{"a.csv": table}, "sum(b)", "a.csv"); answer.status != statusUsage || !strings.Contains(answer.err, note) {
			t.Errorf("%q: %q %q", table, answer.out, answer.err)
		}
	}
}

func TestACallWithoutAnExpressionOrAFile(t *testing.T) {
	files := heldFiles{"orders.csv": ordersCsv, "more/a.csv": "n\n1\n"}
	if answer := reckon("", files, "orders.csv"); answer.status != statusUsage || !strings.Contains(answer.err, "ur calc 'sum(price)' orders.csv\ncolumns: A customer") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	for _, one := range [][]string{
		{"there is no file nothing.csv", "sum(price)", "nothing.csv"}, {"more is a folder", "sum(price)", "./more"}, {"Name its file", "sum(price)"}, {"there is no option --bye", "1", "--bye"},
		{"--by wants a word", "1", "--by"},
	} {
		files := heldFiles{"./more/a.csv": "n\n1\n"}
		if answer := reckon("", files, one[1:]...); answer.status != statusUsage || !strings.Contains(answer.err, strings.TrimPrefix(one[0], "more")) {
			t.Errorf("%q: %q %q", one[1:], answer.out, answer.err)
		}
	}
	// the names that a shell makes of a * without quotes
	if answer := reckon("", heldFiles{"notes.txt": "x", "orders.csv": ordersCsv}, "3", "notes.txt", "orders.csv", "4"); answer.status != statusUsage || !strings.Contains(answer.err, "in quotes") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}
