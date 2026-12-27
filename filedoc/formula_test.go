package filedoc

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// A sheet of values for formulas, by the names of its cells.
type formulaCells map[string]cellValue

func (self formulaCells) sheetByName(name string) (int, bool) {
	return 0, strings.EqualFold(name, "Data")
}
func (self formulaCells) valueAt(sheet int, row int, column int) cellValue {
	return self[CellName(row, column)]
}
func (self formulaCells) walkArea(area *gridArea, rows int, columns int, use func(value cellValue) bool) {
	for i := range rows * columns {
		if !use(self.valueAt(area.sheet, area.row+i/columns, area.column+i%columns)) {
			return
		}
	}
}
func (self formulaCells) filled(sheet int) (int, int)         { return 12, 8 }
func (self formulaCells) isRowHidden(sheet int, row int) bool { return false }

func testCells() formulaCells {
	cells := formulaCells{}
	for name, typed := range map[string]string{
		"A1": "1", "A2": "2", "A3": "3.5", "A4": "x", "A5": "-4", "B1": "apple", "B2": "Pear", "B3": "apple pie", "B4": "TRUE", "B5": "#N/A",
		"C1": "2026-03-04", "C2": "2024-02-29", "D1": "10", "D2": "20", "D3": "30", "E1": "100", "E2": "200", "E3": "300", "F1": "a", "F2": "b", "F3": "c",
	} {
		cells[name], _ = readInput(typed, false)
	}
	return cells
}

func calculate(t testing.TB, formula string) (string, bool) {
	node, ok := parseFormula(formula, nil)
	if !ok {
		return "not a formula", false
	}
	run := &evaluation{source: testCells(), row: 1, column: 6, now: time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC), work: 1000000}
	value, ok := run.result(node)
	if value.kind == valueNumber {
		return exactText(value.number), ok
	}
	return plainText(value), ok
}

func TestFormulas(t *testing.T) {
	for formula, wanted := range map[string]string{
		"1+2*3": "7", "-2^2": "4", "2^3^2": "64", "(1+2)*3": "9", "50%*4": "2", "\"a\"&1.5&\"b\"": "a1.5b", "0.1+0.2-0.3": "0", "1/0": "#DIV/0!",
		"SUM(A1:A5)": "2.5", "SUM(A:A)": "2.5", "SUM(1:1)": "46196", "SUM(A1:A5,10,\"3\")": "15.5", "AVERAGE(A1:A3)": "2.1666666666666665", "COUNT(A1:C5)": "6", "COUNTA(A1:B5)": "10", "COUNTBLANK(A1:A10)": "5",
		"MAX(A1:A5)-MIN(A1:A5)": "7.5", "MEDIAN(1,3,2,10)": "2.5", "STDEV(2,4,4,4,5,5,7,9)": "2.138089935299395", "SUM(B5)": "#N/A", "IFERROR(SUM(B5),0)": "0",
		"A1=1": "TRUE", "\"A\"=\"a\"": "TRUE", "\"b\">\"a\"": "TRUE", "\"a\">9": "TRUE", "A9=0": "TRUE", "A9=\"\"": "TRUE", "1<>2": "TRUE",
		"IF(A1>0,\"yes\",1/0)": "yes", "IF(FALSE,1)": "FALSE", "IFS(A1>5,1,A1>0,2)": "2", "SWITCH(2,1,\"a\",2,\"b\",\"c\")": "b", "CHOOSE(2,\"a\",\"b\")": "b", "AND(A1:A3)": "TRUE", "OR(FALSE,A1=2)": "FALSE", "NOT(TRUE)": "FALSE",
		"SUMIF(A1:A5,\">1\")": "5.5", "SUMIF(B1:B3,\"apple*\",D1:D3)": "40", "SUMIFS(D1:D3,A1:A3,\">=2\",B1:B3,\"<>pear\")": "30", "COUNTIF(B1:B5,\"?ear\")": "1", "COUNTIF(A1:A5,2)": "1", "AVERAGEIF(A1:A3,\"<3\",D1:D3)": "15", "MAXIFS(D1:D3,A1:A3,\"<3\")": "20",
		"SUMPRODUCT(D1:D3,A1:A3)": "155", "SUMPRODUCT((B1:B3=\"apple\")*D1:D3)": "10", "SUMPRODUCT({1,2,3}*2)": "12",
		"ROUND(2.5,0)": "3", "ROUND(-1.005,2)": "-1.01", "ROUND(1234.5,-2)": "1200", "ROUNDUP(1.21,1)": "1.3", "ROUNDDOWN(-1.29,1)": "-1.2", "INT(-1.5)": "-2", "MOD(-3,2)": "1", "CEILING(1.1,0.25)": "1.25", "FLOOR(1.1,0.25)": "1", "MROUND(7,3)": "6",
		"LEFT(\"héllo\",2)": "hé", "RIGHT(\"hello\",3)": "llo", "MID(\"hello\",2,3)": "ell", "LEN(\"héé\")": "3", "UPPER(\"ab\")": "AB", "PROPER(\"ann o'neil\")": "Ann O'Neil", "TRIM(\"  a   b \")": "a b",
		"SUBSTITUTE(\"a-b-c\",\"-\",\"+\")": "a+b+c", "SUBSTITUTE(\"a-b-c\",\"-\",\"+\",2)": "a-b+c", "FIND(\"l\",\"hello\")": "3", "SEARCH(\"L*O\",\"hello\")": "3", "TEXTJOIN(\", \",TRUE,B1:B3)": "apple, Pear, apple pie", "TEXT(1234.5,\"#,##0.00\")": "1,234.50", "TEXT(C1,\"d mmmm yyyy\")": "4 March 2026", "VALUE(\"12%\")": "0.12",
		"YEAR(C1)": "2026", "MONTH(C1)*100+DAY(C1)": "304", "DATE(2026,2,30)": "46083", "EDATE(C2,12)-C2": "365", "DAY(EOMONTH(C2,0))": "29", "WEEKDAY(C1,2)": "3", "DATEDIF(C2,C1,\"M\")": "24", "TODAY()": "46383", "NETWORKDAYS(C1,C1+6)": "5", "WORKDAY(C1,3)-C1": "5", "HOUR(\"14:30\")": "14",
		"VLOOKUP(2,A1:D3,4,FALSE)": "20", "VLOOKUP(3,A1:D3,4)": "20", "VLOOKUP(9,A1:D3,4,FALSE)": "#N/A", "INDEX(D1:E3,2,2)": "200", "INDEX(D1:D3,MATCH(\"c\",F1:F3,0))": "30", "XLOOKUP(\"b\",F1:F3,E1:E3)": "200", "XLOOKUP(\"z\",F1:F3,E1:E3,\"none\")": "none", "SUM(INDEX(D1:E3,0,1))": "60", "ROWS(A1:A9)": "9", "HLOOKUP(10,D1:E3,2,FALSE)": "20",
		"PMT(0.01,12,-1000)": "88.84878867834166", "NPV(0.1,100,100)": "173.55371900826447", "Data!A1+data!A2": "3", "Other!A1": "#REF!", "nothing": "#NAME?", "SUBTOTAL(9,D1:D3)": "60", "MODE(1,2,2)": "2", "LARGE(D1:D3,2)": "20", "RANK(20,D1:D3)": "2",
		"D1:D3*2": "40", "_xlfn.CONCAT(\"a\",\"b\")": "ab", "LOG(8,2)": "3", "FACT(5)": "120", "CEILING(5.5)": "6", "EXACT(\"a\",\"A\")": "FALSE", "REPT(\"ab\",2)": "abab",
	} {
		got, ok := calculate(t, formula)
		if !ok || got != wanted {
			t.Errorf("=%s: %s %v, should be %s", formula, got, ok, wanted)
		}
	}
	for _, formula := range []string{"OFFSET(A1,1,1)", "INDIRECT(\"A1\")", "RAND()", "A1:B2:C3", "[1]Sheet!A1", "Table1[Amount]", "SUM(Sheet1:Sheet3!A1)", "(A1,B1)", "A1#", "BESSELI(1,2)"} {
		if got, ok := calculate(t, formula); ok || got == "not a formula" {
			t.Errorf("=%s was worked out: %s", formula, got)
		}
	}
	for _, formula := range []string{"", "1+", "(1", "SUM(1", "\"a", "1 2", "{1,A1}", "'a", ")", "1,2"} {
		if got, _ := calculate(t, formula); got != "not a formula" {
			t.Errorf("=%s: %s", formula, got)
		}
	}
}

func TestFormulasMove(t *testing.T) {
	in := gridShift{at: 2, count: 2}
	out := gridShift{at: 1, count: 2, isOut: true}
	for _, one := range [][3]string{
		{"SUM(A1:A5)+B2", "SUM(A1:A7)+B2", "SUM(A1:A3)+#REF!"}, {"$A$4", "$A$6", "$A$2"}, {"A:A+3:4", "A:A+5:6", "A:A+2:2"}, {"\"A4\"&A4", "\"A4\"&A6", "\"A4\"&A2"}, {"A2:A3", "A2:A5", "#REF!"}, {"LOG10(A4)", "LOG10(A6)", "LOG10(A2)"}, {" A4 ", " A6 ", " A2 "},
	} {
		if got, ok := rewriteFormula(one[0], in.moved); !ok || got != one[1] {
			t.Errorf("%s with rows put in: %s, should be %s", one[0], got, one[1])
		}
		if got, ok := rewriteFormula(one[0], out.moved); !ok || got != one[2] {
			t.Errorf("%s with rows taken out: %s, should be %s", one[0], got, one[2])
		}
	}
	if got, _ := movedFormula("A1+$A1+A$1+'My sheet'!B2:C3", 2, 1); got != "B3+$A3+B$1+'My sheet'!C4:D5" {
		t.Errorf("%s", got)
	}
	if got, _ := movedFormula("A1", -1, 0); got != "#REF!" {
		t.Errorf("%s", got)
	}
}

func TestSheetPrefixes(t *testing.T) {
	for name, wanted := range map[string]string{"Data": "Data!", "My sheet": "'My sheet'!", "It's": "'It''s'!", "A1": "'A1'!", "2026": "'2026'!", "Sheet1": "Sheet1!", "R": "'R'!", "Año": "Año!", "a-b": "'a-b'!"} {
		if got := sheetPrefix(name); got != wanted {
			t.Errorf("%s: %s, should be %s", name, got, wanted)
		}
		tokens, ok := lexFormula(sheetPrefix(name) + "B2")
		if !ok || len(tokens) != 1 || tokens[0].reference == nil || tokens[0].reference.sheet != name {
			t.Errorf("%s isn't read back", name)
		}
	}
}

func TestNumbersAsShown(t *testing.T) {
	for _, one := range []struct {
		number         float64
		format, wanted string
	}{
		{1234.567, "#,##0.00", "1,234.57"}, {1234567, "#,##0", "1,234,567"}, {0.125, "0%", "13%"}, {0.125, "0.0%", "12.5%"}, {-5, "0;(0)", "(5)"}, {-5, "0.0", "-5.0"}, {0, `0;-0;"none"`, "none"}, {12, "000", "012"}, {0.5, "#.##", ".5"}, {1.005, "0.00", "1.01"},
		{5, `0 "pcs"`, "5 pcs"}, {5, `$#,##0.00`, "$5.00"}, {5, "[$€-407] 0.00", "€ 5.00"}, {1234567, "0.0,,", "1.2"}, {12345, "0.00E+00", "1.23E+04"}, {0.00012, "0.0E+00", "1.2E-04"}, {99999, "0.0E+0", "1.0E+5"}, {1.75, "# ?/?", "1 3/4"}, {0.333, "# ??/??", "1/3"}, {5551234567, "(000) 000-0000", "(555) 123-4567"},
		{46085, "yyyy-mm-dd", "2026-03-04"}, {46085.604166666664, "d mmm yyyy h:mm AM/PM", "4 Mar 2026 2:30 PM"}, {46085.5, "hh:mm:ss", "12:00:00"}, {1.5, "[h]:mm", "36:00"}, {0.0423, "mm:ss.0", "00:54.7"}, {60, "yyyy-mm-dd", "1900-02-28"}, {1, "yyyy-mm-dd", "1900-01-01"}, {46085, "dddd", "Wednesday"}, {46085, "", "46085"},
		{123456789012, "", "1.23457E+11"}, {0.1 + 0.2, "", "0.3"}, {1.0 / 3, "", "0.3333333333"}, {-0.5, "General", "-0.5"}, {5, "[<10]\"few\";\"many\"", "few"}, {50, "[<10]\"few\";\"many\"", "many"}, {7, "@", "7"},
	} {
		if got := formattedText(numberValue(one.number), one.format, false); got != one.wanted {
			t.Errorf("%v as %s: %q, should be %q", one.number, one.format, got, one.wanted)
		}
	}
}

func TestTyping(t *testing.T) {
	for typed, wanted := range map[string]string{
		"12": "12", "1,234.5": "1234.5", "12,5": "12.5", "-3": "-3", "(3)": "-3", "12.5%": "0.125", "$5": "5", "1e3": "1000", "007": "7", "2026-03-04": "46085", "3/4/2026": "46085", "4 Mar 2026": "46085", "14:30": "0.6041666666666666", "2:30 pm": "0.6041666666666666", "2026-03-04 12:00": "46085.5",
		"1.2.3": "1.2.3", "1,2,3": "1,2,3", "abc": "abc", " a ": " a ", "true": "TRUE", "12 apples": "12 apples", "+49 170": "+49 170", "": "", "#n/a": "#N/A", "1900-02-29": "1900-02-29",
	} {
		value, _ := readInput(typed, false)
		got := plainText(value)
		if got != wanted {
			t.Errorf("%q: %q, should be %q", typed, got, wanted)
		}
	}
	for _, one := range [][3]string{{"46085", "yyyy-mm-dd", "2026-03-04"}, {"0.125", "0%", "12.5%"}, {"0.07", "0%", "7%"}, {"46085.5", "d mmm h:mm", "2026-03-04 12:00"}, {"0.75", "h:mm", "18:00"}, {"1234.5", "#,##0", "1234.5"}} {
		value, _ := readInput(one[0], false)
		text := inputText(value, one[1], false)
		again, _ := readInput(text, false)
		if text != one[2] || again.number != value.number {
			t.Errorf("%s as %s: %q (%v), should be %q", one[0], one[1], text, again.number, one[2])
		}
	}
	if got := inputText(textValue("007"), "", false); got != "'007" {
		t.Errorf("%q", got)
	}
}

func FuzzFormula(f *testing.F) {
	for _, one := range []string{"SUM(A1:B2)*2", "IF(A1>0,\"a\",'b c'!D4)", "TEXT(A1,\"0.00;[Red]-0\")", "SUMPRODUCT((A:A=1)*{1;2})", "REPT(REPT(\"abc\",9999),9999)"} {
		f.Add(one)
	}
	f.Fuzz(func(t *testing.T, formula string) {
		if !utf8.ValidString(formula) {
			return
		}
		defer endless(formula)()
		same, ok := rewriteFormula(formula, func(reference *formulaReference) string { return "" })
		if ok && same != formula {
			t.Fatalf("%q is written as %q", formula, same)
		}
		calculate(t, formula)
	})
}

func FuzzNumberFormat(f *testing.F) {
	f.Add("#,##0.00;[Red](0)", 1234.5)
	f.Add("0E+0.0", 9196.8)
	f.Add("d/m/yy hh:mm:ss.000 AM/PM", 46085.5)
	f.Fuzz(func(t *testing.T, format string, number float64) {
		if len(format) > 200 {
			return
		}
		defer endless(format, number)()
		formattedText(numberValue(number), format, false)
		formattedText(numberValue(-number), format, true)
	})
}
