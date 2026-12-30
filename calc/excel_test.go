package calc

import (
	"math/big"
	"slices"
	"strings"
	"testing"
)

// The examples of Microsoft's own pages on these functions (support.microsoft.com, "ROUND function" and so on, read
// 2026-12-30), with the data that the page has them on and the answer that it gives. Where the page shows fewer digits,
// ours is rounded to as many. Its days are written here as ours are.
var documentedExamples = []struct {
	data     string
	formulas []string
}{
	{"Data\n-4\n", []string{"=ABS(2)", "2", "=ABS(-2)", "2", "=ABS(A2)", "4"}},
	{"", []string{"=ACOS(-0.5)", "2.094395102", "=ACOS(-0.5)*180/PI()", "120", "=DEGREES(ACOS(-0.5))", "120"}},
	{"", []string{"=ASIN(-0.5)", "-0.523598776", "=ASIN(-0.5)*180/PI()", "-30", "=DEGREES(ASIN(-0.5))", "-30"}},
	{"", []string{"=ATAN(1)", "0.785398163", "=ATAN(1)*180/PI()", "45", "=DEGREES(ATAN(1))", "45"}},
	{"", []string{"=ATAN2(1, 1)", "0.785398163", "=ATAN2(-1, -1)", "-2.35619449", "=ATAN2(-1, -1)*180/PI()", "-135", "=DEGREES(ATAN2(-1, -1))", "-135"}},
	{"Data,,\n10,15,32\n7,,\n9,,\n27,,\n2,,\n", []string{"=AVERAGE(A2:A6)", "11", "=AVERAGE(A2:A6, 5)", "10", "=AVERAGE(A2:C2)", "19"}},
	{"", []string{"=CEILING(2.5, 1)", "3", "=CEILING(-2.5, -2)", "-4", "=CEILING(-2.5, 2)", "-2", "=CEILING(1.5, 0.1)", "1.5", "=CEILING(0.234, 0.01)", "0.24"}},
	{"", []string{"=COMBIN(8,2)", "28"}},
	{"", []string{"=COS(1.047)", "0.5001711", "=COS(60*PI()/180)", "0.5", "=COS(RADIANS(60))", "0.5"}},
	{"Data\n39790\n19\n22.24\nTRUE\n#DIV/0!\n", []string{"=COUNTA(A2:A6)", "5"}},
	{"Data,Data\n6,\n,27\n4,34\n", []string{"=COUNTBLANK(A2:B4)", "2"}},
	{"", []string{
		"=DATE(108,1,2)", "2008-01-02", "=DATE(2008,1,2)", "2008-01-02", "=DATE(2008,14,2)", "2009-02-02", "=DATE(2008,-3,2)", "2007-09-02", "=DATE(2008,1,35)", "2008-02-04",
		"=DATE(2008,1,-15)", "2007-12-16", "=DATE(-1,1,2)", "#NUM!", "=DATE(10000,1,2)", "#NUM!",
	}},
	{"Month,Day,Year\n3,14,2012\n", []string{"=DATE(C2,A2,B2)", "2012-03-14"}},
	{"Date\n2012-03-14\n", []string{"=DATE(YEAR(A2)+5,MONTH(A2),DAY(A2))", "2017-03-14"}},
	{"Date\n2011-04-15\n", []string{"=DAY(A2)", "15"}},
	{"", []string{"=DEGREES(PI())", "180"}},
	{"Date\n2011-01-15\n", []string{"=EDATE(A2,1)", "2011-02-15", "=EDATE(A2,-1)", "2010-12-15", "=EDATE(A2,2)", "2011-03-15"}},
	{"Date\n2011-01-01\n", []string{"=EOMONTH(A2,1)", "2011-02-28", "=EOMONTH(A2,-3)", "2010-10-31"}},
	{"", []string{"=EXP(1)", "2.71828183", "=EXP(2)", "7.3890561"}},
	{"", []string{"=FACT(5)", "120", "=FACT(1.9)", "1", "=FACT(0)", "1", "=FACT(-1)", "#NUM!", "=FACT(1)", "1"}},
	{"", []string{"=FLOOR(3.7,2)", "2", "=FLOOR(-2.5,-2)", "-2", "=FLOOR(2.5,-2)", "#NUM!", "=FLOOR(1.58,0.1)", "1.5", "=FLOOR(0.234,0.01)", "0.23"}},
	{"", []string{"=GCD(5, 2)", "1", "=GCD(24, 36)", "12", "=GCD(7, 1)", "1", "=GCD(5, 0)", "5"}},
	{"Quota,Units Sold\n210,35\n55,0\n,23\n", []string{
		`=IFERROR(A2/B2, "Error in calculation")`, "6", `=IFERROR(A3/B3, "Error in calculation")`, "Error in calculation", `=IFERROR(A4/B4, "Error in calculation")`, "0",
	}},
	{"Data\n19.5\n", []string{"=INT(8.9)", "8", "=INT(-8.9)", "-9", "=A2-INT(A2)", "0.5"}},
	{"Data,Data\n3,4\n5,2\n3,4\n5,6\n4,7\n", []string{"=LARGE(A2:B6,3)", "5", "=LARGE(A2:B6,7)", "4"}},
	{"", []string{"=LCM(5, 2)", "10", "=LCM(24, 36)", "72"}},
	{"", []string{"=LN(86)", "4.4543473", "=LN(2.7182818)", "1.0000000", "=LN(EXP(3))", "3"}},
	{"", []string{"=LOG(10)", "1", "=LOG(8, 2)", "3", "=LOG(86, 2.7182818)", "4.4543473"}},
	{"", []string{"=LOG10(86)", "1.9345", "=LOG10(10)", "1", "=LOG10(100000)", "5", "=LOG10(10^5)", "5"}},
	{"Data\n10\n7\n9\n27\n2\n", []string{"=MAX(A2:A6)", "27", "=MAX(A2:A6, 30)", "30", "=MIN(A2:A6)", "2", "=MIN(A2:A6,0)", "0"}},
	{"Data\n1\n2\n3\n4\n5\n6\n", []string{"=MEDIAN(A2:A6)", "3", "=MEDIAN(A2:A7)", "3.5"}},
	{"", []string{"=MOD(3, 2)", "1", "=MOD(-3, 2)", "1", "=MOD(3, -2)", "-1", "=MOD(-3, -2)", "-1"}},
	{"Data\n5.6\n4\n4\n3\n2\n4\n", []string{"=MODE(A2:A7)", "4"}},
	{"", []string{"=MROUND(10, 3)", "9", "=MROUND(-10, -3)", "-9", "=MROUND(1.3, 0.2)", "1.4", "=MROUND(5, -2)", "#NUM!"}},
	{"Data\n1\n3\n2\n4\n", []string{"=PERCENTILE(A2:A5,0.3)", "1.9", "=PERCENTILE.INC(A2:A5,0.3)", "1.9"}},
	{"", []string{"=POWER(5,2)", "25", "=POWER(98.6,3.2)", "2401077.222", "=POWER(4,5/4)", "5.656854249"}},
	{"Data\n5\n15\n30\n", []string{"=PRODUCT(A2:A4)", "2250", "=PRODUCT(A2:A4, 2)", "4500", "=A2*A3*A4", "2250"}},
	{"Data\n1\n2\n4\n7\n8\n9\n10\n12\n", []string{"=QUARTILE(A2:A9,1)", "3.5"}},
	{"", []string{"=QUOTIENT(5, 2)", "2", "=QUOTIENT(4.5, 3.1)", "1", "=QUOTIENT(-10, 3)", "-3"}},
	{"", []string{"=RADIANS(270)", "4.712389"}},
	{"", []string{
		"=ROUND(2.15, 1)", "2.2", "=ROUND(2.149, 1)", "2.1", "=ROUND(-1.475, 2)", "-1.48", "=ROUND(21.5, -1)", "20", "=ROUND(626.3,-3)", "1000", "=ROUND(1.98,-1)", "0",
		"=ROUND(-50.55,-2)", "-100",
	}},
	{"", []string{
		"=ROUNDDOWN(3.2, 0)", "3", "=ROUNDDOWN(76.9,0)", "76", "=ROUNDDOWN(3.14159, 3)", "3.141", "=ROUNDDOWN(-3.14159, 1)", "-3.1", "=ROUNDDOWN(31415.92654, -2)", "31400",
	}},
	{"", []string{"=ROUNDUP(3.2,0)", "4", "=ROUNDUP(76.9,0)", "77", "=ROUNDUP(3.14159, 3)", "3.142", "=ROUNDUP(-3.14159, 1)", "-3.2", "=ROUNDUP(31415.92654, -2)", "31500"}},
	{"", []string{"=SIGN(10)", "1", "=SIGN(4-4)", "0", "=SIGN(-0.00001)", "-1"}},
	{"", []string{"=SIN(PI())", "0", "=SIN(PI()/2)", "1", "=SIN(30*PI()/180)", "0.5", "=SIN(RADIANS(30))", "0.5"}},
	{"Data 1,Data 2\n3,1\n4,4\n5,8\n2,3\n3,7\n4,12\n6,54\n4,8\n7,23\n", []string{"=SMALL(A2:A10,4)", "4", "=SMALL(B2:B10,2)", "3"}},
	{"Data\n-16\n", []string{"=SQRT(16)", "4", "=SQRT(A2)", "#NUM!", "=SQRT(ABS(A2))", "4"}},
	{"Strength\n1345\n1301\n1368\n1322\n1310\n1370\n1318\n1350\n1303\n1299\n", []string{
		"=STDEV(A2:A11)", "27.46392", "=STDEV.S(A2:A11)", "27.46391572", "=STDEVP(A2:A11)", "26.05456", "=VAR(A2:A11)", "754.2667", "=VARP(A2:A11)", "678.84",
	}},
	{"", []string{"=SUMSQ(3, 4)", "25"}},
	{"Property Value,Commission,Data\n\"$100,000\",\"$7,000\",\"$250,000\"\n\"$200,000\",\"$14,000\",\n\"$300,000\",\"$21,000\",\n\"$400,000\",\"$28,000\",\n", []string{
		`=SUMIF(A2:A5,">160000",B2:B5)`, "63000", `=SUMIF(A2:A5,">160000")`, "900000", `=SUMIF(A2:A5,300000,B2:B5)`, "21000", `=SUMIF(A2:A5,">" & C2,B2:B5)`, "49000",
		`=AVERAGEIF(B2:B5,"<23000")`, "14000", `=AVERAGEIF(A2:A5,"<250000")`, "150000", `=AVERAGEIF(A2:A5,"<95000")`, "#DIV/0!", `=AVERAGEIF(A2:A5,">250000",B2:B5)`, "24500",
	}},
	{"Category,Food,Sales\nVegetables,Tomatoes,2300\nVegetables,Celery,5500\nFruits,Oranges,800\n,Butter,400\nVegetables,Carrots,4200\nFruits,Apples,1200\n", []string{
		`=SUMIF(A2:A7,"Fruits",C2:C7)`, "2000", `=SUMIF(A2:A7,"Vegetables",C2:C7)`, "12000", `=SUMIF(B2:B7,"*es",C2:C7)`, "4300", `=SUMIF(A2:A7,"",C2:C7)`, "400",
	}},
	{"Quantity Sold,Product,Salesperson\n5,Apples,Tom\n4,Apples,Sarah\n15,Artichokes,Tom\n3,Artichokes,Sarah\n22,Bananas,Tom\n12,Bananas,Sarah\n10,Carrots,Tom\n33,Carrots,Sarah\n", []string{
		`=SUMIFS(A2:A9, B2:B9, "=A*", C2:C9, "Tom")`, "20", `=SUMIFS(A2:A9, B2:B9, "<>Bananas", C2:C9, "Tom")`, "30",
	}},
	{"Salesperson,Q1,Q2,Q3\nDavidoski,Yes,No,No\nBurke,Yes,Yes,No\nSundaram,Yes,Yes,Yes\nLevitan,No,Yes,Yes\n", []string{
		`=COUNTIFS(B2:D2,"=Yes")`, "1", `=COUNTIFS(B2:B5,"=Yes",C2:C5,"=Yes")`, "2", `=COUNTIFS(B5:D5,"=Yes",B3:D3,"=Yes")`, "1",
	}},
	{"Data\n1\n2\n3\n4\n5\n6\n", []string{`=COUNTIFS(A2:A7,"<6",A2:A7,">1")`, "4", `=COUNTIFS(A2:A7, "<" & A6)`, "4"}},
	{"Region,Profits\nEast,45678\nWest,23789\nNorth,-4789\nSouth (New Office),0\nMidWest,9678\n", []string{
		`=AVERAGEIF(A2:A6,"=*West",B2:B6)`, "16733.5", `=AVERAGEIF(A2:A6,"<>*(New Office)",B2:B6)`, "18589",
	}},
	{"Student,First,Second,Final\nEmilio,75,85,87\nJulie,94,80,88\nHans,86,93,Incomplete\nFrederique,Incomplete,75,75\n", []string{
		`=AVERAGEIFS(B2:B5, B2:B5, ">70", B2:B5, "<90")`, "80.5", `=AVERAGEIFS(C2:C5, C2:C5, ">95")`, "#DIV/0!", `=AVERAGEIFS(D2:D5, D2:D5, "<>Incomplete", D2:D5, ">80")`, "87.5",
	}},
	{"Grade,Weight\n89,1\n93,2\n96,2\n85,3\n91,1\n88,1\n", []string{"=MAXIFS(A2:A7,B2:B7,1)", "91", "=MINIFS(A2:A7,B2:B7,1)", "88"}},
	{"Weight,Grade\n10,b\n1,a\n100,a\n1,b\n1,a\n1,a\n", []string{`=MAXIFS(A2:A5,B3:B6,"a")`, "10"}},
	{"Weight,Grade,Class,Level\n10,b,Business,8\n1,a,Technical,8\n100,a,Business,8\n11,b,Technical,0\n1,a,Technical,8\n12,b,Business,0\n", []string{
		`=MAXIFS(A2:A5,B2:C6,"a")`, "#VALUE!", `=MINIFS(A2:A5,B2:C6,"a")`, "#VALUE!", `=MAXIFS(A2:A6,B2:B6,"a",D2:D6,">200")`, "0",
	}},
	{"", []string{"=TAN(0.785)", "0.99920", "=TAN(45*PI()/180)", "1", "=TAN(RADIANS(45))", "1"}},
	{"", []string{"=TRUNC(8.9)", "8", "=TRUNC(-8.9)", "-8", "=TRUNC(0.45)", "0"}},
}

func TestTheAnswersAreThoseOfMicrosoftsPages(t *testing.T) {
	for _, one := range documentedExamples {
		for i := 0; i < len(one.formulas); i += 2 {
			formula, expected := one.formulas[i], one.formulas[i+1]
			answer := reckon(one.data, nil, formula)
			if strings.HasPrefix(expected, "#") {
				if answer.status != statusFailed || !strings.Contains(answer.err, "("+expected+")") {
					t.Errorf("%s = %q %q (%d), expected %s", formula, answer.out, answer.err, answer.status, expected)
				}
				continue
			}
			found := strings.TrimSpace(answer.out)
			if found != expected && asPlaces(found, expected) != expected {
				t.Errorf("%s = %q %q, expected %s", formula, answer.out, answer.err, expected)
			}
		}
	}
}

// A number to as many places as another has.
func asPlaces(found string, expected string) string {
	number, ok := new(big.Rat).SetString(found)
	if !ok {
		return found
	}
	_, places, _ := strings.Cut(expected, ".")
	return number.FloatString(len(places))
}

func TestEachFunctionAnswersItsExample(t *testing.T) {
	for _, one := range functions() {
		answer := reckon("", nil, one.example)
		note := ""
		if one.name == "today" {
			note = "ur calc: today is 2025-03-14 in UTC\n"
		}
		if strings.TrimSpace(answer.out) != one.answer || answer.status != 0 || answer.err != note {
			t.Errorf("%s: %s = %q %q, expected %s", one.name, one.example, answer.out, answer.err, one.answer)
		}
		if !strings.HasPrefix(one.example, one.name+"(") {
			t.Errorf("%s: its example is %s", one.name, one.example)
		}
		if one.name != strings.ToLower(one.name) || (one.each == nil) == (one.all == nil) || one.most < one.least || !strings.HasPrefix(one.usage, one.name+"(") {
			t.Errorf("%s isn't whole in the table: %+v", one.name, one)
		}
		if isExcels := excelNameKinds()[one.name] != ""; isExcels == one.isOurs {
			t.Errorf("%s: whether it is Excel's is said wrongly", one.name)
		}
	}
}

// What the listing names can be called, and all that can be called is named in it.
func TestTheListingIsTheTable(t *testing.T) {
	text := listing()
	for _, one := range functions() {
		if !strings.Contains(text, one.name) {
			t.Errorf("%s isn't listed", one.name)
		}
	}
	for _, part := range strings.FieldsFunc(text[strings.Index(text, "math:"):], func(c rune) bool { return strings.ContainsRune(" \n/", c) }) {
		name, _, _ := strings.Cut(part, "(")
		if functionNamed(name) == nil && !strings.HasSuffix(part, ":") && !slices.Contains([]string{"beyond", "as", "in", "scale=2"}, part) {
			t.Errorf("the listing has %q, which there is none of", part)
		}
	}
	if 1500 < len(text) {
		t.Errorf("the listing has %d bytes", len(text))
	}
}
