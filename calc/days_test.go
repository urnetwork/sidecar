package calc

import (
	"strings"
	"testing"
	"time"
)

func TestDaysAreAddedToAsInExcel(t *testing.T) {
	for _, one := range [][2]string{
		// 24 months after 14 March 2025
		{"edate(2025-03-14, 24)", "2027-03-14"},
		{"=EDATE(DATE(2025,3,14),24)", "2027-03-14"},
		// a month without the day ends with its last
		{"edate(2025-01-31, 1)", "2025-02-28"}, {"edate(2024-01-31, 1)", "2024-02-29"}, {"edate(2024-02-29, 12)", "2025-02-28"}, {"edate(2025-03-31, -1)", "2025-02-28"},
		{"edate(2025-02-28, 1)", "2025-03-28"}, {"edate(2025-12-31, 2)", "2026-02-28"}, {"edate(2025-05-31, -15)", "2024-02-29"},
		{"edate(2025-03-14, 1.9)", "2025-04-14"}, {"edate(2025-03-14, -1.9)", "2025-02-14"}, {"edate(2025-03-14, 0)", "2025-03-14"}, {"edate(\"2025-03-14\", 1)", "2025-04-14"},
		{"eomonth(2025-01-31, 1)", "2025-02-28"}, {"eomonth(2025-12-05, 0)", "2025-12-31"}, {"eomonth(2025-03-14, 0) + 1", "2025-04-01"},
		{"2025-03-14 + 30", "2025-04-13"}, {"30 + 2025-03-14", "2025-04-13"}, {"2025-03-14 - 14", "2025-02-28"}, {"2025-03-14+30", "2025-04-13"}, {"2025-03-14-14", "2025-02-28"},
		{"2024-02-28 + 1", "2024-02-29"}, {"2025-12-31 + 1", "2026-01-01"}, {"2025-03-14 + 0.5 * 2", "2025-03-15"}, {"2025-03-14 + (-1)", "2025-03-13"},
		{"2025-03-14 - 2025-02-01", "41"}, {"2025-02-01 - 2025-03-14", "-41"}, {"(2025-03-14 - 2025-02-01) / 7 * 1.00", "5.86"}, {"\"2025-03-14\" - \"2025-02-01\"", "41"},
		{"2025-03-14 + 30 - 2025-03-14", "30"},
		{"2025-03-14 + 24 months", "2027-03-14"}, {"2025-03-14 - 1 month", "2025-02-14"}, {"2024-02-29 + 1 year", "2025-02-28"}, {"2025-03-14 + 2 weeks", "2025-03-28"},
		{"2025-03-14 - 14 days", "2025-02-28"}, {"2025-01-31 + 1 month + 1 day", "2025-03-01"}, {"2025-03-14 + 2 weeks - 2025-03-14", "14"},
		{"date(2025, 12 + 3, 1)", "2026-03-01"}, {"date(2025, 3, 0)", "2025-02-28"}, {"date(2025,12,14)", "2025-12-14"}, {"date(2024, 2, 29) > date(2024, 2, 28)", "TRUE"},
		{"today()", "2025-03-14"}, {"today", "2025-03-14"}, {"today() + 30", "2025-04-13"}, {"year(today()) - 1963", "62"}, {"edate(today(), -12)", "2024-03-14"},
		{"max(2025-03-14, 2025-06-01)", "2025-06-01"}, {"min(today(), 2025-06-01)", "2025-03-14"}, {"if(today() > 2025-06-01, \"late\", \"in time\")", "in time"},
		{"\"until \" & edate(2025-03-14, 24)", "until 2027-03-14"}, {"x = 2025-03-14; x + 1", "2025-03-15"},
	} {
		answer := reckon("", nil, one[0])
		found := strings.TrimSpace(answer.out)
		if strings.HasPrefix(one[1], "5.") {
			found = asPlaces(found, one[1])
		}
		if found != one[1] || answer.status != 0 {
			t.Errorf("%s = %q %q (%d), expected %s", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	for _, one := range [][2]string{
		{"edate(\"soon\", 1)", "(#VALUE!)"}, {"edate(24, 2025-03-14)", "\"24\" isn't written as a day is"}, {"edate(2025-03-14, \"two\")", "\"two\" is no number"},
		{"edate(2025-03-14, 99999)", "(#NUM!)"}, {"eomonth(2025-03-14, -9999)", "isn't in the years 1900 to 9999 (#NUM!)"}, {"2025-03-14 + 10^12", "(#NUM!)"}, {"date(2025, 10^30, 1)", "(#NUM!)"},
		{"2025-02-30 + 1", "there is no day 2025-02-30 (#VALUE!)"}, {"2025-03-14 * 2", "2025-03-14 is read as a day"}, {"\"soon\" + 1", "\"soon\" is neither a number nor a day"},
		{"2025-03-14 + 1/0", "(#DIV/0!)"}, {"NOW()", "Nearest: today"}, {"datedif(2025-03-14, 2025-06-01, \"d\")", "Nearest: days"},
		{"DATE_ADD(2025-03-14, 24)", "Nearest: edate(start, months), or a day + a number of days"}, {"5 + 24 months", "\"5\" isn't written as a day is"}, {"5 + 3 days", "\"5\" isn't written as a day is"},
		{"3/4/2025 + 1", "3/4/2025 can be two days"}, {"14 Mar 25 + 1", "14 Mar 25 isn't a day that ur calc reads"}, {"31 February 2025 + 1", "there is no day 2025-02-31"},
		{"32 March 2025 + 1", "32 March 2025 isn't a day"}, {"14 Marker 2025", "nothing stands between 14 and Marker"}, {"14 March 2025.5", "14 March 2025.5 isn't a day"},
		{"100 - today()", "100 - today() takes a day from a number\n"}, {"24 months", "nothing stands between 24 and months"},
	} {
		if answer := reckon("", nil, one[0]); answer.status == 0 || answer.out != "" || !strings.Contains(answer.err, one[1]) {
			t.Errorf("%s = %q %q (%d), expected %s", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
}

// A day with its month as a word can be only one, in an expression, in quotes and in a cell. An answer has it as any other.
func TestADaysMonthMayBeAWord(t *testing.T) {
	for _, one := range [][2]string{
		{"edate(14 March 2025, 24)", "2027-03-14"}, {"14 March 2025 + 24 months", "2027-03-14"}, {"March 14, 2025 + 1", "2025-03-15"}, {"14 Mar 2025 + 1", "2025-03-15"},
		{"edate(March 14, 2025, 24)", "2027-03-14"}, {"14-Mar-2025 + 1", "2025-03-15"}, {"14 march 2025 - 1 MAR 2025", "13"}, {"1st of Sept. 2025 + 0", "2025-09-01"},
		{"December 31st 2025 + 1", "2026-01-01"}, {"edate(\"31 January 2025\", 1)", "2025-02-28"}, {"\"until \" & \"14 March 2025\"", "until 14 March 2025"},
		{"max(3 May 2025, 14 March 2025)", "2025-05-03"}, {"14 March 2025 = 2025-03-14", "TRUE"}, {"2 April 2025 > 14 March 2025", "TRUE"}, {"MONTH(\"15-Apr-2011\")", "4"},
	} {
		if answer := reckon("", nil, one[0]); answer.out != one[1]+"\n" || answer.status != 0 {
			t.Errorf("%s = %q %q (%d), expected %s", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	for _, words := range [][]string{{"edate", "14", "March", "2025", "24"}, {"edate", "March", "14,", "2025", "24"}, {"edate", "14 March 2025", "24"}, {"14", "March", "2025", "+", "24", "months"}} {
		if answer := reckon("", nil, words...); answer.out != "2027-03-14\n" {
			t.Errorf("%q = %q %q", words, answer.out, answer.err)
		}
	}
	const visits = "guest,came,went\nOrin,14 March 2025,2 April 2025\nWren,\"March 3, 2025\",2025-06-01\nTess,1-Dec-2024,\nPiet,2025-03-14,30 Apr 2025\n"
	for _, one := range [][2]string{
		{"max(came), min(came)", "max(came),min(came)\n2025-03-14,2024-12-01"},
		{"went - came as nights", "guest,came,went,nights\nOrin,14 March 2025,2 April 2025,19\nWren,\"March 3, 2025\",2025-06-01,90\nTess,1-Dec-2024,,\nPiet,2025-03-14,30 Apr 2025,47"},
		// one day is one group, however it is written, and groups stand in the order of time
		{"count(*) by came", "came,count(*)\n2024-12-01,1\n2025-03-03,1\n2025-03-14,2"},
		{"count(*) by month(came)", "month(came),count(*)\n3,3\n12,1"},
		{"count(*) where came >= 2025-03-10", "2"}, {"count(*) where came = 14 March 2025", "2"}, {"count(*) where came = \"14 March 2025\"", "2"}, {"count(*) where went > came", "3"},
		{"countif(came, \"<1 Mar 2025\")", "1"}, {"countif(came, \"14 March 2025\")", "2"}, {"countif(came, \"14 March*\")", "1"},
		{"B2", "14 March 2025"}, {"B2 + 1", "2025-03-15"},
	} {
		if answer := reckon(visits, nil, one[0]); strings.TrimSpace(answer.out) != one[1] || answer.status != 0 {
			t.Errorf("%s = %q %q (%d), expected %q", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	// a column's name comes first where the text can be a sum
	if answer := reckon("Mar,n\n3,4\n", nil, "14-Mar-2025, n"); answer.out != "14-Mar-2025,n\n-2014,4\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

// An empty cell among days is a day that isn't known, and never one of 1900.
func TestDaysOfATableAreAddedTo(t *testing.T) {
	const loans = "book,lent,back,weeks,pages\nAtlas,2025-01-31,2025-02-10,2,\nHerbs,2025-02-20,,3,\nKnots,,,1,\nMoths,2025-03-01 09:15,2025-03-13,n/a,\n"
	for _, one := range [][2]string{
		{"edate(lent, 1)", "2025-02-28\n2025-03-20\n\n2025-04-01"},
		{"lent + 7 as due", "book,lent,back,weeks,pages,due\nAtlas,2025-01-31,2025-02-10,2,,2025-02-07\nHerbs,2025-02-20,,3,,2025-02-27\nKnots,,,1,,\nMoths,2025-03-01 09:15,2025-03-13,n/a,,2025-03-08 09:15"},
		{"lent + 1 week + 1 day", "2025-02-08\n2025-02-28\n\n2025-03-09 09:15"}, {"lent - 1 month where back > 2025-01-01", "2024-12-31\n2025-02-01"},
		{"lent + weeks weeks where weeks > 0", "2025-02-14\n2025-03-13"},
		{"lent + 7 + 1", "2025-02-08\n2025-02-28\n\n2025-03-09 09:15"},
		{"days(back, lent) where back > 2025-01-01", "10\n12"},
		{"back - lent where book = Atlas", "10"},
		{"back - lent where book <> Moths", "10\n\n"},
		{"max(back) - min(lent)", "41"}, {"max(lent + 7)", "2025-03-08 09:15"}, {"max(back, today())", "2025-03-14"},
		{"count(*) where lent < today() - 30", "1"}, {"count(*) where edate(lent, 1) <= today()", "1"}, {"countif(back, \"<\" & today())", "2"},
		{"count(*) by eomonth(lent, 0)", "\"eomonth(lent, 0)\",count(*)\n,1\n2025-01-31,1\n2025-02-28,1\n2025-03-31,1"},
		{"lent + weeks where weeks > 0", "2025-02-02\n2025-02-23"},
		{"B2 + 1", "2025-02-01"}, {"C3 + 1", ""}, {"C3 + 1 by book where weeks = 2", "book,C3 + 1\nAtlas,"},
		{"max(lent + pages)", "2025-03-01 09:15"},
	} {
		if answer := reckon(loans, nil, one[0]); strings.TrimSpace(answer.out) != strings.TrimSpace(one[1]) || answer.status != 0 {
			t.Errorf("%s = %q %q (%d), expected %q", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	for _, one := range [][2]string{
		{"back - lent", "days(back, lent) counts the days alone"}, {"weeks - lent", "takes a day from a number"}, {"sum(lent + 7)", "it takes numbers, and 2025-02-07 is a day"},
		{"book + 7", "A2 holds \"Atlas\", which is neither a number nor a day"},
	} {
		if answer := reckon(loans, nil, one[0]); !strings.Contains(answer.err, one[1]) {
			t.Errorf("%s = %q %q (%d), expected %q", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	if answer := reckon("", nil, "edate", "2025-03-14", "24"); answer.out != "2027-03-14\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	// a column of the name comes before the function
	if answer := reckon("today,date\n4,2025-03-14\n5,2025-03-20\n", nil, "sum(today), max(date)"); answer.out != "sum(today),max(date)\n9,2025-03-20\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	// and a piped table is asked before a word is taken for a slip of a function's name
	if answer := reckon("rate,medium\n4,5\n", nil, "sum(rate) + sum(medium)"); answer.out != "9\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckon("", nil, "medain"); !strings.Contains(answer.err, "Nearest: median") {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}

// TODAY is the day in the zone that the caller has, and the answer says which. The examples are those of Microsoft's page.
func TestTodayIsTheDayOfAZone(t *testing.T) {
	then := time.Date(2011, 12, 1, 23, 30, 0, 0, time.FixedZone("Lamp Island", -6*60*60))
	for _, one := range [][2]string{
		{"=TODAY()", "2011-12-01"}, {"=TODAY()+5", "2011-12-06"}, {"=\"2030-01-01\"-TODAY()", "6606"}, {"=DAY(TODAY())", "1"}, {"=MONTH(TODAY())", "12"},
	} {
		if answer := reckonAt(then, "", nil, one[0]); answer.out != one[1]+"\n" || answer.err != "ur calc: today is 2011-12-01 in Lamp Island\n" {
			t.Errorf("%s = %q %q, expected %s", one[0], answer.out, answer.err, one[1])
		}
	}
	if answer := reckonAt(then.UTC(), "", nil, "today()"); answer.out != "2011-12-02\n" || answer.err != "ur calc: today is 2011-12-02 in UTC\n" {
		t.Errorf("%q %q", answer.out, answer.err)
	}
	if answer := reckonAt(then.In(time.Local), "", nil, "today()"); !strings.HasSuffix(answer.err, " by this device's clock\n") {
		t.Errorf("%q", answer.err)
	}
	if answer := reckonAt(then, "n,day\n5,2011-12-02\n", nil, "count(*) where day > today()", "--json"); !strings.Contains(answer.out, `"notes":["1 of 1 row: day > today()","today is 2011-12-01 in Lamp Island"]`) {
		t.Errorf("%q %q", answer.out, answer.err)
	}
}
