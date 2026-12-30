package calc

import (
	"math/rand"
	"strings"
	"testing"
)

const visitsCsv = "guest,day,nights,rate,paid\nIlse,2026-05-04,2,40.00,yes\nMarek,2026-05-30,1,112.50,no\nilse,2026-06-02,5,61.90,yes\nOda,2026-06-11,n/a,80.00,\nPort Ellery,2026-06-12 08:30,3,,no\n"

func TestOnlyTheRowsThatAWhereHoldsForCount(t *testing.T) {
	for _, one := range [][3]string{
		{`sum(nights) where guest = "Ilse"`, "7", "2 of 5 rows"}, {"sum(nights) where guest = Ilse", "7", "2 of 5 rows"}, {`sum(nights) where guest = ILSE and rate > 50`, "5", "1 of 5 rows"},
		{"sum(nights) where guest = Port Ellery or guest = Marek", "4", "2 of 5 rows"}, {"count(*) where rate > 50 and paid = yes or guest = Oda", "2", "2 of 5 rows"},
		{"count(*) where rate > 50 and (paid = yes or guest = Oda)", "2", "2 of 5 rows"}, {"count(*) where not paid = yes", "3", "3 of 5 rows"}, {`count(*) where paid <> ""`, "4", "4 of 5 rows"},
		{`count(*) where paid = ""`, "1", "1 of 5 rows"}, {`count(*) where guest like "*il*"`, "2", "2 of 5 rows"}, {`count(*) where guest not like "%il%"`, "3", "3 of 5 rows"},
		{"count(*) where day >= 2026-06-02", "3", "3 of 5 rows"}, {"count(*) where day = 2026-06-12", "1", "1 of 5 rows"}, {"count(*) where month(day) = 6", "3", "3 of 5 rows"},
		{"count(*) where nights > 0", "4", "1 cell in the where is no number"}, {"count(*) where rate < 1000", "4", "4 of 5 rows"}, {"count(*) where (rate + 10) * 2 > 200", "1", "1 of 5 rows"},
		{"count(*) where AND(rate > 50, paid = yes)", "1", "1 of 5 rows"}, {"max(rate) where rate < average(rate)", "61.90", "2 of 5 rows"}, {"sum(C2:C3) where guest <> Marek", "2", "4 of 5 rows"},
		{"sum nights where guest = Marek", "1", "1 of 5 rows"}, {"sum of nights where guest = Marek", "1", "1 of 5 rows"}, {"select sum(nights) where guest = Marek", "1", "1 of 5 rows"},
		{"countunique(guest) where nights > 0", "4", `"Ilse" and "ilse" count as two`}, {"countunique(paid) where rate > 0", "2", "4 of 5 rows"}, {"count(distinct paid)", "2", ""},
		{`sum(nights) where guest = "Ilze"`, "0", "0 of 5 rows: guest = \"Ilze\". guest holds Ilse, "},
	} {
		answer := reckon(visitsCsv, nil, one[0])
		if strings.TrimSpace(answer.out) != one[1] || answer.status != 0 || !strings.Contains(answer.err, one[2]) {
			t.Errorf("%s = %q %q, expected %s and %q", one[0], answer.out, answer.err, one[1], one[2])
		}
	}
	for _, words := range [][]string{
		{"select sum(nights) from visits.csv where guest = Marek"}, {"sum(nights) from visits.csv where guest = Marek"}, {"sum", "nights", "from", "visits.csv", "where", "guest", "=", "Marek"},
		{"sum(nights)", "visits.csv", "where", "guest", "=", "Marek"},
	} {
		if answer := reckon("", heldFiles{"visits.csv": visitsCsv}, words...); answer.out != "1\n" {
			t.Errorf("%q = %q %q", words, answer.out, answer.err)
		}
	}
	// as an option, and with groups on either side of it
	for _, words := range [][]string{
		{"sum(nights)", "--where", "rate > 50", "--by", "paid"}, {"sum(nights) where rate > 50", "--by", "paid"}, {"sum(nights) by paid where rate > 50"}, {"sum(nights) where rate > 50 group by paid"},
	} {
		if answer := reckon(visitsCsv, nil, words...); !strings.HasSuffix(answer.out, "sum(nights)\n,0\nno,1\nyes,5\n") {
			t.Errorf("%q = %q %q", words, answer.out, answer.err)
		}
	}
}

func TestAWhereThatIsUnclearIsAsked(t *testing.T) {
	for _, one := range [][2]string{
		{"sum(nights) where guest = Ilze", `there is no column "Ilze", and no row with that text. guest holds Ilse, `}, {"sum(nights) where guest", "neither true nor false"},
		{"sum(nights) where guest = B", `Write "B" for the text, B:B for the column`}, {"sum(nights) where day > 6/5/2026", "can be two days"}, {"sum(nights) where guest > 2026-05-01", "isn't written as a day is"},
		{`sum(nights) where guest in ("Ilse", "Oda")`, "write in as"}, {"sum(nights) where nights between 1 and 2", "write between as"}, {"sum(nights) where paid is null", "write is as"},
		{"sum(nights) where rate > 1 where rate < 9", "Put its conditions together"}, {"sum(nights) where", "missing"}, {"rate > 1 and rate < 9", "AND("}, {"sum(nights) if rate > 1", "where"},
		{"rate > 1 && rate < 9", "AND("}, {"sum(nights) by guest order by guest", "| sort"}, {"sum(nights) where 5", ""},
	} {
		answer := reckon(visitsCsv, nil, one[0])
		if one[1] == "" {
			if answer.out != "11\n" {
				t.Errorf("%s = %q %q", one[0], answer.out, answer.err)
			}
			continue
		}
		if answer.status != statusUsage || answer.out != "" || !strings.Contains(answer.err, one[1]) {
			t.Errorf("%s = %q %q (%d), expected %q", one[0], answer.out, answer.err, answer.status, one[1])
		}
	}
	if answer := reckon("", nil, "1 where 2"); answer.status != statusUsage || !strings.Contains(answer.err, "table") {
		t.Errorf("%+v", answer)
	}
}

func TestAValueForEachRow(t *testing.T) {
	table := "item,price\ncup,4.00\nlamp,\"1,250.00\"\n"
	for _, one := range []struct {
		words []string
		out   string
	}{
		{[]string{"price * 1.2"}, "4.80\n1500.00\n"},
		{[]string{"price * 1.2", "--as", "gross"}, "item,price,gross\ncup,4.00,4.80\nlamp,\"1,250.00\",1500.00\n"},
		{[]string{"price * 1.2 as gross, price * 0.2 as tax"}, "item,price,gross,tax\ncup,4.00,4.80,0.80\nlamp,\"1,250.00\",1500.00,250.00\n"},
		{[]string{"item, price * 2"}, "item,price * 2\ncup,8.00\nlamp,2500.00\n"},
		{[]string{"item, price where price > 100"}, "item,price\nlamp,\"1,250.00\"\n"},
		{[]string{"if(price > 100, \"dear\", \"cheap\")", "--as", "class"}, "item,price,class\ncup,4.00,cheap\nlamp,\"1,250.00\",dear\n"},
	} {
		if answer := reckon(table, nil, one.words...); answer.out != one.out || answer.status != 0 {
			t.Errorf("%q = %q %q, expected %q", one.words, answer.out, answer.err, one.out)
		}
	}
	if answer := reckon(table, nil, "price, sum(price)"); answer.status != statusUsage || !strings.Contains(answer.err, "Ask for them apart") {
		t.Errorf("%+v", answer)
	}
}

func TestDaysInATable(t *testing.T) {
	for _, one := range [][2]string{
		{"max(day)", "2026-06-12 08:30"}, {"min(day)", "2026-05-04"}, {"days(max(day), min(day))", "39"}, {"year(B2)", "2026"}, {`day("2025-03-14")`, "14"}, {"days(2025-03-14, 2025-02-01)", "41"}, {`countif(day, ">=2026-06-02")`, "3"},
		{"sum(rate) by month(day)", "month(day),sum(rate)\n5,152.50\n6,141.90"},
	} {
		if answer := reckon(visitsCsv, nil, one[0]); strings.TrimSpace(answer.out) != one[1] {
			t.Errorf("%s = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
	if answer := reckon(visitsCsv, nil, "sum(rate)", "--by", "month(day)"); answer.out != "month(day),sum(rate)\n5,152.50\n6,141.90\n" {
		t.Errorf("%+v", answer)
	}
	for _, one := range [][2]string{{"month(guest)", "isn't written as a day is"}, {`countif(day, ">6/5/2026")`, "can be two days"}} {
		if answer := reckon(visitsCsv, nil, one[0]); !strings.Contains(answer.err, one[1]) {
			t.Errorf("%s = %q %q", one[0], answer.out, answer.err)
		}
	}
}

func TestMarkdownAndJsonAreTables(t *testing.T) {
	for _, one := range [][3]string{
		{"Hours of May:\n\n| who | hours |\n|:--|---:|\n| Ada | 2.50 |\n| **Bo** | 4 |\n| a \\| b | 1 |\n\nThat is all.\n", "sum(hours)", "7.50"},
		{"who | hours\n--- | ---\nAda | 2.50\nBo | 4\n", "sum(hours) where who = Bo", "4"},
		{"{\"who\":\"Ada\",\"hours\":2.50}\n{\"hours\":4,\"who\":\"Bo\",\"late\":true}\n", "sum(hours)", "6.50"},
		{"[{\"who\":\"Ada\",\"hours\":0.1},\n {\"who\":\"Bo\",\"hours\":0.2}]", "sum(hours)", "0.3"},
		{"{\"who\":\"Ada\",\"hours\":2.50}\n{\"who\":\"Bo\",\"hours\":null}\n", "counta(hours)", "1"},
	} {
		if answer := reckon(one[0], nil, one[1]); strings.TrimSpace(answer.out) != one[2] || answer.status != 0 {
			t.Errorf("%s of %q = %q %q, expected %s", one[1], one[0], answer.out, answer.err, one[2])
		}
	}
	for _, one := range [][2]string{
		{"| a |\n|---|\n| 1 |\n\n| b |\n|---|\n| 2 |\n", "2 tables"}, {`{"visits":[{"a":1}]}`, "jq"}, {"{\"a\":1}\n{\"a\":", "row 3"}, {"{\"a\":1}\n7\n", "row 3"},
	} {
		if answer := reckon(one[0], nil, "sum(a)"); answer.status == 0 || !strings.Contains(answer.err, one[1]) {
			t.Errorf("%q = %q %q, expected %q", one[0], answer.out, answer.err, one[1])
		}
	}
}

func TestPatterns(t *testing.T) {
	for _, one := range []struct {
		pattern, text string
		isSo          bool
	}{
		{"*es", "Apples", true}, {"?????es", "oranges", true}, {"?????es", "apples", false}, {"?es", "apples", false}, {"a*b*c", "a--b--b-c", true}, {"a*b*c", "a--b--b-", false}, {"", "", true}, {"*", "", true},
		{"what~?", "what?", true}, {"what~?", "whats", false}, {"~*", "*", true}, {strings.Repeat("*a", 30) + "b", strings.Repeat("a", 5000), false},
	} {
		if matches(one.pattern, one.text) != one.isSo {
			t.Errorf("%q and %q", one.pattern, one.text)
		}
	}
}

// Whatever words come in whatever order, there is an answer or a reason, and never both or neither.
func TestWordsInAnyOrder(t *testing.T) {
	words := strings.Fields(`sum count average where and or not by group as like in between is select from distinct if iferror ( ( ( ) ) ) , , ; = <> < <= > >= + - * / ^ % & && ! :
		guest day nights rate paid "Ilse" "" Ilse "Il*" 2026-06-02 5/6/2026 5 15% 2 C2 C2:C4 rate2 rate2:rate4 [rate] A B sumif countifs maxifs month days year of x mod scale $5 €4 countunique
		rows order limit e l pi "month(day)" visits.csv true 1e300 .5 -`)
	tables := []string{visitsCsv, "", "| a | rate |\n|---|---|\n| 1 | 2 |\n", "{\"rate\":1}\n{\"day\":2}\n", "5\n6\n"}
	random := rand.New(rand.NewSource(7))
	for range 20000 {
		parts := []string{}
		for range 1 + random.Intn(12) {
			parts = append(parts, words[random.Intn(len(words))])
		}
		args := parts
		if random.Intn(4) != 0 {
			args = []string{strings.Join(parts, " ")}
		}
		if random.Intn(4) == 0 {
			args = append(args, "--by", "paid")
		}
		if answer := reckon(tables[random.Intn(len(tables))], nil, args...); (answer.status == 0) != (answer.out != "") || answer.status != 0 && answer.err == "" {
			t.Errorf("%q: %+v", args, answer)
		}
	}
}
