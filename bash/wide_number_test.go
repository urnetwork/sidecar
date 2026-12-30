package bash

import (
	"encoding/json"
	"math"
	"math/big"
	"strconv"
	"strings"
	"testing"
)

// The Android app has a build for 32 bits, where an int holds no more than 2147483647: a number past that is as large there
// as it is here, never another one that its last 32 bits make. No 32-bit build runs on the computers that test this, so
// each test holds what the value is made of to one that is right in both.

// jq's numbers are ints as far as an int goes, and *big.Int past it. Both make the same text.
func TestALargeNumberOfJqHasOneText(t *testing.T) {
	for _, value := range []int64{0, 1, -1, 2147483647, 2147483648, -2147483648, -2147483649, 3000000000, 4294967296, 1e12, 1e15, 9e15, 1<<53 - 1, 1 << 53, -(1 << 53)} {
		want := strconv.FormatInt(value, 10)
		if got := jsonNumberText(big.NewInt(value)); got != want {
			t.Errorf("%d where an int has 32 bits: %s", value, got)
		}
		if int64(int(value)) != value {
			continue
		}
		if got := jsonNumberText(int(value)); got != want {
			t.Errorf("%d as an int: %s", value, got)
		}
	}
	for _, value := range []int64{1<<53 + 1, 1<<62 + 1, math.MaxInt64, math.MinInt64} {
		if int64(int(value)) != value {
			continue
		}
		if got, want := jsonNumberText(int(value)), jsonNumberText(big.NewInt(value)); got != want {
			t.Errorf("%d: %s as an int and %s as a large one", value, got, want)
		}
	}
	for text, want := range map[string]string{
		"5e3000000000": "5E+3000000000", "-2.50e-3000000000": "-2.50E-3000000000", "1e3": "1E+3", "12e-1": "1.2", "1e-6": "0.000001", "1.5e-7": "1.5E-7", "120e0": "120",
	} {
		if got := jsonNumberText(json.Number(text)); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
}

func TestACountPastEveryInputIsNoOther(t *testing.T) {
	const most = 1 << 30
	for value, want := range map[int64]int{0: 0, 7: 7, -7: -7, most: most, most + 1: most, 1 << 31: most, 1 << 32: most, 1<<32 + 1: most, math.MaxInt64: most, -1 << 32: -most, math.MinInt64: -most} {
		if got := boundedCount(value); got != want {
			t.Errorf("%d: %d, want %d", value, got, want)
		}
	}
	// one more, or a place in a line, can still be added to it
	if sum := int64(boundedCount(math.MaxInt64)) + int64(DefaultSettings().LineByteCount); math.MaxInt32 < sum {
		t.Errorf("a count and a line make %d", sum)
	}
}

// As bash 5.2 and the programs answer. Each number's last 32 bits are a small one, which means something else.
func TestANumberPast32BitsIsNoSmallOne(t *testing.T) {
	files := corpusFiles(t)
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
	}{
		{script: "set -- a b; shift 4294967297; echo $? $1", stdout: "1 a\n"},
		{script: "for i in 1 2; do for j in 1 2; do echo $i$j; break 4294967297; done; done", stdout: "11\n"},
		{script: "exit 4294967299", status: 3},
		{script: "a=(x y); echo \"[${a[4294967296]}]\"", stdout: "[]\n"},
		{script: "a=(x y); [[ -v a[4294967297] ]]", status: 1},
		{script: "SECONDS=3000000000; echo $SECONDS", stdout: "3000000000\n"},
		{script: "printf 'b 1\\na 2\\n' | sort -k 1,4294967297", stdout: "a 2\nb 1\n"},
		{script: "printf 'a\\nb\\nc\\n' | rg -A 4294967297 a", stdout: "a\nb\nc\n"},
		{script: "printf 'a\\nb\\n' | column -c 4294967295", stdout: "a\tb\n"},
		{script: "echo 'scale=2147483647; e(1)' | bc -l", stderr: errHoldLimit.Error()},
		{script: "date -d '400000000 monday'", stderr: "invalid date", status: 1},
		{script: `{ printf MZ; head -c 58 /dev/zero; printf '\xff\xff\xff\x7f'; head -c 64 /dev/zero; } > large.exe; file -b large.exe`, stdout: "MS-DOS executable\n"},
	} {
		stdout, stderr, status := corpusRun(t, files, one.script)
		if stdout != one.stdout || !strings.Contains(stderr, one.stderr) || one.stderr == "" && stderr != "" || status != one.status {
			t.Errorf("%s\ngot  %q %q %d\nwant %q %q %d", one.script, stdout, stderr, status, one.stdout, one.stderr, one.status)
		}
	}
}
