// The test program of DESIGN-COMPUTE.md §58's figures: it sorts, hashes, and reads and writes JSON.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
)

type row struct {
	Name  string `json:"name"`
	Score int    `json:"score"`
}

func main() {
	rows := []row{}
	state := uint32(1)
	for i := range 100000 {
		state = state*1664525 + 1013904223
		rows = append(rows, row{Name: fmt.Sprintf("row %d", i), Score: int(state >> 8)})
	}
	slices.SortFunc(rows, func(a row, b row) int { return a.Score - b.Score })
	encoded, err := json.Marshal(rows)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	decoded := []row{}
	if err := json.Unmarshal(encoded, &decoded); err != nil || !slices.Equal(rows, decoded) {
		fmt.Println("the rows changed on the way:", err)
		os.Exit(1)
	}
	fmt.Printf("%d rows, %d bytes, sha256 %x\n", len(decoded), len(encoded), sha256.Sum256(encoded))
}
