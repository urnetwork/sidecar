// Ends in the way that input.txt, in the folder it is given, names.
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	way, err := os.ReadFile("input.txt")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	time.Sleep(time.Millisecond)
	switch string(way) {
	case "return":
	case "exit":
		os.Exit(3)
	case "panic":
		panic("the test's own")
	case "goroutine":
		go func() { panic("the test's own") }()
		time.Sleep(time.Hour)
	case "deadlock":
		<-make(chan int)
	case "write":
		if err := os.WriteFile("output.txt", []byte("written"), 0o600); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	}
}
