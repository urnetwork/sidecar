//go:build !windows

package main

import "log"

// Elsewhere this program is built for its tests alone.
func main() {
	log.Fatal("this is ur's tunnel helper for Windows")
}
