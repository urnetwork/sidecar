//go:build !darwin && !linux && !windows

// Do not read a file editor request from a pipe on unsupported hosts.
package main

import "bufio"

// There is no controlling terminal on this leg.
func urFileSurface(urTty) (*bufio.Reader, int, int, error) { return nil, 0, 0, errUrNoTty }
