// Copyright (c) 2026 BringYour, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package logger implements the logging calls used by the attestation libraries.
// It discards all output on every platform, including output configured with a writer (QD-1526).
package logger

import "io"

// A compatibility handle returned by initialization.
type Logger struct{}

// The verbosity argument accepted by the logging API.
type Level int

// A handle for discarding verbosity-gated messages.
type Verbose struct{}

// Returns a handle for the silent logger.
func Init(string, bool, bool, io.Writer) *Logger {
	return &Logger{}
}

// Accepts logging flags for compatibility.
func SetFlags(int) {}

// Accepts a verbosity setting for compatibility.
func SetLevel(Level) {}

// Provides a silent logger at any requested verbosity.
func V(Level) Verbose {
	return Verbose{}
}

// Discards an informational message.
func (self Verbose) Info(...any) {}

// Discards a formatted informational message.
func (self Verbose) Infof(string, ...any) {}

// Discards a line of informational output.
func (self Verbose) Infoln(...any) {}

// Discards an informational message.
func Info(...any) {}

// Discards a formatted informational message.
func Infof(string, ...any) {}

// Discards a warning.
func Warning(...any) {}

// Discards a formatted warning.
func Warningf(string, ...any) {}

// Discards an error diagnostic.
func Error(...any) {}

// Discards a formatted error diagnostic.
func Errorf(string, ...any) {}
