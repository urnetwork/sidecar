//go:build !linux

package proofprocess

import (
	"context"
	"errors"
)

var errNoLimits = errors.New("checks run in a process of their own on Linux alone")

func (self *Checker) run(ctx context.Context, head *header, statement []byte, proof []byte) ([]byte, error) {
	return nil, errNoLimits
}

func limitSelf(head *header) error {
	return errNoLimits
}
