package testutil

import (
	"context"
)

// FakeChecker is a fake checker that always returns the same result.
type FakeChecker struct {
	allowd bool
}

// NewFakeChecker returns a new FakeChecker.
func NewFakeChecker(allowd bool) *FakeChecker {
	return &FakeChecker{allowd: allowd}
}

// Allowed returns true if the principal is allowed to perform the action on the object.
func (f *FakeChecker) Allowed(_ context.Context, _, _, _ string) (bool, error) {
	return f.allowd, nil
}
