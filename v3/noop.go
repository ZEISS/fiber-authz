package authz

import "context"

// Noop is an authz checker that does nothing.
type Noop struct{}

// NewNoop returns a new Noop authz checker.
func NewNoop() *Noop {
	return &Noop{}
}

// Allowed returns true if the principal is allowed to perform the action on the object.
func (n *Noop) Allowed(_ context.Context, _, _, _ string) (bool, error) {
	return false, nil
}
