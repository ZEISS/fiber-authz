package policies

import (
	"context"

	authz "github.com/zeiss/fiber-authz/v3"
	"gorm.io/gorm"
)

// RunMigrations is a function that runs the migrations for the authz package.
func RunMigrations(db *gorm.DB) error {
	return db.AutoMigrate(&Policy{})
}

var _ authz.Checker = (*Checker)(nil)

// Checker is a GORM-based policy checker.
type Checker struct {
	db *gorm.DB
}

// NewChecker creates a new GORM-based policy checker.
func NewChecker(db *gorm.DB) *Checker {
	return &Checker{db: db}
}

// Allowed is the implementation of the policy checker interface.
func (c *Checker) Allowed(ctx context.Context, principal, resource, action string) (bool, error) {
	allowed, err := gorm.G[Policy](c.db).
		Select("id").
		Where(
			"? LIKE principal_pattern AND ? LIKE action_pattern AND ? LIKE resource_pattern",
			principal, action, resource,
		).
		Limit(1).
		Find(ctx)
	if err != nil {
		return false, err
	}

	return len(allowed) > 0, nil
}
