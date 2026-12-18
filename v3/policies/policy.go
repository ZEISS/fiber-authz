package policies

import (
	"time"

	"github.com/google/uuid"
	"gorm.io/datatypes"
)

const (
	// EffectAllow allows the action to be performed.
	EffectAllow = "ALLOW"
	// EffectDeny denies the action to be performed.
	EffectDeny = "DENY"
)

// Policy represents a single URN-based permission rule
type Policy struct {
	// ID is the unique identifier of the policy.
	ID uuid.UUID `gorm:"primaryKey;type:uuid;default:gen_random_uuid()"`
	// TenantID is the ID of the tenant this policy belongs to.
	TenantID uuid.UUID `gorm:"index;not null" validate:"required,uuid"`
	// Description is a human-readable description of the policy.
	Description string `gorm:"type:text"`
	// Effect is the policy effect, either "ALLOW" or "DENY".
	Effect string `gorm:"type:varchar(10);not null"` // "ALLOW" or "DENY"
	// Human-readable URNs with '*' wildcards
	// e.g., Principal: "urn:github:repo:acme-corp:*"
	// e.g., Action:    "urn:board:action:board:*"
	// e.g., Resource:  "urn:board:document:folder-a/*"
	Principal URN `gorm:"type:varchar(255);not null;index" validate:"required,urn_"`
	// Action is the action URN this policy applies to.
	Action string `gorm:"type:varchar(255);not null;index" validate:"required,urn_"`
	// Resource is the resource URN this policy applies to.
	Resource URN `gorm:"type:varchar(255);not null;index" validate:"required,urn_"`

	// SQL-ready patterns (e.g., '*' converted to '%') for fast DB filtering
	PrincipalPattern string `gorm:"type:varchar(255);not null;index"`
	ActionPattern    string `gorm:"type:varchar(255);not null;index"`
	ResourcePattern  string `gorm:"type:varchar(255);not null;index"`

	// Optional ABAC conditions (e.g., {"ip_range": "10.0.0.0/8", "mfa_required": true})
	Conditions datatypes.JSON `gorm:"type:jsonb;default:'{}'"`

	// IsActive indicates whether the policy is active.
	IsActive bool `gorm:"default:true;index"`
	// CreatedAt is the time the policy was created.
	CreatedAt time.Time
	// UpdatedAt is the time the policy was last updated.
	UpdatedAt time.Time
	// DeletedAt is the time the policy was deleted.
	DeletedAt time.Time `gorm:"index"`
}

// NewPolicy creates a new policy with the given effect, principal, action, and resource.
func NewPolicy(principal URN, resource URN, action string, effect string) *Policy {
	return &Policy{
		Action:           action,
		ActionPattern:    action,
		Effect:           effect,
		Principal:        principal,
		PrincipalPattern: principal.ToSqlLike(),
		Resource:         resource,
		ResourcePattern:  resource.ToSqlLike(),
	}
}
