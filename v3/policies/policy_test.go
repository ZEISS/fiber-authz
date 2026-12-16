package policies_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zeiss/fiber-authz/v3/policies"
	testutil "github.com/zeiss/fiber-authz/v3/testutils"
)

func TestCreatePolicy(t *testing.T) {
	db := testutil.NewTestPostgresDB(t, &policies.Policy{})

	tests := []struct {
		name     string
		policy   policies.Policy
		expected policies.Policy
	}{
		{
			name: "create policy",
			policy: policies.Policy{
				Description: "test",
			},
			expected: policies.Policy{
				Description: "test",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := db.Create(&tt.policy).Error
			require.NoError(t, err)
			require.NotZero(t, tt.policy.ID)
			require.Equal(t, tt.expected.Description, tt.policy.Description)
		})
	}
}

func TestNewPolicy(t *testing.T) {
	tests := []struct {
		name      string
		action    string
		effect    string
		principal string
		resource  string
		expected  *policies.Policy
	}{
		{
			name:      "new policy",
			effect:    "allow",
			principal: "user",
			action:    "read",
			resource:  "book",
			expected: &policies.Policy{
				Effect:    "allow",
				Principal: "user",
				Action:    "read",
				Resource:  "book",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := policies.NewPolicy(tt.effect, tt.principal, tt.action, tt.resource)
			require.Equal(t, tt.expected.Description, policy.Description)
		})
	}
}
