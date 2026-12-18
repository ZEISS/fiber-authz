package policies_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/zeiss/fiber-authz/v3/policies"
	testutil "github.com/zeiss/fiber-authz/v3/testutils"
)

func TestCreatePolicy(t *testing.T) {
	db := testutil.NewTestPostgresDB(t, &policies.Policy{})

	tests := []struct {
		name     string
		policy   *policies.Policy
		expected *policies.Policy
	}{
		{
			name: "create policy",
			policy: &policies.Policy{
				Effect: policies.EffectAllow,
				Principal: policies.URN{
					Namespace:  "urn",
					NID:        "oidc",
					NSS:        "github",
					RComponent: "repo",
					QComponent: "octo-org",
					PComponent: "octo-cat:environment:development",
				},
				Description: "test",
			},
			expected: &policies.Policy{
				Effect: policies.EffectAllow,
				Principal: policies.URN{
					Namespace:  "urn",
					NID:        "oidc",
					NSS:        "github",
					RComponent: "repo",
					QComponent: "octo-org",
					PComponent: "octo-cat:environment:development",
				},
				Description: "test",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			err := db.WithContext(ctx).Create(tt.policy).Error
			require.NoError(t, err)
			require.NotZero(t, tt.policy.ID)
		})
	}
}

func TestNewPolicy(t *testing.T) {
	tests := []struct {
		name      string
		action    string
		effect    string
		principal policies.URN
		resource  policies.URN
		expected  *policies.Policy
	}{
		{
			name:      "new policy",
			effect:    "allow",
			principal: policies.URN{Namespace: "urn", NID: "oidc", NSS: "iss", RComponent: "idp.example.com", QComponent: "user", PComponent: "indy@jones.com"},
			action:    "read",
			resource:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=Main"},
			expected: &policies.Policy{
				Effect:    "allow",
				Principal: policies.URN{Namespace: "urn", NID: "oidc", NSS: "iss", RComponent: "idp.example.com", QComponent: "user", PComponent: "indy@jones.com"},
				Action:    "read",
				Resource:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=Main"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := policies.NewPolicy(tt.principal, tt.resource, tt.action, tt.effect)
			require.Equal(t, tt.expected.Action, policy.Action)
			require.Equal(t, tt.expected.Effect, policy.Effect)
			require.Equal(t, tt.expected.Principal, policy.Principal)
			require.Equal(t, tt.expected.Resource, policy.Resource)
		})
	}
}
