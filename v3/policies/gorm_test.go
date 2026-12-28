package policies_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/zeiss/fiber-authz/v3/policies"
	testutil "github.com/zeiss/fiber-authz/v3/testutils"
)

func TestCheckerAllowed(t *testing.T) {
	db := testutil.NewTestPostgresDB(t, &policies.Policy{})

	const (
		principal = "urn:oidc:github:repo:octo-org/octo-repo:environment:prod"
		resource  = "urn:board:document:folder:acme/report"
		action    = "read"
	)

	t.Run("no policies denies access", func(t *testing.T) {
		allowed, err := policies.NewChecker(db).Allowed(t.Context(), principal, resource, action)
		require.NoError(t, err)
		require.False(t, allowed)
	})

	type request struct {
		name      string
		principal string
		resource  string
		action    string
		allowed   bool
	}

	exactRequests := []request{
		{name: "identical URNs allow access", allowed: true},
		{name: "different action denies access", action: "write"},
		{name: "principal wildcard in request does not broaden policy", principal: "*"},
		{name: "resource wildcard in request does not broaden policy", resource: "*"},
	}

	components := []struct {
		name   string
		change func(*policies.URN)
	}{
		{"namespace", func(u *policies.URN) { u.Namespace = "other" }},
		{"identifier", func(u *policies.URN) { u.NID = "other" }},
		{"specific string", func(u *policies.URN) { u.NSS = "other" }},
		{"resource component", func(u *policies.URN) { u.RComponent = "other" }},
		{"query component", func(u *policies.URN) { u.QComponent = "other" }},
		{"path component", func(u *policies.URN) { u.PComponent = "other" }},
	}
	for _, component := range components {
		p := policies.MustParse(principal)
		component.change(p)
		exactRequests = append(exactRequests, request{
			name:      "different principal " + component.name + " denies access",
			principal: p.String(),
		})

		r := policies.MustParse(resource)
		component.change(r)
		exactRequests = append(exactRequests, request{
			name:     "different resource " + component.name + " denies access",
			resource: r.String(),
		})
	}

	tests := []struct {
		name      string
		principal string
		resource  string
		requests  []request
	}{
		{
			name:      "fixed URNs",
			principal: principal,
			resource:  resource,
			requests:  exactRequests,
		},
		{
			name:      "principal component wildcard",
			principal: "urn:oidc:github:repo:*/octo-repo:environment:prod",
			resource:  resource,
			requests: []request{
				{name: "matching principal allows access", allowed: true},
				{name: "another organization allows access", principal: "urn:oidc:github:repo:other-org/octo-repo:environment:prod", allowed: true},
				{name: "different repository denies access", principal: "urn:oidc:github:repo:octo-org/other-repo:environment:prod"},
				{name: "different provider denies access", principal: "urn:oidc:gitlab:repo:octo-org/octo-repo:environment:prod"},
				{name: "different resource denies access", resource: "urn:board:document:folder:acme/secret"},
				{name: "different action denies access", action: "write"},
			},
		},
		{
			name:      "principal path wildcard",
			principal: "urn:oidc:github:repo:octo-org/octo-repo:environment:*",
			resource:  resource,
			requests: []request{
				{name: "production allows access", allowed: true},
				{name: "development allows access", principal: "urn:oidc:github:repo:octo-org/octo-repo:environment:development", allowed: true},
				{name: "different repository denies access", principal: "urn:oidc:github:repo:octo-org/other-repo:environment:prod"},
				{name: "different organization denies access", principal: "urn:oidc:github:repo:other-org/octo-repo:environment:prod"},
			},
		},
		{
			name:      "resource component wildcard",
			principal: principal,
			resource:  "urn:board:document:*:acme/report",
			requests: []request{
				{name: "matching resource allows access", allowed: true},
				{name: "another resource component allows access", resource: "urn:board:document:archive:acme/report", allowed: true},
				{name: "different tenant denies access", resource: "urn:board:document:folder:other/report"},
				{name: "different document denies access", resource: "urn:board:document:folder:acme/secret"},
				{name: "different principal denies access", principal: "urn:oidc:github:repo:other-org/octo-repo:environment:prod"},
				{name: "different action denies access", action: "write"},
			},
		},
		{
			name:      "resource path wildcard",
			principal: principal,
			resource:  "urn:board:document:folder:acme/*",
			requests: []request{
				{name: "matching document allows access", allowed: true},
				{name: "another document allows access", resource: "urn:board:document:folder:acme/summary", allowed: true},
				{name: "nested path allows access", resource: "urn:board:document:folder:acme/reports/annual", allowed: true},
				{name: "different tenant denies access", resource: "urn:board:document:folder:other/report"},
				{name: "tenant with matching prefix denies access", resource: "urn:board:document:folder:acme-other/report"},
				{name: "different resource type denies access", resource: "urn:board:image:folder:acme/report"},
			},
		},
		{
			name:      "embedded resource wildcard",
			principal: principal,
			resource:  "urn:board:document:folder:acme/report-*-published",
			requests: []request{
				{name: "matching prefix and suffix allow access", resource: "urn:board:document:folder:acme/report-annual-published", allowed: true},
				{name: "wildcard matches an empty string", resource: "urn:board:document:folder:acme/report--published", allowed: true},
				{name: "different prefix denies access", resource: "urn:board:document:folder:acme/summary-annual-published"},
				{name: "different suffix denies access", resource: "urn:board:document:folder:acme/report-annual-draft"},
			},
		},
		{
			name:      "global principal wildcard",
			principal: policies.Wildcard,
			resource:  resource,
			requests: []request{
				{name: "original principal allows access", allowed: true},
				{name: "unrelated principal allows access", principal: "urn:oidc:google:user:example/alice", allowed: true},
				{name: "different resource denies access", resource: "urn:board:document:folder:acme/secret"},
				{name: "different action denies access", action: "write"},
			},
		},
		{
			name:      "global resource wildcard",
			principal: principal,
			resource:  policies.Wildcard,
			requests: []request{
				{name: "original resource allows access", allowed: true},
				{name: "unrelated resource allows access", resource: "urn:storage:bucket:object:other/data", allowed: true},
				{name: "different principal denies access", principal: "urn:oidc:google:user:example/alice"},
				{name: "different action denies access", action: "write"},
			},
		},
		{
			name:      "principal and resource wildcards",
			principal: "urn:oidc:github:repo:octo-org/*",
			resource:  "urn:board:document:folder:acme/*",
			requests: []request{
				{name: "matching principal and resource allow access", allowed: true},
				{
					name:      "another matching principal and resource allow access",
					principal: "urn:oidc:github:repo:octo-org/other-repo:environment:development",
					resource:  "urn:board:document:folder:acme/summary",
					allowed:   true,
				},
				{name: "principal outside scope denies access", principal: "urn:oidc:github:repo:other-org/octo-repo:environment:prod"},
				{name: "resource outside scope denies access", resource: "urn:board:document:folder:other/report"},
				{name: "different action denies access", action: "write"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := db.Begin()
			require.NoError(t, tx.Error)
			t.Cleanup(func() { require.NoError(t, tx.Rollback().Error) })

			policy := policies.NewPolicy(
				*policies.MustParse(tt.principal),
				*policies.MustParse(tt.resource),
				action,
				policies.EffectAllow,
			)
			policy.TenantID = uuid.New()
			require.NoError(t, tx.WithContext(t.Context()).Create(policy).Error)

			checker := policies.NewChecker(tx)
			for _, req := range tt.requests {
				t.Run(req.name, func(t *testing.T) {
					p, r, a := req.principal, req.resource, req.action
					if p == "" {
						p = principal
					}
					if r == "" {
						r = resource
					}
					if a == "" {
						a = action
					}

					allowed, err := checker.Allowed(t.Context(), p, r, a)
					require.NoError(t, err)
					require.Equal(t, req.allowed, allowed)
				})
			}
		})
	}

	t.Run("canceled context returns an error and denies access", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		allowed, err := policies.NewChecker(db).Allowed(ctx, principal, resource, action)
		require.ErrorIs(t, err, context.Canceled)
		require.False(t, allowed)
	})
}
