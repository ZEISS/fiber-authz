// Package policies provides the policy management API.
//
// Policies are a simple mechanism to define access control rules.
//
// These policies are just using text-based rules.
// There is no context or attributes involved.
//
// Policies have a principal, action, and a resource.
// Principals and resources are expressed as URNs.
// URNs are inspired by ARNs and RFC 8141 URN.
// But they differ to have stable orders of segments.
package policies
