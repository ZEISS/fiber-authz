package policies

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strings"

	b64 "encoding/base64"

	"github.com/go-playground/validator/v10"
	"github.com/zeiss/pkg/slices"
	"github.com/zeiss/pkg/utilx"
)

const (
	// DefaultSeparator is the default separator used to join the URN segments.
	DefaultSeparator = ":"
	// DefaultNamespace is the default namespace used for URNs.
	DefaultNamespace = "urn"
)

// ErrorInvalid is returned when parsing an URN with an invalid format.
var ErrorInvalid = errors.New("urn: invalid format")

// use a single instance of Validate, it caches struct info.
var validate = validator.New()

const (
	// Wildcard is the wildcard character used in URN segments.
	Wildcard = "*"
	// Empty is the empty string used in URN segments.
	Empty = ""
)

var (
	_ driver.Valuer = (*URN)(nil)
	_ sql.Scanner   = (*URN)(nil)
)

// URN is a uniform resource name inspired by ARN and RFC 8141.
// The format differs from a RFC 8141 URN. This difference is introduced
// because the order of the components should be stable. While RFC 8141
// allows for any order, this implementation uses a fixed order sperated by
// colons (:) to ensure consistency.
type URN struct {
	// Namespace is the URN namespace.
	Namespace string `json:"namespace" validate:"required"` // e.g. "urn"
	// NID is the URN node identifier.
	NID string `json:"nid" validate:"alphanum,max=256"` // e.g., "oidc"
	// NSS is the URN node-specific string.
	NSS string `json:"nss" validate:"max=256"` // e.g., "github"
	// RComponent is the URN resource component.
	RComponent string `json:"rcomponent" validate:"max=256"` // e.g., "repo"
	// QComponent is the URN query component.
	QComponent string `json:"qcomponent" validate:"max=256"` // e.g., "octo-org"
	// PComponent is the URN fragment component.
	// The path component is used to identify the resource.
	PComponent string `json:"pcomponent" validate:"max=256"` // e.g., "octo-repo:environment:prod"
}

// String returns the string representation of the URN.
func (u *URN) String() string {
	if u.Namespace == "" {
		u.Namespace = DefaultNamespace
	}

	p := u.QComponent

	if u.PComponent != "" {
		p = fmt.Sprintf("%s/%s", p, strings.ToLower(u.PComponent))
	}

	parts := []string{
		strings.ToLower(u.Namespace),
		strings.ToLower(u.NID),
		strings.ToLower(u.NSS),
		strings.ToLower(u.RComponent),
		p,
	}

	return strings.Join(parts, DefaultSeparator)
}

// Value returns the string representation of the URN.
func (u URN) Value() (driver.Value, error) {
	return u.String(), nil
}

// Scan parses the URN from the given value.
func (u *URN) Scan(value any) error {
	if utilx.IsNil(value) {
		return errors.New("urn: cannot scan nil value")
	}

	v, ok := value.(string)
	if !ok {
		return errors.New("urn: cannot scan non-string value")
	}

	urn, err := Parse(v)
	if err != nil {
		return err
	}

	*u = *urn

	return nil
}

// Match reports whether u matches the pattern component by component.
// An omitted pattern path leaves the path unrestricted, so Parse("*") matches every URN.
func (u *URN) Match(urn *URN) bool {
	if u == nil || urn == nil {
		return false
	}

	return matchURNComponent(strings.ToLower(u.Namespace), strings.ToLower(urn.Namespace)) &&
		matchURNComponent(strings.ToLower(u.NID), strings.ToLower(urn.NID)) &&
		matchURNComponent(u.NSS, urn.NSS) &&
		matchURNComponent(u.RComponent, urn.RComponent) &&
		matchURNComponent(u.QComponent, urn.QComponent) &&
		(urn.PComponent == Empty || matchURNComponent(u.PComponent, urn.PComponent))
}

// matchURNComponent matches a literal component or a pattern containing '*' or '?'.
func matchURNComponent(value, pattern string) bool {
	if pattern == Wildcard || value == pattern {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return false
	}

	v, p := []rune(value), []rune(pattern)
	vi, pi := 0, 0
	star, retry := -1, 0

	for vi < len(v) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, retry = pi, vi
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == v[vi]):
			vi++
			pi++
		case star >= 0:
			retry++
			vi = retry
			pi = star + 1
		default:
			return false
		}
	}

	for pi < len(p) && p[pi] == '*' {
		pi++
	}

	return pi == len(p)
}

// ExactMatch returns true if the ZRN matches the given pattern exactly.
func (u *URN) ExactMatch(urn *URN) bool {
	return u.Namespace == urn.Namespace &&
		u.NID == urn.NID &&
		u.NSS == urn.NSS &&
		u.RComponent == urn.RComponent &&
		u.QComponent == urn.QComponent &&
		u.PComponent == urn.PComponent
}

// ToSqlLike returns the SQL representation of the URN,
// with wildcards replaced by SQL LIKE patterns.
func (u *URN) ToSqlLike() string {
	return strings.ReplaceAll(u.String(), "*", "%")
}

// Encode encodes the ZRN in base64.
func (u *URN) Base64() string {
	return b64.StdEncoding.EncodeToString(u.Byte())
}

// Decode decodes the ZRN from base 64.
func ParseBase64(s string) (*URN, error) {
	decoded, err := b64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}

	return Parse(string(decoded))
}

// Byte returns the byte representation of the ZRN.
func (u *URN) Byte() []byte {
	return []byte(u.String())
}

// New returns a new URN.
func New(namespace, nid, nss, rcomponent, qcomponent, pcomponent string) (*URN, error) {
	zrn := &URN{
		Namespace:  namespace,
		NID:        nid,
		NSS:        nss,
		RComponent: rcomponent,
		QComponent: qcomponent,
		PComponent: pcomponent,
	}

	validate = validator.New()

	if err := validate.Struct(zrn); err != nil {
		return nil, err
	}

	return zrn, nil
}

// Must returns a new ZRN. It panics if the ZRN is invalid.
func Must(namespace, nid, nss, rcomponent, qcomponent, PComponent string) *URN {
	urn, err := New(namespace, nid, nss, rcomponent, qcomponent, PComponent)
	if err != nil {
		panic(err)
	}

	return urn
}

// Parse returns a new URN from the given string.
func Parse(s string) (*URN, error) {
	s = strings.ToLower(s)
	s = strings.TrimSpace(s)

	if s == Wildcard {
		return &URN{
			Namespace:  Wildcard,
			NID:        Wildcard,
			NSS:        Wildcard,
			RComponent: Wildcard,
			QComponent: Wildcard,
		}, nil
	}

	segments := strings.SplitN(s, DefaultSeparator, 5)
	if len(segments) < 5 {
		return nil, ErrorInvalid
	}

	parts, segments := slices.Pop(segments...)
	pathSegments := strings.SplitN(parts, "/", 2)
	segments = append(segments, pathSegments...)

	mm := make([]string, 6)
	for i, segment := range segments {
		mm[i] = segment
		if segment == Wildcard || segment == Empty {
			mm[i] = Wildcard
		}
	}

	urn := &URN{
		Namespace:  mm[0],
		NID:        mm[1],
		NSS:        mm[2],
		RComponent: mm[3],
		QComponent: mm[4],
		PComponent: mm[5],
	}

	validate = validator.New()

	if err := validate.Struct(urn); err != nil {
		return nil, err
	}

	return urn, nil
}

// MustParse returns a new ZRN from the given string. It panics if the string is invalid.
func MustParse(s string) *URN {
	urn, err := Parse(s)
	if err != nil {
		panic(err)
	}

	return urn
}
