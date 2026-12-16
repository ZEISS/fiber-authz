package policies

import (
	"errors"
	"fmt"
	"strings"

	b64 "encoding/base64"

	"github.com/go-playground/validator/v10"
	"github.com/zeiss/pkg/utilx"
)

const (
	// DefaultSeparator is the default separator used to join the URN segments.
	DefaultSeparator = ":"
	// DefaultNamespace is the default namespace used for URNs.
	DefaultNamespace = "urn"
)

// ErrorInvalid is returned when parsing an URN with an invalid format.
var ErrorInvalid = errors.New("zrn: invalid format")

// use a single instance of Validate, it caches struct info.
var validate = validator.New()

const (
	// Wildcard is the wildcard character used in URN segments.
	Wildcard = "*"
	// Empty is the empty string used in URN segments.
	Empty = ""
)

// URN is a uniform resource name (URN) as defined in RFC 8141.
type URN struct {
	// Namespace is the URN namespace.
	Namespace string `json:"namespace" validate:"required"` // e.g. "urn"
	// NID is the URN node identifier.
	NID string `json:"nid" validate:"alphanum,max=256"` // e.g., "git"
	// NSS is the URN node-specific string.
	NSS string `json:"nss" validate:"max=256"` // e.g., "core-api:cmd/server/main.go"
	// RComponent is the URN resource component.
	RComponent string `json:"rcomponent" validate:"max=256"` // ?+ (e.g., "branch=feature/login")
	// QComponent is the URN query component.
	QComponent string `json:"qcomponent" validate:"max=256"` // ?= (e.g., "format=raw")
	// FComponent is the URN fragment component.
	FComponent string `json:"fcomponent" validate:"max=256"` // #  (e.g., "L42")
}

// String returns the string representation of the URN.
func (u *URN) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "%s:%s:%s", strings.ToLower(u.Namespace), strings.ToLower(u.NID), u.NSS)

	if u.RComponent != "" {
		fmt.Fprintf(&b, "?+%s", u.RComponent)
	}

	if u.QComponent != "" {
		fmt.Fprintf(&b, "?=%s", u.QComponent)
	}

	if u.FComponent != "" {
		fmt.Fprintf(&b, "#%s", u.FComponent)
	}

	return b.String()
}

// Match returns true if the URN matches the given pattern
// of a URN for example with a wildcard namespace, "urn:*:core-api:cmd/server/main.go"
func (u *URN) Match(urn *URN) bool {
	if utilx.IsNil(urn) {
		return false
	}

	matches := func(value, pattern string) bool {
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

	return matches(strings.ToLower(u.Namespace), strings.ToLower(urn.Namespace)) &&
		matches(strings.ToLower(u.NID), strings.ToLower(urn.NID)) &&
		matches(u.NSS, urn.NSS) &&
		matches(u.RComponent, urn.RComponent) &&
		matches(u.QComponent, urn.QComponent) &&
		matches(u.FComponent, urn.FComponent)
}

// ExactMatch returns true if the ZRN matches the given pattern exactly.
func (u *URN) ExactMatch(urn *URN) bool {
	return u.Namespace == urn.Namespace &&
		u.NID == urn.NID &&
		u.NSS == urn.NSS &&
		u.RComponent == urn.RComponent &&
		u.QComponent == urn.QComponent &&
		u.FComponent == urn.FComponent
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
func New(namespace, nid, nss, rcomponent, qcomponent, fcomponent string) (*URN, error) {
	zrn := &URN{
		Namespace:  namespace,
		NID:        nid,
		NSS:        nss,
		RComponent: rcomponent,
		QComponent: qcomponent,
		FComponent: fcomponent,
	}

	validate = validator.New()

	if err := validate.Struct(zrn); err != nil {
		return nil, err
	}

	return zrn, nil
}

// Must returns a new ZRN. It panics if the ZRN is invalid.
func Must(namespace, nid, nss, rcomponent, qcomponent, fcomponent string) *URN {
	zrn, err := New(namespace, nid, nss, rcomponent, qcomponent, fcomponent)
	if err != nil {
		panic(err)
	}

	return zrn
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
			FComponent: Wildcard,
		}, nil
	}

	segments := strings.SplitN(s, DefaultSeparator, 6)
	if len(segments) < 5 {
		return nil, ErrorInvalid
	}

	mm := make([]string, len(segments))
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
		FComponent: mm[5],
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
