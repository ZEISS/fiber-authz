package policies_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/require"
	"github.com/zeiss/fiber-authz/v3/policies"
)

func TestURNString(t *testing.T) {
	tests := []struct {
		name string
		urn  policies.URN
		want string
	}{
		{name: "zero value", want: "::"},
		{
			name: "normalizes namespace and identifier only",
			urn:  policies.URN{Namespace: "URN", NID: "GIT", NSS: "Core-API:Main.go"},
			want: "urn:git:Core-API:Main.go",
		},
		{
			name: "resource component",
			urn:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=Main"},
			want: "urn:git:repo?+branch=Main",
		},
		{
			name: "query component",
			urn:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", QComponent: "format=Raw"},
			want: "urn:git:repo?=format=Raw",
		},
		{
			name: "fragment component",
			urn:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", FComponent: "L42"},
			want: "urn:git:repo#L42",
		},
		{
			name: "all components in order",
			urn:  policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=Main", QComponent: "format=Raw", FComponent: "L42"},
			want: "urn:git:repo?+branch=Main?=format=Raw#L42",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.urn.String())
		})
	}
}

func TestURNMatch(t *testing.T) {
	tests := []struct {
		name    string
		value   policies.URN
		pattern *policies.URN
		want    bool
	}{
		{name: "empty values", pattern: &policies.URN{}, want: true},
		{name: "exact match", value: policies.URN{NSS: "repo"}, pattern: &policies.URN{NSS: "repo"}, want: true},
		{name: "case insensitive namespace and identifier", value: policies.URN{Namespace: "URN", NID: "GIT"}, pattern: &policies.URN{Namespace: "urn", NID: "git"}, want: true},
		{name: "star matches empty", pattern: &policies.URN{NSS: "*"}, want: true},
		{name: "star matches multiple characters", value: policies.URN{NSS: "repo/main.go"}, pattern: &policies.URN{NSS: "repo/*"}, want: true},
		{name: "star backtracks", value: policies.URN{NSS: "ababc"}, pattern: &policies.URN{NSS: "*abc"}, want: true},
		{name: "multiple stars", value: policies.URN{NSS: "repo/main.go"}, pattern: &policies.URN{NSS: "**repo**/*.go**"}, want: true},
		{name: "question mark matches one rune", value: policies.URN{NSS: "文件"}, pattern: &policies.URN{NSS: "文?"}, want: true},
		{name: "question mark requires a rune", value: policies.URN{NSS: "a"}, pattern: &policies.URN{NSS: "a?"}},
		{name: "question mark cannot match two runes", value: policies.URN{NSS: "abc"}, pattern: &policies.URN{NSS: "a?"}},
		{name: "star suffix mismatch", value: policies.URN{NSS: "repo/main.go"}, pattern: &policies.URN{NSS: "*.txt"}},
		{name: "pattern must consume entire value", value: policies.URN{NSS: "repo"}, pattern: &policies.URN{NSS: "rep"}},
		{name: "wildcards belong to pattern", value: policies.URN{NSS: "*"}, pattern: &policies.URN{NSS: "repo"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.value.Match(tt.pattern))
		})
	}

	fields := []struct {
		name string
		set  func(*policies.URN, string)
	}{
		{"namespace", func(u *policies.URN, s string) { u.Namespace = s }},
		{"identifier", func(u *policies.URN, s string) { u.NID = s }},
		{"specific string", func(u *policies.URN, s string) { u.NSS = s }},
		{"resource", func(u *policies.URN, s string) { u.RComponent = s }},
		{"query", func(u *policies.URN, s string) { u.QComponent = s }},
		{"fragment", func(u *policies.URN, s string) { u.FComponent = s }},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			var value, pattern policies.URN
			field.set(&value, "value")
			field.set(&pattern, "other")
			require.False(t, value.Match(&pattern))
			field.set(&pattern, "v*?")
			require.True(t, value.Match(&pattern))
		})
	}

	for _, field := range fields[2:] {
		t.Run(field.name+" is case sensitive", func(t *testing.T) {
			var value, pattern policies.URN
			field.set(&value, "Value")
			field.set(&pattern, "value")
			require.False(t, value.Match(&pattern))
		})
	}
}

func TestURNExactMatch(t *testing.T) {
	value := policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=main", QComponent: "format=raw", FComponent: "L42"}
	require.True(t, value.ExactMatch(&value))

	tests := []struct {
		name   string
		change func(*policies.URN)
	}{
		{"namespace is case sensitive", func(u *policies.URN) { u.Namespace = "URN" }},
		{"identifier is case sensitive", func(u *policies.URN) { u.NID = "GIT" }},
		{"specific string", func(u *policies.URN) { u.NSS = "other" }},
		{"resource", func(u *policies.URN) { u.RComponent = "branch=other" }},
		{"query", func(u *policies.URN) { u.QComponent = "format=other" }},
		{"fragment", func(u *policies.URN) { u.FComponent = "L43" }},
		{"wildcards are literal", func(u *policies.URN) { u.NSS = "*" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			other := value
			tt.change(&other)
			require.False(t, value.ExactMatch(&other))
		})
	}
}

func TestURNByte(t *testing.T) {
	u := policies.URN{Namespace: "URN", NID: "GIT", NSS: "文件", RComponent: "branch=Main", QComponent: "format=raw", FComponent: "L42"}
	require.Equal(t, []byte("urn:git:文件?+branch=Main?=format=raw#L42"), u.Byte())
}

func TestURNBase64(t *testing.T) {
	u := policies.URN{Namespace: "URN", NID: "GIT", NSS: "repo"}
	require.Equal(t, "dXJuOmdpdDpyZXBv", u.Base64())
}

func TestURNNew(t *testing.T) {
	valid := policies.URN{Namespace: "URN", NID: "Git123", NSS: "Repo", RComponent: "branch=Main", QComponent: "format=Raw", FComponent: "L42"}
	tests := []struct {
		name    string
		value   policies.URN
		invalid bool
	}{
		{name: "preserves all fields", value: valid},
		{name: "optional components", value: policies.URN{Namespace: "urn", NID: "git"}},
		{name: "maximum lengths", value: policies.URN{Namespace: "urn", NID: strings.Repeat("a", 256), NSS: strings.Repeat("b", 256), RComponent: strings.Repeat("c", 256), QComponent: strings.Repeat("d", 256), FComponent: strings.Repeat("e", 256)}},
		{name: "namespace required", value: policies.URN{NID: "git"}, invalid: true},
		{name: "identifier required by alphanum", value: policies.URN{Namespace: "urn"}, invalid: true},
		{name: "identifier must be alphanumeric", value: policies.URN{Namespace: "urn", NID: "not-valid"}, invalid: true},
	}
	for _, field := range []string{"identifier", "specific string", "resource", "query", "fragment"} {
		value := valid
		long := strings.Repeat("a", 257)
		switch field {
		case "identifier":
			value.NID = long
		case "specific string":
			value.NSS = long
		case "resource":
			value.RComponent = long
		case "query":
			value.QComponent = long
		case "fragment":
			value.FComponent = long
		}
		tests = append(tests, struct {
			name    string
			value   policies.URN
			invalid bool
		}{name: field + " too long", value: value, invalid: true})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := tt.value
			got, err := policies.New(u.Namespace, u.NID, u.NSS, u.RComponent, u.QComponent, u.FComponent)
			if tt.invalid {
				var validationErrors validator.ValidationErrors
				require.ErrorAs(t, err, &validationErrors)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, &u, got)
		})
	}
}

func TestURNMust(t *testing.T) {
	var got *policies.URN
	require.NotPanics(t, func() {
		got = policies.Must("urn", "git", "repo", "branch=main", "format=raw", "L42")
	})
	require.Equal(t, &policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=main", QComponent: "format=raw", FComponent: "L42"}, got)
	require.Panics(t, func() { policies.Must("", "git", "repo", "", "", "") })
}

func TestURNParse(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  policies.URN
	}{
		{"six segments", "urn:git:repo:branch=main:format=raw:l42", policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=main", QComponent: "format=raw", FComponent: "l42"}},
		{"normalizes case and whitespace", " \tURN:GIT:Repo:Branch=Main:Format=Raw:L42\n", policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "branch=main", QComponent: "format=raw", FComponent: "l42"}},
		{"global wildcard", " * ", policies.URN{Namespace: "*", NID: "*", NSS: "*", RComponent: "*", QComponent: "*", FComponent: "*"}},
		{"empty segments become wildcards", ":git::::", policies.URN{Namespace: "*", NID: "git", NSS: "*", RComponent: "*", QComponent: "*", FComponent: "*"}},
		{"explicit component wildcards", "urn:git:*:*:*:*", policies.URN{Namespace: "urn", NID: "git", NSS: "*", RComponent: "*", QComponent: "*", FComponent: "*"}},
		{"extra colons remain in fragment", "urn:git:repo:r:q:f:extra", policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "r", QComponent: "q", FComponent: "f:extra"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := policies.Parse(tt.input)
			require.NoError(t, err)
			require.Equal(t, &tt.want, got)
		})
	}

	for _, input := range []string{"", " \t\n", "urn", "urn:git:repo", "urn:git:repo:branch"} {
		t.Run("invalid format "+input, func(t *testing.T) {
			got, err := policies.Parse(input)
			require.ErrorIs(t, err, policies.ErrorInvalid)
			require.Nil(t, got)
		})
	}

	for _, input := range []string{"urn:not-valid:repo:r:q:f", "urn:*:repo:r:q:f", "urn:git:" + strings.Repeat("a", 257) + ":r:q:f"} {
		t.Run("validation error "+input, func(t *testing.T) {
			got, err := policies.Parse(input)
			var validationErrors validator.ValidationErrors
			require.ErrorAs(t, err, &validationErrors)
			require.Nil(t, got)
		})
	}
}

func TestURNMustParse(t *testing.T) {
	var got *policies.URN
	require.NotPanics(t, func() { got = policies.MustParse("urn:git:repo:r:q:f") })
	require.Equal(t, &policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "r", QComponent: "q", FComponent: "f"}, got)
	require.PanicsWithValue(t, policies.ErrorInvalid, func() { policies.MustParse("invalid") })
	require.Panics(t, func() { policies.MustParse("urn:not-valid:repo:r:q:f") })
}

func TestURNParseBase64(t *testing.T) {
	t.Run("valid encoded URN", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte("urn:git:repo:r:q:f"))
		got, err := policies.ParseBase64(encoded)
		require.NoError(t, err)
		require.Equal(t, &policies.URN{Namespace: "urn", NID: "git", NSS: "repo", RComponent: "r", QComponent: "q", FComponent: "f"}, got)
	})

	t.Run("wildcard round trip", func(t *testing.T) {
		u := policies.URN{Namespace: "*", NID: "git", NSS: "*", RComponent: "*", QComponent: "*", FComponent: "*"}
		encoded := base64.StdEncoding.EncodeToString([]byte("*"))
		got, err := policies.ParseBase64(encoded)
		require.NoError(t, err)
		require.True(t, u.Match(got))
		require.Equal(t, &policies.URN{Namespace: "*", NID: "*", NSS: "*", RComponent: "*", QComponent: "*", FComponent: "*"}, got)
	})

	t.Run("invalid base64", func(t *testing.T) {
		got, err := policies.ParseBase64("%%%")
		var decodeError base64.CorruptInputError
		require.ErrorAs(t, err, &decodeError)
		require.Nil(t, got)
	})

	for _, input := range []string{"", "invalid"} {
		t.Run("invalid decoded URN "+input, func(t *testing.T) {
			got, err := policies.ParseBase64(base64.StdEncoding.EncodeToString([]byte(input)))
			require.ErrorIs(t, err, policies.ErrorInvalid)
			require.Nil(t, got)
		})
	}

	t.Run("invalid decoded fields", func(t *testing.T) {
		got, err := policies.ParseBase64(base64.StdEncoding.EncodeToString([]byte("urn:not-valid:repo:r:q:f")))
		var validationErrors validator.ValidationErrors
		require.ErrorAs(t, err, &validationErrors)
		require.Nil(t, got)
	})
}
