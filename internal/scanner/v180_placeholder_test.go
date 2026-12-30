package scanner

import "testing"

func TestPlaceholderMatchingBoundaries(t *testing.T) {
	exactCases := []struct {
		val  string
		want bool
	}{
		{"placeholder", true},
		{"  YOUR_API_KEY  ", true},
		{"replace-me", true},
		{"insert_here", true},
		{"xxxxxxxx", true},
		{"XXXXXXXXXX", true},
		{"xxxxxxx", false},
		{"changeme", false},
		{"CHANGEME", false},
		{"S3cur3_placeholder!9", false},
		{"S3cr3tplaceholder!9", false},
		{"your_api_key_real_987", false},
		{"abcxxxxxxxxdef", false},
	}
	for _, tc := range exactCases {
		if got := isExactPlaceholder(tc.val); got != tc.want {
			t.Errorf("isExactPlaceholder(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}

	likelyCases := []struct {
		val  string
		want bool
	}{
		{"your_api_key_placeholder_9876543210", true},
		{"your_password_here_placeholder", true},
		{"replace_me_with_your_token_1234567890abcd", true},
		{"my_placeholder_replace_me_1234567890", true},
		{"xxxxxxxx", true},
		{"  XXXXXXXXXX  ", true},
		{"changeme", false},
		{"my_changeme_secret", false},
		{"S3cr3tplaceholder!9", false},
		{"mychangeme999", false},
		{"abcxxxxxxxxdef", false},
		{"prefix_xxxxxxxx_A9fK2mP7qR4vW8zB3nL6", false},
	}
	for _, tc := range likelyCases {
		if got := isLikelyPlaceholder(tc.val); got != tc.want {
			t.Errorf("isLikelyPlaceholder(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}
}

func TestTemplateDatabaseURLPlaceholderBoundary(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"postgres://admin:placeholder@db.internal:5432/app", true},
		{"postgres://admin:your_password@db.internal:5432/app", true},
		{"postgres://admin:xxxxxxxx@db.internal:5432/app", true},
		{"postgres://admin:changeme@db.internal:5432/app", false},
		{"postgres://admin:S3cur3_placeholder!9@db.internal:5432/app", false},
		{"postgres://admin:S3cr3tplaceholder!9@db.internal:5432/app", false},
	}
	for _, tc := range cases {
		if got := isTemplateDatabaseURL(tc.url); got != tc.want {
			t.Errorf("isTemplateDatabaseURL(%q) = %v, want %v", tc.url, got, tc.want)
		}
	}
}

func TestHighEntropyDoesNotDropGluedMarkers(t *testing.T) {
	cases := []string{
		`API_SECRET = "x9K2mP7qplaceholderR4vW8zB3nL6"`,
		`API_SECRET = "x9K2mP7qchangemeR4vW8zB3nL6"`,
		`API_SECRET = "x9K2mP7qJ5tY1cF0hD_xxxxxxxx_R4vW8zB3nL6sA"`,
	}
	for _, line := range cases {
		if _, ok := DetectHighEntropySecret(line); !ok {
			t.Errorf("expected secret to be detected for %s", line)
		}
	}
}
