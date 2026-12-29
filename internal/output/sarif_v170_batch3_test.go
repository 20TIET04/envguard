package output

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func TestEncodeSARIFURIWindowsAndCrossPlatformPaths(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		want       string
		wantScheme string
	}{
		{
			name: "relative posix path unchanged",
			in:   "config/my secrets.env",
			want: "config/my%20secrets.env",
		},
		{
			name: "relative windows backslash path normalized to forward slashes",
			in:   `config\sub dir\my secrets.env`,
			want: "config/sub%20dir/my%20secrets.env",
		},
		{
			name:       "absolute windows drive path with backslashes encoded as file URI without C%3A",
			in:         `C:\Users\dev\my app\secret.env`,
			want:       "file:///C:/Users/dev/my%20app/secret.env",
			wantScheme: "file",
		},
		{
			name:       "absolute windows drive path with forward slashes encoded as file URI",
			in:         "d:/work/repo/prod.env",
			want:       "file:///d:/work/repo/prod.env",
			wantScheme: "file",
		},
		{
			name:       "windows UNC path encoded as file URI",
			in:         `\\fileserver\shared repo\my config\.env`,
			want:       "file://fileserver/shared%20repo/my%20config/.env",
			wantScheme: "file",
		},
		{
			name:       "windows drive path with bidi control char remains sanitized",
			in:         "C:\\repo\\evil\u202e.env",
			want:       "file:///C:/repo/evil%5Cu202e.env",
			wantScheme: "file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := encodeSARIFURI(tc.in)
			if got != tc.want {
				t.Fatalf("encodeSARIFURI(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if strings.Contains(got, "%3A") || strings.Contains(got, "%3a") {
				t.Fatalf("encodeSARIFURI(%q) unexpectedly percent-encoded drive colon: %q", tc.in, got)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatalf("encodeSARIFURI(%q) = %q is not a valid URI: %v", tc.in, got, err)
			}
			if parsed.Scheme != tc.wantScheme {
				t.Fatalf("url.Parse(%q).Scheme = %q, want %q", got, parsed.Scheme, tc.wantScheme)
			}
		})
	}
}

func TestWriteSARIFWindowsPathPreservesFingerprint(t *testing.T) {
	f := scanner.Finding{
		File:        `C:\Users\dev\my app\.env`,
		Line:        3,
		RuleID:      "AWS-ACCESS-KEY",
		Description: "AWS Access Key ID detected",
		Match:       "AKIA****CDEF",
		Severity:    scanner.SeverityCritical,
	}
	wantFP := scanner.FindingFingerprint(f)

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, []scanner.Finding{f}, "1.6.7"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	res := log.Runs[0].Results[0]
	if gotURI := res.Locations[0].PhysicalLocation.ArtifactLocation.URI; gotURI != "file:///C:/Users/dev/my%20app/.env" {
		t.Fatalf("SARIF URI = %q, want %q", gotURI, "file:///C:/Users/dev/my%20app/.env")
	}
	if gotFP := res.PartialFingerprints["primaryLocationLineHash"]; gotFP != wantFP {
		t.Fatalf("SARIF partialFingerprint = %q, want %q", gotFP, wantFP)
	}
}
