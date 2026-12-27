package scanner

import (
	"bytes"
	"testing"
)

func FuzzDockerComposeReader(f *testing.F) {
	seeds := [][]byte{
		[]byte("services:\n  web:\n    image: nginx\n    ports:\n      - \"80:80\"\n"),
		[]byte("x-row: &row\n  privileged: true\nservices:\n  app:\n    <<: *row\n"),
		[]byte("services:\n  a:\n    command: &loop [ *loop ]\n"),
		[]byte("version: '3.8'\nservices:\n  db:\n    environment:\n      POSTGRES_PASSWORD: admin\n"),
		[]byte("services:\n  app:\n    ports:\n      - \"${HOST_PORT:-8080}:${CONTAINER_PORT:-80}\"\n"),
		[]byte("services:\n  deep:\n    command: " + "[[[[[[[\"val\"]]]]]]]\n"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic or hang indefinitely
		_, _ = CheckDockerComposeReaderWithOptions(bytes.NewReader(data), "docker-compose.yml", ScanOptions{})
	})
}

func FuzzParseComposeShortPort(f *testing.F) {
	seeds := []string{
		"80:80",
		"0.0.0.0:8080:80",
		"127.0.0.1:8080:80/tcp",
		"${PORT:-8080}:80",
		"${BIND:-0.0.0.0:8080:80}",
		"${A:-${B:-${C:-8080}}}:80",
		"${A:-${A}${A}}",
		"[::]:8080:80",
		"[::1]:8080:80",
		"::0:8080:80",
		"invalid:::port",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, spec string) {
		// Must never panic or hang
		_, _, _ = parseComposeShortPort(spec)
	})
}
