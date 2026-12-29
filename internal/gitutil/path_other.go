//go:build !windows

package gitutil

func canonicalizeShortPath(p string) string {
	return p
}
