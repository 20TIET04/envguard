package gitutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV170Batch3MatchIncludeIfGitDirWindowsShortPathsAndBackslashes(t *testing.T) {
	// Simulates Windows GetLongPathNameW expanding 8.3 short component RUNNER~1 -> runneradmin.
	mockWinCanon := func(p string) string {
		s := strings.ReplaceAll(p, `\`, "/")
		s = strings.ReplaceAll(s, "RUNNER~1", "runneradmin")
		s = strings.ReplaceAll(s, "runner~1", "runneradmin")
		return s
	}

	longGitDir := `C:\Users\runneradmin\AppData\Local\Temp\TestRepo\repo\.git`
	shortGitDir := `C:\Users\RUNNER~1\AppData\Local\Temp\TestRepo\repo\.git`
	homeDir := `C:\Users\runneradmin`

	cases := []struct {
		name      string
		cond      string
		gitDir    string
		configDir string
		isWin     bool
		canon     func(string) string
		want      bool
	}{
		{
			name:   "Windows 8.3 short path in gitdir matches long git_dir",
			cond:   "gitdir:C:/Users/RUNNER~1/AppData/Local/Temp/TestRepo/repo/",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "Windows backslash pattern with short path matches long git_dir",
			cond:   `gitdir:C:\Users\RUNNER~1\AppData\Local\Temp\TestRepo\repo\`,
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "Windows lowercase drive letter in gitdir matches uppercase drive",
			cond:   "gitdir:c:/Users/RUNNER~1/AppData/Local/Temp/TestRepo/repo/",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "Windows gitdir/i matches case-insensitively with backslashes and short path",
			cond:   `gitdir/i:c:\users\runner~1\appdata\local\temp\testrepo\REPO\`,
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "Windows gitdir (case-sensitive) rejects mismatched directory case",
			cond:   "gitdir:C:/Users/RUNNER~1/AppData/Local/Temp/TESTREPO/repo/",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   false,
		},
		{
			name:   "Windows long pattern matches short git_dir",
			cond:   "gitdir:C:/Users/runneradmin/AppData/Local/Temp/TestRepo/repo/",
			gitDir: shortGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "Windows tilde pattern expands home dir",
			cond:   "gitdir:~/AppData/Local/Temp/TestRepo/repo/",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:      "relative ./ pattern expands config dir",
			cond:      "gitdir:./",
			gitDir:    longGitDir,
			configDir: `C:\Users\RUNNER~1\AppData\Local\Temp\TestRepo\repo\.git`,
			isWin:     true,
			canon:     mockWinCanon,
			want:      true,
		},
		{
			name:   "unrooted pattern prepends **/ and matches nested repo",
			cond:   "gitdir:TestRepo/repo/",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   true,
		},
		{
			name:   "sibling directory with shared prefix does not match",
			cond:   "gitdir:C:/Users/RUNNER~1/AppData/Local/Temp/TestRepo/repo/",
			gitDir: `C:\Users\runneradmin\AppData\Local\Temp\TestRepo\repo-other\.git`,
			isWin:  true,
			canon:  mockWinCanon,
			want:   false,
		},
		{
			name:   "non-gitdir condition (onbranch) returns false",
			cond:   "onbranch:main",
			gitDir: longGitDir,
			isWin:  true,
			canon:  mockWinCanon,
			want:   false,
		},
		{
			name:   "POSIX gitdir matches forward-slash path",
			cond:   "gitdir:/tmp/work/repo/",
			gitDir: "/tmp/work/repo/.git",
			isWin:  false,
			want:   true,
		},
		{
			name:   "POSIX gitdir/i matches case-insensitively",
			cond:   "gitdir/i:/TMP/WORK/REPO/",
			gitDir: "/tmp/work/repo/.git",
			isWin:  false,
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := matchIncludeIfGitDir(tc.cond, tc.gitDir, tc.configDir, homeDir, tc.isWin, tc.canon)
			if got != tc.want {
				t.Fatalf("matchIncludeIfGitDir(%q, %q) = %v, want %v", tc.cond, tc.gitDir, got, tc.want)
			}
		})
	}
}

func TestV170Batch3LocalHooksPathIncludeIfCaseInsensitiveAndBackslash(t *testing.T) {
	repo := initTestRepo(t)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-global.gitconfig"))
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

	outsideHooks := filepath.Join(t.TempDir(), "incif-ci-hooks")
	incFile := filepath.Join(t.TempDir(), "incif-ci.gitconfig")
	if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+filepath.ToSlash(outsideHooks)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Write a gitdir/i: rule with uppercase directory name to verify case-insensitive resolution.
	upperRepo := strings.ToUpper(filepath.ToSlash(repo)) + "/"
	f, err := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, wErr := f.WriteString("\n[includeIf \"gitdir/i:" + upperRepo + "\"]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
	_ = f.Close()
	if wErr != nil {
		t.Fatal(wErr)
	}

	got, ok := LocalHooksPath(repo)
	if !ok || filepath.FromSlash(got) != outsideHooks {
		t.Fatalf("LocalHooksPath with gitdir/i: = (%q, %v), want (%q, true)", got, ok, outsideHooks)
	}
}
