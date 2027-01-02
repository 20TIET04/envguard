package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
	"gopkg.in/yaml.v3"
)

var (
	dockerPrivilegedPattern  = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	dockerHostNetworkPattern = regexp.MustCompile(`(?i)^\s*network_mode\s*:\s*["']?host["']?\b`)
	weakPasswordKeyPattern   = regexp.MustCompile(`(?i)^[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret)[A-Za-z0-9_.-]*$`)
	weakPasswordPattern      = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret)[A-Za-z0-9_.-]*)(?:"""|'''|["'\x60])?\s*([:=])\s*(?:"""|'''|["'\x60])?(admin|root|password|1234|12345|123456|12345678|postgres|mysql|mongo|redis|secret|changeme|default|test|qwerty)(?:"""|'''|["'\x60])?(?:[,;\s}\]]|$)`)
	pemBeginMarkerPattern    = regexp.MustCompile(`-----BEGIN [A-Za-z0-9 _.-]+-----`)
	pemEndMarkerPattern      = regexp.MustCompile(`-----END [A-Za-z0-9 _.-]+-----`)
)

var weakPasswordValues = map[string]bool{
	"admin":    true,
	"root":     true,
	"password": true,
	"1234":     true,
	"12345":    true,
	"123456":   true,
	"12345678": true,
	"postgres": true,
	"mysql":    true,
	"mongo":    true,
	"redis":    true,
	"secret":   true,
	"changeme": true,
	"default":  true,
	"test":     true,
	"qwerty":   true,
}

var sensitiveServicePorts = map[int]bool{
	22:    true, // SSH
	1433:  true, // MSSQL
	2375:  true, // Docker daemon (unencrypted)
	2376:  true, // Docker daemon (TLS)
	2379:  true, // etcd
	3306:  true, // MySQL / MariaDB
	5432:  true, // PostgreSQL
	5672:  true, // RabbitMQ AMQP
	5900:  true, // VNC
	5984:  true, // CouchDB
	6379:  true, // Redis
	8500:  true, // Consul
	9042:  true, // Cassandra
	9200:  true, // Elasticsearch HTTP
	9300:  true, // Elasticsearch transport
	11211: true, // Memcached
	15672: true, // RabbitMQ Management
	27017: true, // MongoDB
}

var (
	ignoredFilesNoIndex = gitutil.IgnoredFilesNoIndex
	errBinaryEnvFile    = errors.New("binary env file")
)

func CheckConfigHygiene(root string) ([]Finding, error) {
	rootInfo, err := rejectSymlinkTarget(root, false)
	if err != nil {
		return nil, err
	}
	cleanRoot := filepath.Clean(root)
	if !rootInfo.IsDir() {
		matcher, mErr := LoadIgnoreMatcher(cleanRoot)
		if mErr != nil {
			matcher = &IgnoreMatcher{}
		}
		findings, hErr := checkConfigHygiene(root, matcher, ScanOptions{})
		return findings, errors.Join(mErr, hErr)
	}
	dotGitInsp, err := discoverDotGit(cleanRoot)
	if err != nil {
		return nil, err
	}
	isRepo, repoRoot, repoErr := resolveVerifiedGitRepo(cleanRoot, dotGitInsp)
	if repoErr != nil {
		return nil, repoErr
	}
	rootFS, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to open scan root %s: %w", root, err)
	}
	defer rootFS.Close()

	matcher, mErr := loadDirIgnoreMatcher(cleanRoot, rootFS, isRepo, repoRoot, newWarnSink(nil))
	if mErr != nil {
		matcher = &IgnoreMatcher{}
	}
	findings, hErr := checkConfigHygieneInRoot(cleanRoot, rootFS, matcher, ScanOptions{})
	return findings, errors.Join(mErr, hErr)
}

func checkConfigHygiene(root string, matcher *IgnoreMatcher, opts ScanOptions) ([]Finding, error) {
	rootInfo, err := rejectSymlinkTarget(root, false)
	if err != nil {
		return nil, err
	}
	cleanRoot := filepath.Clean(root)
	if !rootInfo.IsDir() {
		if !rootInfo.Mode().IsRegular() {
			return nil, nil
		}
		displayName := filepath.Base(cleanRoot)
		if IsSensitiveEnvFile(displayName) {
			if matcher != nil && matcher.Match(displayName) {
				return nil, nil
			}
			return checkUnsafeEnvFlagsWithOptions(cleanRoot, displayName, opts)
		}
		return nil, nil
	}

	if err := rejectSymlinkDotGit(cleanRoot); err != nil {
		return nil, err
	}

	rootFS, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to open scan root %s: %w", root, err)
	}
	defer rootFS.Close()

	return checkConfigHygieneInRoot(cleanRoot, rootFS, matcher, opts)
}

func buildEnvNotIgnoredFinding(rel string, isRepo, tracked, ignoredNoIndexKnown, ignoredNoIndex bool) Finding {
	desc := fmt.Sprintf("%s file exists in project but is not listed in .gitignore", rel)
	fixHint := fmt.Sprintf("Add '%s' to your .gitignore file before committing.", rel)
	if isRepo && tracked {
		switch {
		case !ignoredNoIndexKnown:
			desc = fmt.Sprintf("%s is tracked by Git (unable to verify .gitignore status)", rel)
			fixHint = fmt.Sprintf("Untrack it with 'git rm --cached %s' and verify it is listed in .gitignore.", rel)
		case ignoredNoIndex:
			desc = fmt.Sprintf("%s is listed in .gitignore but is still tracked by Git", rel)
			fixHint = fmt.Sprintf("Untrack it with 'git rm --cached %s' (it is already matched by .gitignore).", rel)
		default:
			desc = fmt.Sprintf("%s is tracked by Git and not listed in .gitignore", rel)
			fixHint = fmt.Sprintf("Untrack it with 'git rm --cached %s' and add '%s' to your .gitignore file.", rel, rel)
		}
	}
	return Finding{
		File:        ".gitignore",
		Line:        0,
		RuleID:      "HYGIENE-ENV-NOT-IGNORED",
		Description: desc,
		Match:       rel,
		Severity:    SeverityHigh,
		FixHint:     fixHint,
	}
}

func checkConfigHygieneInRoot(cleanRoot string, rootFS *os.Root, matcher *IgnoreMatcher, opts ScanOptions) ([]Finding, error) {
	sink := newWarnSink(opts.WarnWriter)
	var findings []Finding
	var errs []error
	var envRelPaths []string
	dotGitInsp, err := discoverDotGit(cleanRoot)
	if err != nil {
		return nil, err
	}
	isRepo, _, repoErr := resolveVerifiedGitRepo(cleanRoot, dotGitInsp)
	if repoErr != nil {
		return nil, repoErr
	}
	var skippedTrackedDirs []string

	walkErr := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if p != cleanRoot {
				relDir, relErr := filepath.Rel(cleanRoot, p)
				if relErr != nil {
					return relErr
				}
				if shouldSkipWalkDir(d.Name(), isRepo) {
					if isRepo && isTrackedFallbackDir(d.Name()) {
						hasGit, gErr := hasNestedGitInRoot(rootFS, relDir)
						if gErr != nil {
							return gErr
						}
						if !hasGit {
							skippedTrackedDirs = append(skippedTrackedDirs, filepath.ToSlash(relDir))
						}
					}
					return filepath.SkipDir
				}
				hasGit, gErr := hasNestedGitInRoot(rootFS, relDir)
				if gErr != nil {
					return gErr
				}
				if hasGit {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			rel = p
		}
		if IsSensitiveEnvFile(rel) {
			if matcher != nil && matcher.Match(rel) {
				return nil
			}
			envRelPaths = append(envRelPaths, filepath.ToSlash(rel))
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}
	if isRepo && len(skippedTrackedDirs) > 0 {
		trackedFiles, tErrs := collectTrackedFilesInSkippedDirs(cleanRoot, rootFS, skippedTrackedDirs)
		errs = append(errs, tErrs...)
		for _, tf := range trackedFiles {
			if IsSensitiveEnvFile(tf.relPath) {
				if matcher != nil && matcher.Match(tf.relPath) {
					continue
				}
				envRelPaths = append(envRelPaths, tf.relSlash)
			}
		}
	}

	if len(envRelPaths) == 0 {
		return findings, errors.Join(errs...)
	}
	sort.Strings(envRelPaths)

	ignoredMap := map[string]bool{}
	ignoredNoIndexMap := map[string]bool{}
	ignoredNoIndexKnown := false
	trackedMap := map[string]bool{}
	var giCache *gitignoreCache
	if isRepo {
		disableExcludesFile := opts.NoIgnore || (dotGitInsp != nil && dotGitInsp.hasLocalExcludesFile)
		var ignErr error
		if disableExcludesFile {
			ignoredMap, ignErr = gitutil.IgnoredFilesWithoutExcludesFile(cleanRoot, envRelPaths)
		} else {
			ignoredMap, ignErr = gitutil.IgnoredFiles(cleanRoot, envRelPaths)
		}
		if ignErr != nil {
			errs = append(errs, ignErr)
		}

		var unignored []string
		for _, rel := range envRelPaths {
			if !ignoredMap[rel] {
				unignored = append(unignored, rel)
			}
		}
		if len(unignored) > 0 {
			if tm, tErr := gitutil.TrackedFiles(cleanRoot, unignored); tErr != nil {
				errs = append(errs, tErr)
			} else {
				trackedMap = tm
			}
			var nm map[string]bool
			var nErr error
			if disableExcludesFile {
				nm, nErr = gitutil.IgnoredFilesNoIndexWithoutExcludesFile(cleanRoot, unignored)
			} else {
				nm, nErr = ignoredFilesNoIndex(cleanRoot, unignored)
			}
			if nErr != nil {
				errs = append(errs, nErr)
			} else {
				ignoredNoIndexMap = nm
				ignoredNoIndexKnown = true
			}
		}
	} else {
		giCache = newGitignoreCache(rootFS, cleanRoot)
	}

	for _, rel := range envRelPaths {
		ok, lstatErr := isRegularNonSymlinkInRoot(rootFS, rel)
		if lstatErr != nil {
			if !os.IsNotExist(lstatErr) {
				errs = append(errs, fmt.Errorf("failed to stat %s: %w", rel, lstatErr))
			}
			continue
		}
		if !ok {
			continue
		}

		var ignored bool
		if isRepo {
			ignored = ignoredMap[rel]
		} else {
			ignored = giCache.isIgnored(rel)
		}

		needDrift := strings.ToLower(path.Base(rel)) == ".env"
		var exampleFile string
		if needDrift {
			var exErr error
			exampleFile, exErr = findEnvExampleInRoot(rootFS, path.Dir(rel))
			if exErr != nil {
				errs = append(errs, exErr)
				needDrift = false
			} else if exampleFile == "" {
				needDrift = false
			}
		}

		if !ignored {
			findings = append(findings, buildEnvNotIgnoredFinding(rel, isRepo, trackedMap[rel], ignoredNoIndexKnown, ignoredNoIndexMap[rel]))
		}

		// Read the .env file at most once when needed for DEBUG check and/or drift check.
		if !ignored || needDrift {
			data, readErr := readRegularFileLimitedInRoot(rootFS, rel, maxFileSizeBytes)
			if readErr != nil {
				if errors.Is(readErr, errSymlinkFile) || errors.Is(readErr, errNotRegularFile) {
					continue
				}
				if errors.Is(readErr, errFileTooLarge) {
					sink.warnf("skipping %s for env hygiene check (exceeds %d byte limit)", rel, maxFileSizeBytes)
					continue
				}
				errs = append(errs, fmt.Errorf("failed to read %s: %w", rel, readErr))
				continue
			}

			text, skip := prepareTextContentForPathWithWarn(data, rel, sink)
			if skip {
				continue
			}

			if !ignored {
				unsafeFindings, uErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(text), rel, opts)
				findings = append(findings, unsafeFindings...)
				if uErr != nil {
					errs = append(errs, uErr)
				}
			}

			if needDrift {
				relDir := path.Dir(rel)
				envKeys, envKeyErr := parseEnvKeysFromText(text)
				if envKeyErr != nil {
					errs = append(errs, fmt.Errorf("failed to parse %s for env drift check: %w", rel, envKeyErr))
					continue
				}
				exampleRel := exampleFile
				if relDir != "." && relDir != "" {
					exampleRel = path.Join(relDir, exampleFile)
				}
				exampleKeys, exKeyErr := parseEnvKeysInRoot(rootFS, exampleRel, sink)
				if exKeyErr != nil {
					if !isSkippableEnvDriftErr(exKeyErr) {
						errs = append(errs, fmt.Errorf("failed to parse %s for env drift check: %w", exampleRel, exKeyErr))
					}
					continue
				}
				findings = append(findings, buildEnvDriftFinding(relDir, exampleFile, envKeys, exampleKeys)...)
			}
		}
	}

	sortFindings(findings)
	return findings, errors.Join(errs...)
}

var envTemplateSuffixes = []string{
	".example",
	".sample",
	".template",
	".dist",
	".schema",
}

func IsSensitiveEnvFile(relPath string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(relPath)))
	if !isEnvOrEnvrcFileName(base) {
		return false
	}
	finalExt := filepath.Ext(base)
	for _, suffix := range envTemplateSuffixes {
		if finalExt == suffix && base != suffix {
			return false
		}
	}
	return true
}

func IsDockerComposeFile(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	if base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml" {
		return true
	}
	if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
		return false
	}
	// Compose v1 (docker-compose.*.yml) and Compose v2 (compose.*.yml) overrides,
	// e.g. docker-compose.prod.yml, compose.prod.yml, compose.override.yaml.
	return strings.HasPrefix(base, "docker-compose.") || strings.HasPrefix(base, "compose.")
}

func CheckDockerComposeFile(fullPath, displayPath string) ([]Finding, error) {
	data, err := readRegularFileLimited(fullPath, maxFileSizeBytes)
	if err != nil {
		if errors.Is(err, errSymlinkFile) || errors.Is(err, errNotRegularFile) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to open %s: %w", displayPath, err)
	}
	text, skip := prepareTextContentForPath(data, displayPath)
	if skip {
		return nil, nil
	}
	return CheckDockerComposeReader(bytes.NewReader(text), displayPath)
}

func redactWeakPasswordMatch(matches []string) string {
	if len(matches) < 3 {
		return "****"
	}
	key := matches[1]
	sep := matches[2]
	if sep == ":" {
		return key + ": ****"
	}
	return key + "=****"
}

func CheckDockerComposeReader(r io.Reader, displayPath string) ([]Finding, error) {
	return CheckDockerComposeReaderWithOptions(r, displayPath, ScanOptions{})
}

func CheckDockerComposeReaderWithOptions(r io.Reader, displayPath string, opts ScanOptions) ([]Finding, error) {
	return checkDockerComposeReaderWithSink(r, displayPath, opts, newWarnSink(opts.WarnWriter))
}

func checkDockerComposeReaderWithSink(r io.Reader, displayPath string, opts ScanOptions, sink *warnSink) ([]Finding, error) {
	displayPath = filepath.ToSlash(displayPath)
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}
	lines, err := readAllLines(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []*yaml.Node
	var parseErr error
	for {
		var doc yaml.Node
		dErr := dec.Decode(&doc)
		if errors.Is(dErr, io.EOF) {
			break
		}
		if dErr != nil {
			parseErr = dErr
			break
		}
		if doc.Kind != 0 {
			docs = append(docs, &doc)
		}
	}
	if parseErr != nil {
		// Fall back to line-based scanning if the compose file is malformed or
		// templated so hygiene checks never fail open.
		return checkDockerComposeLineFallback(lines, displayPath, opts), nil
	}

	type ruleLineKey struct {
		ruleID string
		line   int
	}
	type findingKey struct {
		line   int
		ruleID string
		match  string
	}
	seen := make(map[findingKey]bool)
	seenRuleLine := make(map[ruleLineKey]bool)
	var findings []Finding
	emit := func(f Finding) {
		k := findingKey{line: f.Line, ruleID: f.RuleID, match: f.Match}
		if seen[k] {
			return
		}
		seen[k] = true
		seenRuleLine[ruleLineKey{ruleID: f.RuleID, line: f.Line}] = true
		findings = append(findings, f)
	}

	state := newYAMLParseState()

	for _, doc := range docs {
		if state.truncated || state.budget <= 0 {
			state.truncated = true
			break
		}
		root := doc
		if root.Kind == yaml.DocumentNode {
			if len(root.Content) == 0 {
				continue
			}
			root = root.Content[0]
		}
		root = resolveYAMLAlias(root)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}

		rootEntries := yamlMappingEntries(root, state, 0)
		foundServices := false
		for _, e := range rootEntries {
			if state.truncated || state.budget <= 0 {
				state.truncated = true
				break
			}
			if !strings.EqualFold(strings.TrimSpace(e.key.Value), "services") {
				continue
			}
			servicesNode := resolveYAMLAlias(e.val)
			if servicesNode == nil || servicesNode.Kind != yaml.MappingNode {
				continue
			}
			foundServices = true
			for _, svcEntry := range yamlMappingEntries(servicesNode, state, 0) {
				if state.truncated || state.budget <= 0 {
					state.truncated = true
					break
				}
				svcNode := resolveYAMLAlias(svcEntry.val)
				if svcNode != nil && svcNode.Kind == yaml.MappingNode {
					inspectComposeService(svcNode, lines, displayPath, opts, emit, state)
				}
			}
		}
		if foundServices {
			continue
		}

		// Compose v1 fallback: services declared at top-level mapping.
		for _, e := range rootEntries {
			if state.truncated || state.budget <= 0 {
				state.truncated = true
				break
			}
			name := strings.ToLower(strings.TrimSpace(e.key.Value))
			switch name {
			case "version", "name", "volumes", "networks", "configs", "secrets":
				continue
			}
			if strings.HasPrefix(name, "x-") {
				continue
			}
			svcNode := resolveYAMLAlias(e.val)
			if svcNode != nil && svcNode.Kind == yaml.MappingNode {
				inspectComposeService(svcNode, lines, displayPath, opts, emit, state)
			}
		}
	}

	if state.truncated || state.budget <= 0 {
		sink.warnf("YAML complexity limit exceeded in %s; falling back to line scanner", displayPath)
		emit(Finding{
			File:        displayPath,
			Line:        1,
			RuleID:      "SCAN-YAML-LIMIT-EXCEEDED",
			Description: "YAML document complexity exceeded node budget or depth limit; fallback scanner engaged",
			Match:       "YAML complexity limit exceeded",
			Severity:    SeverityHigh,
			FixHint:     "Simplify YAML aliases, anchors, or merge keys in this docker-compose file.",
		})
		fallbackFindings := checkDockerComposeLineFallback(lines, displayPath, opts)
		for _, f := range fallbackFindings {
			if seenRuleLine[ruleLineKey{ruleID: f.RuleID, line: f.Line}] {
				continue
			}
			emit(f)
		}
	}

	return findings, nil
}

const (
	maxYAMLDepth = 32
	maxYAMLNodes = 10000
)

type yamlParseState struct {
	memo       map[*yaml.Node][]yamlMapEntry
	inProgress map[*yaml.Node]bool
	budget     int
	truncated  bool
}

func newYAMLParseState() *yamlParseState {
	return &yamlParseState{
		memo:       make(map[*yaml.Node][]yamlMapEntry),
		inProgress: make(map[*yaml.Node]bool),
		budget:     maxYAMLNodes,
	}
}

func (s *yamlParseState) consume() bool {
	if s == nil {
		return true
	}
	if s.budget <= 0 {
		s.truncated = true
		return false
	}
	s.budget--
	return true
}

type yamlMapEntry struct {
	key *yaml.Node
	val *yaml.Node
}

func resolveYAMLAlias(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode && n.Alias != nil && depth < 16; depth++ {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.AliasNode {
		return nil
	}
	return n
}

func yamlMappingEntries(m *yaml.Node, state *yamlParseState, depth int) []yamlMapEntry {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	if state == nil {
		state = newYAMLParseState()
	}
	if cached, ok := state.memo[m]; ok {
		return cached
	}
	if depth > maxYAMLDepth {
		state.truncated = true
		return nil
	}
	if state.inProgress[m] || !state.consume() {
		return nil
	}
	state.inProgress[m] = true
	defer delete(state.inProgress, m)

	var direct []yamlMapEntry
	explicitKeys := make(map[string]bool)
	var mergeSources []*yaml.Node
	seenMergeSrc := make(map[*yaml.Node]bool)

	for i := 0; i+1 < len(m.Content); i += 2 {
		if !state.consume() {
			break
		}
		k := m.Content[i]
		v := m.Content[i+1]
		if k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<") {
			resolved := resolveYAMLAlias(v)
			if resolved == nil {
				continue
			}
			switch resolved.Kind {
			case yaml.MappingNode:
				if !seenMergeSrc[resolved] {
					seenMergeSrc[resolved] = true
					mergeSources = append(mergeSources, resolved)
				}
			case yaml.SequenceNode:
				for _, item := range resolved.Content {
					if !state.consume() {
						break
					}
					if target := resolveYAMLAlias(item); target != nil && target.Kind == yaml.MappingNode {
						if !seenMergeSrc[target] {
							seenMergeSrc[target] = true
							mergeSources = append(mergeSources, target)
						}
					}
				}
			}
			continue
		}
		direct = append(direct, yamlMapEntry{key: k, val: v})
		explicitKeys[k.Value] = true
	}

	if len(mergeSources) > 0 {
		seenMerged := make(map[string]bool)
		for _, src := range mergeSources {
			if !state.consume() {
				break
			}
			for _, me := range yamlMappingEntries(src, state, depth+1) {
				if !state.consume() {
					break
				}
				if explicitKeys[me.key.Value] || seenMerged[me.key.Value] {
					continue
				}
				seenMerged[me.key.Value] = true
				direct = append(direct, me)
			}
		}
	}

	state.memo[m] = direct
	return direct
}

func isYAMLNodeIgnored(ruleID string, opts ScanOptions, nodes ...*yaml.Node) bool {
	if opts.NoIgnore {
		return false
	}
	ruleUpper := strings.ToUpper(ruleID)
	for _, n := range nodes {
		if n == nil || n.LineComment == "" {
			continue
		}
		commentBody := strings.TrimPrefix(strings.TrimSpace(n.LineComment), "#")
		ignoreAll, ignoredRules := matchIgnoreCommentBody(commentBody)
		if ignoreAll || ignoredRules[ruleUpper] {
			return true
		}
	}
	return false
}

func nodeLine(primary, fallback *yaml.Node) int {
	if primary != nil && primary.Line > 0 {
		return primary.Line
	}
	if fallback != nil && fallback.Line > 0 {
		return fallback.Line
	}
	return 0
}

// scalarSourceLines returns the 1-indexed line range (startLine, endLine) and
// the exact scalar text on each source line for multiline YAML scalars.
// For single-line scalars it returns nil.
func scalarSourceLines(n *yaml.Node, lines []string) []struct {
	lineNum int
	text    string
} {
	if n == nil || n.Kind != yaml.ScalarNode || n.Line < 1 || n.Line > len(lines) {
		return nil
	}
	switch {
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		parentIndent := leadingSpaces(lines[n.Line-1])
		var result []struct {
			lineNum int
			text    string
		}
		for l := n.Line + 1; l <= len(lines); l++ {
			raw := lines[l-1]
			if strings.TrimSpace(raw) == "" || leadingSpaces(raw) > parentIndent {
				result = append(result, struct {
					lineNum int
					text    string
				}{lineNum: l, text: raw})
				continue
			}
			break
		}
		if len(result) > 0 {
			return result
		}
	case n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0:
		quote := byte('"')
		if n.Style&yaml.SingleQuotedStyle != 0 {
			quote = '\''
		}
		startCol := n.Column - 1
		if startCol < 0 {
			startCol = 0
		}
		firstLine := lines[n.Line-1]
		if startCol >= len(firstLine) || firstLine[startCol] != quote {
			if idx := strings.IndexByte(firstLine, quote); idx != -1 {
				startCol = idx
			} else {
				return nil
			}
		}

		var result []struct {
			lineNum int
			text    string
		}
		closed := false
		for l := n.Line; l <= len(lines); l++ {
			raw := lines[l-1]
			from := 0
			if l == n.Line {
				from = startCol + 1
			}
			endPos := len(raw)
			for i := from; i < len(raw); i++ {
				ch := raw[i]
				if quote == '"' && ch == '\\' {
					i++
					continue
				}
				if ch == quote {
					if quote == '\'' && i+1 < len(raw) && raw[i+1] == '\'' {
						i++
						continue
					}
					endPos = i
					closed = true
					break
				}
			}
			seg := ""
			if from <= endPos && from <= len(raw) {
				seg = raw[from:endPos]
			}
			result = append(result, struct {
				lineNum int
				text    string
			}{lineNum: l, text: seg})
			if closed {
				break
			}
		}
		if len(result) > 1 {
			return result
		}
	}
	return nil
}

func isWeakPasswordValue(val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	return weakPasswordValues[v]
}

func inspectComposeService(svcNode *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding), state *yamlParseState) {
	var svcFlowComment *yaml.Node
	if svcNode.Style&yaml.FlowStyle != 0 {
		svcFlowComment = svcNode
	}

	for _, entry := range yamlMappingEntries(svcNode, state, 0) {
		if !state.consume() {
			break
		}
		keyName := strings.ToLower(strings.TrimSpace(entry.key.Value))
		valNode := resolveYAMLAlias(entry.val)
		if valNode == nil {
			continue
		}

		var entryFlowComment *yaml.Node
		if svcFlowComment != nil && svcFlowComment.Line == entry.val.Line {
			entryFlowComment = svcFlowComment
		}

		switch keyName {
		case "privileged":
			if valNode.Kind == yaml.ScalarNode && strings.EqualFold(resolveComposeScalarValue(valNode.Value), "true") {
				if !isYAMLNodeIgnored("HYGIENE-DOCKER-PRIVILEGED", opts, entry.val, entry.key, entryFlowComment) {
					emit(Finding{
						File:        displayPath,
						Line:        nodeLine(entry.val, entry.key),
						RuleID:      "HYGIENE-DOCKER-PRIVILEGED",
						Description: "Docker container is configured with privileged: true",
						Match:       "privileged: true",
						Severity:    SeverityHigh,
						FixHint:     "Remove 'privileged: true' and grant only specific Linux capabilities if needed.",
					})
				}
			}

		case "network_mode":
			if valNode.Kind == yaml.ScalarNode && strings.EqualFold(resolveComposeScalarValue(valNode.Value), "host") {
				if !isYAMLNodeIgnored("HYGIENE-DOCKER-HOST-NETWORK", opts, entry.val, entry.key, entryFlowComment) {
					emit(Finding{
						File:        displayPath,
						Line:        nodeLine(entry.val, entry.key),
						RuleID:      "HYGIENE-DOCKER-HOST-NETWORK",
						Description: "Docker container uses host networking (network_mode: host)",
						Match:       "network_mode: host",
						Severity:    SeverityMedium,
						FixHint:     "Use an isolated bridge network and expose only required ports.",
					})
				}
			}

		case "volumes":
			inspectComposeVolumes(valNode, lines, displayPath, opts, emit, state, svcFlowComment)

		case "ports":
			inspectComposePorts(valNode, displayPath, opts, emit, state, svcFlowComment)

		case "environment":
			inspectComposeEnvOrArgs(valNode, lines, displayPath, opts, emit, state, svcFlowComment)

		case "build":
			if valNode.Kind == yaml.MappingNode {
				for _, be := range yamlMappingEntries(valNode, state, 0) {
					if strings.EqualFold(strings.TrimSpace(be.key.Value), "args") {
						if argsNode := resolveYAMLAlias(be.val); argsNode != nil {
							inspectComposeEnvOrArgs(argsNode, lines, displayPath, opts, emit, state, svcFlowComment)
						}
					}
				}
			}

		case "healthcheck":
			if valNode.Kind == yaml.MappingNode {
				var hcFlowComment *yaml.Node
				if valNode.Style&yaml.FlowStyle != 0 {
					hcFlowComment = valNode
				}
				for _, he := range yamlMappingEntries(valNode, state, 0) {
					if strings.EqualFold(strings.TrimSpace(he.key.Value), "test") {
						if testNode := resolveYAMLAlias(he.val); testNode != nil {
							inspectComposeGenericScalars(he.val, testNode, lines, displayPath, opts, emit, state, make(map[*yaml.Node]bool), 0, hcFlowComment, svcFlowComment)
						}
					}
				}
			}

		case "command", "entrypoint":
			inspectComposeGenericScalars(entry.val, valNode, lines, displayPath, opts, emit, state, make(map[*yaml.Node]bool), 0, svcFlowComment)
		}
	}
}

func resolveComposeScalarValue(s string) string {
	v := strings.TrimSpace(s)
	v = resolveComposeVarDefault(v)
	v = expandComposeVarDefaults(v)
	return strings.Trim(strings.TrimSpace(v), `"'`)
}

func matchDockerSocketPath(s string) (string, bool) {
	candidates := []string{s}
	if expanded := expandComposeVarDefaults(s); expanded != s {
		candidates = append(candidates, expanded)
	}
	for _, cand := range candidates {
		if strings.Contains(cand, "/var/run/docker.sock") {
			return "/var/run/docker.sock", true
		}
		if strings.Contains(cand, "/run/docker.sock") {
			return "/run/docker.sock", true
		}
		fields := strings.FieldsFunc(cand, func(r rune) bool {
			switch r {
			case ' ', '\t', '\r', '\n', ':', '=', '"', '\'', ',', ';', '(', ')', '[', ']', '{', '}':
				return true
			default:
				return false
			}
		})
		for _, tok := range fields {
			if !strings.Contains(tok, "/") {
				continue
			}
			cleaned := path.Clean(tok)
			if cleaned == "/var/run/docker.sock" || strings.HasSuffix(cleaned, "/var/run/docker.sock") {
				return "/var/run/docker.sock", true
			}
			if cleaned == "/run/docker.sock" || strings.HasSuffix(cleaned, "/run/docker.sock") {
				return "/run/docker.sock", true
			}
		}
	}
	return "", false
}

func inspectComposeVolumes(valNode *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding), state *yamlParseState, svcFlowComment *yaml.Node) {
	if valNode.Kind != yaml.SequenceNode {
		return
	}
	var flowSeqComment *yaml.Node
	if valNode.Style&yaml.FlowStyle != 0 {
		flowSeqComment = valNode
	}

	for _, rawItem := range valNode.Content {
		if !state.consume() {
			break
		}
		item := resolveYAMLAlias(rawItem)
		if item == nil {
			continue
		}
		switch item.Kind {
		case yaml.ScalarNode:
			foundSocket := false
			if rawItem == item {
				if ml := scalarSourceLines(item, lines); len(ml) > 0 {
					for _, sl := range ml {
						if sock, ok := matchDockerSocketPath(sl.text); ok {
							emit(dockerSocketFinding(displayPath, sl.lineNum, sock))
							foundSocket = true
						}
					}
				}
			}
			if !foundSocket {
				if sock, ok := matchDockerSocketPath(item.Value); ok {
					commentNodes := []*yaml.Node{rawItem, item}
					if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
						commentNodes = append(commentNodes, flowSeqComment)
					}
					if svcFlowComment != nil && svcFlowComment.Line == rawItem.Line {
						commentNodes = append(commentNodes, svcFlowComment)
					}
					if !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
						emit(dockerSocketFinding(displayPath, nodeLine(rawItem, item), sock))
					}
				}
			}
		case yaml.MappingNode:
			for _, ve := range yamlMappingEntries(item, state, 0) {
				vKey := strings.ToLower(strings.TrimSpace(ve.key.Value))
				if vKey != "source" && vKey != "target" {
					continue
				}
				vVal := resolveYAMLAlias(ve.val)
				if vVal != nil && vVal.Kind == yaml.ScalarNode {
					if sock, ok := matchDockerSocketPath(vVal.Value); ok {
						commentNodes := []*yaml.Node{ve.val, ve.key, rawItem, item}
						if flowSeqComment != nil && flowSeqComment.Line == ve.val.Line {
							commentNodes = append(commentNodes, flowSeqComment)
						}
						if svcFlowComment != nil && svcFlowComment.Line == ve.val.Line {
							commentNodes = append(commentNodes, svcFlowComment)
						}
						if !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
							emit(dockerSocketFinding(displayPath, nodeLine(ve.val, ve.key), sock))
						}
						break
					}
				}
			}
		}
	}
}

func dockerSocketFinding(displayPath string, lineNum int, sockPath string) Finding {
	if sockPath == "" {
		sockPath = "/var/run/docker.sock"
	}
	return Finding{
		File:        displayPath,
		Line:        lineNum,
		RuleID:      "HYGIENE-DOCKER-SOCKET",
		Description: fmt.Sprintf("Docker socket (%s) is mounted inside container", sockPath),
		Match:       sockPath,
		Severity:    SeverityHigh,
		FixHint:     "Avoid mounting docker.sock unless strictly required, as it grants host root access.",
	}
}

func weakPasswordFinding(displayPath string, lineNum int, key, sep, rawVal string) Finding {
	match := key + "=****"
	if sep == ":" {
		match = key + ": ****"
	}
	return Finding{
		File:        displayPath,
		Line:        lineNum,
		RuleID:      "HYGIENE-WEAK-PASSWORD",
		Description: "Weak or default password detected in compose file",
		Match:       match,
		Severity:    SeverityHigh,
		FixHint:     "Use a strong secret loaded from an environment variable (e.g., ${DB_PASSWORD}).",
		secretHash:  hashSecret(key + sep + rawVal),
	}
}

func inspectComposeEnvOrArgs(node *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding), state *yamlParseState, svcFlowComment *yaml.Node) {
	switch node.Kind {
	case yaml.MappingNode:
		var flowMapComment *yaml.Node
		if node.Style&yaml.FlowStyle != 0 {
			flowMapComment = node
		}
		for _, e := range yamlMappingEntries(node, state, 0) {
			if !state.consume() {
				break
			}
			envKey := strings.TrimSpace(e.key.Value)
			envVal := resolveYAMLAlias(e.val)
			if envVal == nil || envVal.Kind != yaml.ScalarNode {
				continue
			}

			commentNodes := []*yaml.Node{e.val, e.key}
			if flowMapComment != nil && flowMapComment.Line == e.val.Line {
				commentNodes = append(commentNodes, flowMapComment)
			}
			if svcFlowComment != nil && svcFlowComment.Line == e.val.Line {
				commentNodes = append(commentNodes, svcFlowComment)
			}

			var ml []struct {
				lineNum int
				text    string
			}
			if e.val == envVal {
				ml = scalarSourceLines(envVal, lines)
			}

			// Direct key: weak_password check (covers block, flow, alias, block scalar, and ${VAR:-default} values).
			trimmedVal := strings.TrimSpace(envVal.Value)
			resolvedVal := resolveComposeScalarValue(trimmedVal)
			matchedWeakVal := ""
			if weakPasswordKeyPattern.MatchString(envKey) {
				if isWeakPasswordValue(trimmedVal) {
					matchedWeakVal = trimmedVal
				} else if isWeakPasswordValue(resolvedVal) {
					matchedWeakVal = resolvedVal
				}
			}
			if matchedWeakVal != "" {
				lineNum := nodeLine(e.val, e.key)
				if len(ml) > 0 {
					for _, sl := range ml {
						if strings.TrimSpace(sl.text) != "" {
							lineNum = sl.lineNum
							break
						}
					}
				}
				if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
					emit(weakPasswordFinding(displayPath, lineNum, envKey, ":", matchedWeakVal))
				}
				continue
			}

			// Multiline scalar body inspection (comments inside scalar text never suppress).
			foundSocket := false
			foundWeak := false
			if len(ml) > 0 {
				for _, sl := range ml {
					if sock, ok := matchDockerSocketPath(sl.text); ok {
						emit(dockerSocketFinding(displayPath, sl.lineNum, sock))
						foundSocket = true
					}
					for _, cand := range composeTextCandidates(sl.text) {
						for _, m := range weakPasswordPattern.FindAllStringSubmatch(cand, -1) {
							if len(m) < 4 {
								continue
							}
							emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
							foundWeak = true
						}
					}
				}
			}

			// Single-line scalar or decoded multiline fallback when raw source lines had no match.
			lineNum := nodeLine(e.val, e.key)
			if !foundSocket {
				if sock, ok := matchDockerSocketPath(envVal.Value); ok && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
					emit(dockerSocketFinding(displayPath, lineNum, sock))
				}
			}
			if !foundWeak && !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
				for _, cand := range composeTextCandidates(envVal.Value) {
					for _, m := range weakPasswordPattern.FindAllStringSubmatch(cand, -1) {
						if len(m) < 4 {
							continue
						}
						emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
					}
				}
			}
		}

	case yaml.SequenceNode:
		var flowSeqComment *yaml.Node
		if node.Style&yaml.FlowStyle != 0 {
			flowSeqComment = node
		}
		for _, rawItem := range node.Content {
			if !state.consume() {
				break
			}
			item := resolveYAMLAlias(rawItem)
			if item == nil || item.Kind != yaml.ScalarNode {
				continue
			}
			commentNodes := []*yaml.Node{rawItem}
			if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, flowSeqComment)
			}
			if svcFlowComment != nil && svcFlowComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, svcFlowComment)
			}

			foundSocket := false
			foundWeak := false
			if rawItem == item {
				if ml := scalarSourceLines(item, lines); len(ml) > 0 {
					for _, sl := range ml {
						if sock, ok := matchDockerSocketPath(sl.text); ok {
							emit(dockerSocketFinding(displayPath, sl.lineNum, sock))
							foundSocket = true
						}
						for _, cand := range composeTextCandidates(sl.text) {
							for _, m := range weakPasswordPattern.FindAllStringSubmatch(cand, -1) {
								if len(m) < 4 {
									continue
								}
								emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
								foundWeak = true
							}
						}
					}
				}
			}

			lineNum := nodeLine(rawItem, item)
			val := item.Value
			if !foundSocket {
				if sock, ok := matchDockerSocketPath(val); ok && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
					emit(dockerSocketFinding(displayPath, lineNum, sock))
				}
			}

			if !foundWeak {
				directMatched := false
				for _, cand := range composeTextCandidates(val) {
					if k, v, hasEq := strings.Cut(cand, "="); hasEq {
						k = strings.TrimSpace(k)
						vRaw := strings.Trim(strings.TrimSpace(v), "\"'`")
						vResolved := resolveComposeScalarValue(vRaw)
						matchedVal := ""
						if weakPasswordKeyPattern.MatchString(k) {
							if isWeakPasswordValue(vRaw) {
								matchedVal = vRaw
							} else if isWeakPasswordValue(vResolved) {
								matchedVal = vResolved
							}
						}
						if matchedVal != "" {
							if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
								emit(weakPasswordFinding(displayPath, lineNum, k, "=", matchedVal))
							}
							directMatched = true
							break
						}
					}
				}
				if directMatched {
					continue
				}

				if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
					for _, cand := range composeTextCandidates(val) {
						for _, m := range weakPasswordPattern.FindAllStringSubmatch(cand, -1) {
							if len(m) < 4 {
								continue
							}
							emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
						}
					}
				}
			}
		}
	}
}

func composeTextCandidates(s string) []string {
	if expanded := expandComposeVarDefaults(s); expanded != s {
		return []string{s, expanded}
	}
	return []string{s}
}

func inspectComposeGenericScalars(
	rawNode, resolved *yaml.Node,
	lines []string,
	displayPath string,
	opts ScanOptions,
	emit func(Finding),
	state *yamlParseState,
	visited map[*yaml.Node]bool,
	depth int,
	extraComments ...*yaml.Node,
) {
	if resolved == nil {
		return
	}
	if depth > maxYAMLDepth {
		if state != nil {
			state.truncated = true
		}
		return
	}
	if !state.consume() {
		return
	}
	switch resolved.Kind {
	case yaml.ScalarNode:
		foundSocket := false
		foundWeak := false
		if rawNode == resolved {
			if ml := scalarSourceLines(resolved, lines); len(ml) > 0 {
				for _, sl := range ml {
					if sock, ok := matchDockerSocketPath(sl.text); ok {
						emit(dockerSocketFinding(displayPath, sl.lineNum, sock))
						foundSocket = true
					}
					for _, m := range weakPasswordPattern.FindAllStringSubmatch(sl.text, -1) {
						if len(m) < 4 {
							continue
						}
						emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
						foundWeak = true
					}
				}
			}
		}

		commentNodes := []*yaml.Node{rawNode}
		for _, ec := range extraComments {
			if ec != nil && rawNode != nil && ec.Line == rawNode.Line {
				commentNodes = append(commentNodes, ec)
			}
		}

		lineNum := nodeLine(rawNode, resolved)
		if !foundSocket {
			if sock, ok := matchDockerSocketPath(resolved.Value); ok && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
				emit(dockerSocketFinding(displayPath, lineNum, sock))
			}
		}
		if !foundWeak && !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
			for _, m := range weakPasswordPattern.FindAllStringSubmatch(resolved.Value, -1) {
				if len(m) < 4 {
					continue
				}
				emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
			}
		}
	case yaml.SequenceNode:
		if visited == nil {
			visited = make(map[*yaml.Node]bool)
		}
		if visited[resolved] {
			return
		}
		visited[resolved] = true

		nextExtra := extraComments
		if resolved.Style&yaml.FlowStyle != 0 {
			nextExtra = append(append([]*yaml.Node(nil), extraComments...), resolved)
		}
		for _, item := range resolved.Content {
			if state != nil && state.budget <= 0 {
				state.truncated = true
				break
			}
			if rItem := resolveYAMLAlias(item); rItem != nil {
				inspectComposeGenericScalars(item, rItem, lines, displayPath, opts, emit, state, visited, depth+1, nextExtra...)
			}
		}
	}
}

func inspectComposePorts(valNode *yaml.Node, displayPath string, opts ScanOptions, emit func(Finding), state *yamlParseState, svcFlowComment *yaml.Node) {
	if valNode.Kind != yaml.SequenceNode {
		return
	}
	var flowSeqComment *yaml.Node
	if valNode.Style&yaml.FlowStyle != 0 {
		flowSeqComment = valNode
	}

	for _, rawItem := range valNode.Content {
		if !state.consume() {
			break
		}
		item := resolveYAMLAlias(rawItem)
		if item == nil {
			continue
		}
		switch item.Kind {
		case yaml.ScalarNode:
			spec := strings.TrimSpace(item.Value)
			hostIP, published, target := parseComposeShortPort(spec)
			desc, exposed := classifyComposePortExposure(hostIP, published, target)
			if !exposed {
				continue
			}
			commentNodes := []*yaml.Node{rawItem}
			if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, flowSeqComment)
			}
			if svcFlowComment != nil && svcFlowComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, svcFlowComment)
			}
			if isYAMLNodeIgnored("HYGIENE-DOCKER-EXPOSED-PORT", opts, commentNodes...) {
				continue
			}
			emit(Finding{
				File:        displayPath,
				Line:        nodeLine(rawItem, item),
				RuleID:      "HYGIENE-DOCKER-EXPOSED-PORT",
				Description: desc,
				Match:       spec,
				Severity:    SeverityMedium,
				FixHint:     "Bind the port to localhost (e.g., 127.0.0.1:<host>:<container>) unless external network exposure is required.",
			})

		case yaml.MappingNode:
			var hostIP, published, target string
			var lineNode *yaml.Node
			commentNodes := []*yaml.Node{rawItem, item}
			if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, flowSeqComment)
			}
			if svcFlowComment != nil && svcFlowComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, svcFlowComment)
			}
			for _, pe := range yamlMappingEntries(item, state, 0) {
				pVal := resolveYAMLAlias(pe.val)
				if pVal == nil || pVal.Kind != yaml.ScalarNode {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(pe.key.Value)) {
				case "host_ip":
					hostIP = strings.TrimSpace(pVal.Value)
					lineNode = pe.val
					commentNodes = append(commentNodes, pe.val, pe.key)
				case "published":
					published = strings.TrimSpace(pVal.Value)
					if lineNode == nil {
						lineNode = pe.val
					}
					commentNodes = append(commentNodes, pe.val, pe.key)
				case "target":
					target = strings.TrimSpace(pVal.Value)
					if lineNode == nil {
						lineNode = pe.val
					}
					commentNodes = append(commentNodes, pe.val, pe.key)
				}
			}
			desc, exposed := classifyComposePortExposure(hostIP, published, target)
			if !exposed || isYAMLNodeIgnored("HYGIENE-DOCKER-EXPOSED-PORT", opts, commentNodes...) {
				continue
			}
			match := formatComposePortMatch(hostIP, published, target)
			emit(Finding{
				File:        displayPath,
				Line:        nodeLine(lineNode, rawItem),
				RuleID:      "HYGIENE-DOCKER-EXPOSED-PORT",
				Description: desc,
				Match:       match,
				Severity:    SeverityMedium,
				FixHint:     "Set host_ip: 127.0.0.1 unless external network exposure is required.",
			})
		}
	}
}

// splitComposePortParts splits a Docker Compose port spec on ':' strictly
// outside ${...} variable interpolation expressions.
func splitComposePortParts(s string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			depth++
			i++
			continue
		}
		if s[i] == '}' && depth > 0 {
			depth--
			continue
		}
		if s[i] == ':' && depth == 0 {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// resolveComposeVarDefault extracts the default value from Docker Compose
// ${VAR:-default} or ${VAR-default} expressions for static exposure checks.
func resolveComposeVarDefault(val string) string {
	s := strings.TrimSpace(val)
	for depth := 0; depth < 8; depth++ {
		if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
			break
		}
		inner := s[2 : len(s)-1]
		braceDepth := 0
		singleExpr := true
		for i := 0; i < len(inner); i++ {
			if inner[i] == '$' && i+1 < len(inner) && inner[i+1] == '{' {
				braceDepth++
				i++
			} else if inner[i] == '}' {
				if braceDepth == 0 {
					singleExpr = false
					break
				}
				braceDepth--
			}
		}
		if !singleExpr || braceDepth != 0 {
			break
		}
		idx := 0
		for idx < len(inner) && (inner[idx] == '_' || (inner[idx] >= 'A' && inner[idx] <= 'Z') || (inner[idx] >= 'a' && inner[idx] <= 'z') || (idx > 0 && inner[idx] >= '0' && inner[idx] <= '9')) {
			idx++
		}
		if idx == 0 || idx >= len(inner) {
			break
		}
		rest := inner[idx:]
		if strings.HasPrefix(rest, ":-") {
			s = strings.TrimSpace(rest[2:])
			continue
		}
		if strings.HasPrefix(rest, "-") {
			s = strings.TrimSpace(rest[1:])
			continue
		}
		break
	}
	return s
}

// expandComposeVarDefaults expands ${VAR:-default} / ${VAR-default} expressions
// prior to port splitting, strictly capped at 5 expansion rounds and 1024 bytes
// to prevent denial-of-service / exponential expansion bombs.
func expandComposeVarDefaults(spec string) string {
	s := strings.TrimSpace(spec)
	for round := 0; round < 5; round++ {
		if len(s) > 1024 {
			return s[:1024]
		}
		if !strings.Contains(s, "${") {
			break
		}
		var buf strings.Builder
		buf.Grow(len(s))
		changed := false
		i := 0
		for i < len(s) {
			if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
				closeIdx := -1
				nested := false
				for j := i + 2; j < len(s); j++ {
					if s[j] == '$' && j+1 < len(s) && s[j+1] == '{' {
						nested = true
						break
					}
					if s[j] == '}' {
						closeIdx = j
						break
					}
				}
				if closeIdx != -1 && !nested {
					inner := s[i+2 : closeIdx]
					idx := 0
					for idx < len(inner) && (inner[idx] == '_' || (inner[idx] >= 'A' && inner[idx] <= 'Z') || (inner[idx] >= 'a' && inner[idx] <= 'z') || (idx > 0 && inner[idx] >= '0' && inner[idx] <= '9')) {
						idx++
					}
					if idx > 0 && idx < len(inner) {
						rest := inner[idx:]
						var def string
						hasDef := false
						if strings.HasPrefix(rest, ":-") {
							def = rest[2:]
							hasDef = true
						} else if strings.HasPrefix(rest, "-") {
							def = rest[1:]
							hasDef = true
						}
						if hasDef {
							if ip := net.ParseIP(def); ip != nil && strings.Contains(def, ":") && !strings.HasPrefix(def, "[") {
								def = "[" + def + "]"
							}
							buf.WriteString(def)
							i = closeIdx + 1
							changed = true
							if buf.Len() > 1024 {
								return buf.String()[:1024]
							}
							continue
						}
					}
				}
			}
			buf.WriteByte(s[i])
			i++
		}
		s = buf.String()
		if !changed {
			break
		}
	}
	if len(s) > 1024 {
		return s[:1024]
	}
	return s
}

func parseComposeShortPort(spec string) (hostIP, published, target string) {
	s := strings.TrimSpace(spec)
	s = strings.Trim(s, "\"'")
	s = expandComposeVarDefaults(s)
	s = strings.Trim(s, "\"'")
	if slash := strings.LastIndexByte(s, '/'); slash != -1 {
		proto := strings.ToLower(s[slash+1:])
		if proto == "tcp" || proto == "udp" || proto == "sctp" {
			s = s[:slash]
		}
	}
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.IndexByte(s, ']'); closeIdx != -1 {
			hostIP = resolveComposeVarDefault(s[1:closeIdx])
			rest := strings.TrimPrefix(s[closeIdx+1:], ":")
			parts := splitComposePortParts(rest)
			if len(parts) == 2 {
				return hostIP, resolveComposeVarDefault(parts[0]), resolveComposeVarDefault(parts[1])
			}
			if len(parts) == 1 {
				return hostIP, "", resolveComposeVarDefault(parts[0])
			}
			return hostIP, "", ""
		}
	}
	if strings.HasPrefix(s, ":::") {
		hostIP = "::"
		rest := s[3:]
		parts := splitComposePortParts(rest)
		if len(parts) == 2 {
			return hostIP, resolveComposeVarDefault(parts[0]), resolveComposeVarDefault(parts[1])
		}
		return hostIP, "", resolveComposeVarDefault(rest)
	}
	parts := splitComposePortParts(s)
	switch len(parts) {
	case 3:
		return resolveComposeVarDefault(parts[0]), resolveComposeVarDefault(parts[1]), resolveComposeVarDefault(parts[2])
	case 2:
		return "", resolveComposeVarDefault(parts[0]), resolveComposeVarDefault(parts[1])
	case 1:
		return "", "", resolveComposeVarDefault(parts[0])
	default:
		return "", "", ""
	}
}

func isLoopbackHostIP(hostIP string) bool {
	ipStr := strings.Trim(strings.TrimSpace(hostIP), "[]")
	if ipStr == "" {
		return false
	}
	if strings.EqualFold(ipStr, "localhost") {
		return true
	}
	if ip := net.ParseIP(ipStr); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isWildcardHostIP(hostIP string) bool {
	resolved := resolveComposeVarDefault(hostIP)
	ipStr := strings.Trim(strings.TrimSpace(resolved), "[]")
	if ipStr == "*" {
		return true
	}
	if ip := net.ParseIP(ipStr); ip != nil && ip.IsUnspecified() {
		return true
	}
	return false
}

func containsSensitivePort(portSpec string) bool {
	s := strings.TrimSpace(portSpec)
	if s == "" {
		return false
	}
	if startStr, endStr, isRange := strings.Cut(s, "-"); isRange {
		startPort, err1 := strconv.Atoi(strings.TrimSpace(startStr))
		endPort, err2 := strconv.Atoi(strings.TrimSpace(endStr))
		if err1 != nil || err2 != nil || startPort > endPort {
			return false
		}
		for p := range sensitiveServicePorts {
			if p >= startPort && p <= endPort {
				return true
			}
		}
		return false
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return false
	}
	return sensitiveServicePorts[p]
}

func classifyComposePortExposure(hostIP, published, target string) (string, bool) {
	hostIP = resolveComposeVarDefault(hostIP)
	published = resolveComposeVarDefault(published)
	target = resolveComposeVarDefault(target)
	if isLoopbackHostIP(hostIP) {
		return "", false
	}
	if isWildcardHostIP(hostIP) {
		return "Docker port is explicitly exposed on all network interfaces", true
	}
	if strings.TrimSpace(hostIP) == "" && (containsSensitivePort(published) || containsSensitivePort(target)) {
		return "Sensitive Docker service port is exposed on all network interfaces", true
	}
	return "", false
}

func formatComposePortMatch(hostIP, published, target string) string {
	switch {
	case hostIP != "" && published != "" && target != "":
		return fmt.Sprintf("%s:%s:%s", hostIP, published, target)
	case hostIP != "" && target != "":
		return fmt.Sprintf("%s::%s", hostIP, target)
	case published != "" && target != "":
		return fmt.Sprintf("%s:%s", published, target)
	case target != "":
		return target
	default:
		return published
	}
}

func checkDockerComposeLineFallback(lines []string, displayPath string, opts ScanOptions) []Finding {
	var findings []Finding
	var yamlState yamlMultilineState
	styles := commentStyles{hash: true, yamlBlocks: true, yamlQuotes: true}

	for idx, line := range lines {
		lineNum := idx + 1
		inMultilineString := yamlState.nextLine(line, styles.yamlQuotes)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || (!inMultilineString && strings.HasPrefix(trimmed, "#")) {
			continue
		}

		var ignoreAll bool
		var ignoredRules map[string]bool
		if !opts.NoIgnore && !inMultilineString {
			ignoreAll, ignoredRules = parseIgnoreDirectiveForLang(line, styles)
		}
		isIgnored := func(ruleID string) bool {
			return ignoreAll || ignoredRules[ruleID]
		}

		if dockerPrivilegedPattern.MatchString(line) && !isIgnored("HYGIENE-DOCKER-PRIVILEGED") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-PRIVILEGED",
				Description: "Docker container is configured with privileged: true",
				Match:       "privileged: true",
				Severity:    SeverityHigh,
				FixHint:     "Remove 'privileged: true' and grant only specific Linux capabilities if needed.",
			})
		}

		if dockerHostNetworkPattern.MatchString(line) && !isIgnored("HYGIENE-DOCKER-HOST-NETWORK") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-HOST-NETWORK",
				Description: "Docker container uses host networking (network_mode: host)",
				Match:       "network_mode: host",
				Severity:    SeverityMedium,
				FixHint:     "Use an isolated bridge network and expose only required ports.",
			})
		}

		if sock, ok := matchDockerSocketPath(line); ok && !isIgnored("HYGIENE-DOCKER-SOCKET") {
			findings = append(findings, dockerSocketFinding(displayPath, lineNum, sock))
		}

		if !isIgnored("HYGIENE-WEAK-PASSWORD") {
			for _, m := range weakPasswordPattern.FindAllStringSubmatch(line, -1) {
				if len(m) < 4 {
					continue
				}
				rawCredential := m[1] + m[2] + m[3]
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      "HYGIENE-WEAK-PASSWORD",
					Description: "Weak or default password detected in compose file",
					Match:       redactWeakPasswordMatch(m),
					Severity:    SeverityHigh,
					FixHint:     "Use a strong secret loaded from an environment variable (e.g., ${DB_PASSWORD}).",
					secretHash:  hashSecret(rawCredential),
				})
			}
		}
	}

	return findings
}

var envDriftExampleNames = []string{".env.example", ".env.sample", ".env.template"}

func isSkippableEnvDriftErr(err error) bool {
	return errors.Is(err, errFileTooLarge) ||
		errors.Is(err, errSymlinkFile) ||
		errors.Is(err, errNotRegularFile) ||
		errors.Is(err, errBinaryEnvFile)
}

func findEnvExampleInRoot(rootFS *os.Root, relDir string) (string, error) {
	for _, name := range envDriftExampleNames {
		candidateRel := name
		if relDir != "." && relDir != "" {
			candidateRel = path.Join(relDir, name)
		}
		ok, err := isRegularNonSymlinkInRoot(rootFS, candidateRel)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return "", fmt.Errorf("failed to inspect %s: %w", candidateRel, err)
		}
		if ok {
			return name, nil
		}
	}
	return "", nil
}

func buildEnvDriftFinding(relDir, exampleFile string, envKeys, exampleKeys map[string]bool) []Finding {
	var missing []string
	for k := range envKeys {
		if !exampleKeys[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)

	relDir = filepath.ToSlash(relDir)
	displayExample := exampleFile
	displayEnv := ".env"
	if relDir != "." && relDir != "" {
		displayExample = path.Join(relDir, exampleFile)
		displayEnv = path.Join(relDir, ".env")
	}

	return []Finding{
		{
			File:        displayExample,
			Line:        0,
			RuleID:      "HYGIENE-ENV-DRIFT",
			Description: fmt.Sprintf("Keys present in %s are missing from %s", displayEnv, displayExample),
			Match:       strings.Join(missing, ", "),
			Severity:    SeverityMedium,
			FixHint:     fmt.Sprintf("Document these variable names (without real values) in %s.", displayExample),
		},
	}
}

func hasUnclosedPEMBegin(s string) bool {
	locs := pemBeginMarkerPattern.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return false
	}
	lastBeginEnd := locs[len(locs)-1][1]
	return !pemEndMarkerPattern.MatchString(s[lastBeginEnd:])
}

func scanClosingQuoteOnLine(s, delim string) bool {
	if delim == `"""` || delim == `'''` {
		for i := 0; i+len(delim) <= len(s); i++ {
			if delim == `"""` && s[i] == '\\' {
				i++
				continue
			}
			if strings.HasPrefix(s[i:], delim) {
				return true
			}
		}
		return false
	}
	if len(delim) != 1 {
		return true
	}
	q := delim[0]
	for i := 0; i < len(s); i++ {
		if q == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] == q {
			return true
		}
	}
	return false
}

func unclosedOpeningQuoteFromValue(valPart string) string {
	if strings.HasPrefix(valPart, `"""`) {
		if !scanClosingQuoteOnLine(valPart[3:], `"""`) {
			return `"""`
		}
		return ""
	}
	if strings.HasPrefix(valPart, `'''`) {
		if !scanClosingQuoteOnLine(valPart[3:], `'''`) {
			return `'''`
		}
		return ""
	}
	if len(valPart) > 0 && (valPart[0] == '"' || valPart[0] == '\'' || valPart[0] == '`') {
		d := valPart[:1]
		if !scanClosingQuoteOnLine(valPart[1:], d) {
			return d
		}
	}
	return ""
}

func parseEnvKeysFromText(text []byte) (map[string]bool, error) {
	text = bytes.TrimPrefix(text, []byte{0xEF, 0xBB, 0xBF})
	keys := make(map[string]bool)
	lines, err := readAllLines(bytes.NewReader(text))
	if err != nil {
		return nil, err
	}
	openDelim := ""
	inPEMBlock := false
	for _, raw := range lines {
		if openDelim != "" {
			if scanClosingQuoteOnLine(raw, openDelim) {
				openDelim = ""
			}
			continue
		}
		if inPEMBlock {
			if pemEndMarkerPattern.MatchString(raw) {
				inPEMBlock = false
			}
			continue
		}

		trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\xef\xbb\xbf"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		key, _, ok := parseEnvAssignment(raw)
		if !ok || key == "" {
			if hasUnclosedPEMBegin(trimmed) {
				inPEMBlock = true
			}
			continue
		}
		keys[key] = true

		line := trimmed
		if len(line) > 6 && strings.EqualFold(line[:6], "export") && (line[6] == ' ' || line[6] == '\t') {
			line = strings.TrimSpace(line[6:])
		}
		if eqIdx := strings.IndexByte(line, '='); eqIdx > 0 {
			valPart := strings.TrimLeft(line[eqIdx+1:], " \t")
			openDelim = unclosedOpeningQuoteFromValue(valPart)
			if openDelim == "" && hasUnclosedPEMBegin(valPart) {
				inPEMBlock = true
			}
		}
	}
	return keys, nil
}

func parseEnvKeysInRoot(rootFS *os.Root, relPath string, sink *warnSink) (map[string]bool, error) {
	data, err := readRegularFileLimitedInRoot(rootFS, relPath, maxFileSizeBytes)
	if err != nil {
		if errors.Is(err, errFileTooLarge) {
			sink.warnf("skipping %s for env drift check (exceeds %d byte limit)", relPath, maxFileSizeBytes)
		}
		return nil, err
	}
	text, skip := prepareTextContentForPathWithWarn(data, relPath, sink)
	if skip {
		return nil, fmt.Errorf("%w: %s", errBinaryEnvFile, relPath)
	}
	return parseEnvKeysFromText(text)
}

func parseEnvKeys(p string) (map[string]bool, error) {
	sink := newWarnSink(nil)
	data, err := readRegularFileLimited(p, maxFileSizeBytes)
	if err != nil {
		if errors.Is(err, errFileTooLarge) {
			sink.warnf("skipping %s for env drift check (exceeds %d byte limit)", p, maxFileSizeBytes)
		}
		return nil, err
	}
	text, skip := prepareTextContentForPathWithWarn(data, p, sink)
	if skip {
		return nil, fmt.Errorf("%w: %s", errBinaryEnvFile, p)
	}
	return parseEnvKeysFromText(text)
}

type gitignoreRule struct {
	pattern  string
	anchored bool
	dirOnly  bool
	negated  bool
}

type gitignoreCache struct {
	rootFS     *os.Root
	cleanRoot  string
	rulesByDir map[string][]gitignoreRule
}

func newGitignoreCache(rootFS *os.Root, cleanRoot string) *gitignoreCache {
	return &gitignoreCache{
		rootFS:     rootFS,
		cleanRoot:  cleanRoot,
		rulesByDir: make(map[string][]gitignoreRule),
	}
}

func parseGitignoreRules(data []byte) []gitignoreRule {
	var rules []gitignoreRule
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		negated := false
		if strings.HasPrefix(trimmed, "!") {
			negated = true
			trimmed = trimmed[1:]
			if trimmed == "" {
				continue
			}
		}
		trimmed = strings.TrimPrefix(trimmed, "./")
		dirOnly := strings.HasSuffix(trimmed, "/")
		trimmed = strings.TrimSuffix(trimmed, "/")
		if trimmed == "" {
			continue
		}
		anchored := strings.HasPrefix(trimmed, "/")
		pattern := strings.TrimPrefix(trimmed, "/")
		if strings.HasPrefix(pattern, "**/") {
			pattern = strings.TrimPrefix(pattern, "**/")
			anchored = false
		} else if strings.Contains(pattern, "/") {
			anchored = true
		}
		rules = append(rules, gitignoreRule{
			pattern:  pattern,
			anchored: anchored,
			dirOnly:  dirOnly,
			negated:  negated,
		})
	}
	return rules
}

func (c *gitignoreCache) rulesForDir(dir string) []gitignoreRule {
	key := dir
	if key == "" {
		key = "."
	}
	if rules, ok := c.rulesByDir[key]; ok {
		return rules
	}

	var data []byte
	var err error
	if c.rootFS != nil {
		gitignoreRel := ".gitignore"
		if key != "." {
			gitignoreRel = path.Join(key, ".gitignore")
		}
		data, err = readRegularFileLimitedInRoot(c.rootFS, gitignoreRel, maxFileSizeBytes)
	} else {
		gitignorePath := filepath.Join(c.cleanRoot, ".gitignore")
		if key != "." {
			gitignorePath = filepath.Join(c.cleanRoot, filepath.FromSlash(key), ".gitignore")
		}
		data, err = readRegularFileLimited(gitignorePath, maxFileSizeBytes)
	}

	if err != nil {
		c.rulesByDir[key] = nil
		return nil
	}
	rules := parseGitignoreRules(data)
	c.rulesByDir[key] = rules
	return rules
}

func evalGitignoreRules(rules []gitignoreRule, subRel string) (matched bool, ignored bool) {
	for _, r := range rules {
		if matchGitignorePattern(r.pattern, r.anchored, r.dirOnly, subRel) {
			matched = true
			ignored = !r.negated
		}
	}
	return matched, ignored
}

func (c *gitignoreCache) isIgnored(relPath string) bool {
	// Collect directories from root down to path.Dir(relPath) so deeper
	// .gitignore files override shallower ones just like Git.
	var dirs []string
	curDir := path.Dir(relPath)
	for {
		dirs = append(dirs, curDir)
		if curDir == "." || curDir == "" {
			break
		}
		curDir = path.Dir(curDir)
	}
	for i, j := 0, len(dirs)-1; i < j; i, j = i+1, j-1 {
		dirs[i], dirs[j] = dirs[j], dirs[i]
	}

	ignored := false
	for _, dir := range dirs {
		subRel := relPath
		if dir != "." && dir != "" {
			subRel = strings.TrimPrefix(relPath, dir+"/")
		}
		rules := c.rulesForDir(dir)
		if len(rules) == 0 {
			continue
		}
		if matched, ign := evalGitignoreRules(rules, subRel); matched {
			ignored = ign
		}
	}
	return ignored
}

func matchGitignorePattern(pattern string, anchored, dirOnly bool, subRel string) bool {
	subRel = strings.TrimPrefix(path.Clean(subRel), "./")
	parts := strings.Split(subRel, "/")
	base := parts[len(parts)-1]

	// Build parent directory prefixes ("a", "a/b") and segment names ("a", "b").
	var parentPrefixes []string
	var parentSegments []string
	if len(parts) > 1 {
		parentSegments = parts[:len(parts)-1]
		for i := 1; i < len(parts); i++ {
			parentPrefixes = append(parentPrefixes, strings.Join(parts[:i], "/"))
		}
	}

	matchOne := func(pat, candidate string) bool {
		if candidate == pat {
			return true
		}
		ok, _ := path.Match(pat, candidate)
		return ok
	}

	if dirOnly {
		if anchored {
			for _, prefix := range parentPrefixes {
				if matchOne(pattern, prefix) {
					return true
				}
			}
			return false
		}
		if strings.Contains(pattern, "/") {
			for _, prefix := range parentPrefixes {
				if matchOne(pattern, prefix) {
					return true
				}
				segs := strings.Split(prefix, "/")
				for i := 1; i < len(segs); i++ {
					if matchOne(pattern, strings.Join(segs[i:], "/")) {
						return true
					}
				}
			}
			return false
		}
		for _, seg := range parentSegments {
			if matchOne(pattern, seg) {
				return true
			}
		}
		return false
	}

	if anchored {
		if matchOne(pattern, subRel) {
			return true
		}
		for _, prefix := range parentPrefixes {
			if matchOne(pattern, prefix) {
				return true
			}
		}
		return false
	}

	if strings.Contains(pattern, "/") {
		if matchOne(pattern, subRel) {
			return true
		}
		for i := 1; i < len(parts); i++ {
			if matchOne(pattern, strings.Join(parts[i:], "/")) {
				return true
			}
		}
		for _, prefix := range parentPrefixes {
			if matchOne(pattern, prefix) {
				return true
			}
		}
		return false
	}

	if matchOne(pattern, base) {
		return true
	}
	for _, seg := range parentSegments {
		if matchOne(pattern, seg) {
			return true
		}
	}
	return false
}

func isValidEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if i == 0 {
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_') {
				return false
			}
			continue
		}
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func parseEnvAssignment(rawLine string) (key, value string, ok bool) {
	line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\xef\xbb\xbf"))
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	if len(line) > 6 && strings.EqualFold(line[:6], "export") && (line[6] == ' ' || line[6] == '\t') {
		line = strings.TrimSpace(line[6:])
	}

	eqIdx := strings.IndexByte(line, '=')
	if eqIdx <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:eqIdx])
	if !isValidEnvKey(key) {
		return "", "", false
	}

	valPart := strings.TrimSpace(line[eqIdx+1:])
	if valPart == "" {
		return key, "", true
	}

	if valPart[0] == '"' || valPart[0] == '\'' {
		quote := valPart[0]
		end := -1
		for i := 1; i < len(valPart); i++ {
			if quote == '"' && valPart[i] == '\\' {
				i++
				continue
			}
			if valPart[i] == quote {
				end = i
				break
			}
		}
		if end != -1 {
			after := strings.TrimSpace(valPart[end+1:])
			if after == "" || strings.HasPrefix(after, "#") {
				return key, strings.TrimSpace(valPart[1:end]), true
			}
		} else {
			// Unclosed quote, e.g. DEBUG="true or DEBUG='true.
			// Strip the opening quote so the value is still extracted.
			valPart = valPart[1:]
		}
	}

	if hashIdx := strings.IndexByte(valPart, '#'); hashIdx != -1 {
		valPart = valPart[:hashIdx]
	}
	return key, strings.TrimSpace(valPart), true
}

func checkUnsafeEnvFlagsWithOptions(envPath, displayPath string, opts ScanOptions) ([]Finding, error) {
	sink := newWarnSink(opts.WarnWriter)
	data, err := readRegularFileLimited(envPath, maxFileSizeBytes)
	if err != nil {
		if errors.Is(err, errSymlinkFile) || errors.Is(err, errNotRegularFile) {
			return nil, nil
		}
		if errors.Is(err, errFileTooLarge) {
			sink.warnf("skipping %s for env hygiene check (exceeds %d byte limit)", displayPath, maxFileSizeBytes)
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read %s: %w", displayPath, err)
	}
	text, skip := prepareTextContentForPathWithWarn(data, displayPath, sink)
	if skip {
		return nil, nil
	}
	return checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(text), displayPath, opts)
}

func checkUnsafeEnvFlagsReaderWithOptions(r io.Reader, displayPath string, opts ScanOptions) ([]Finding, error) {
	displayPath = filepath.ToSlash(displayPath)
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	var findings []Finding
	for idx, raw := range lines {
		lineNum := idx + 1
		if !opts.NoIgnore && shouldIgnoreRuleForPath(raw, "HYGIENE-DEBUG-ENABLED", displayPath) {
			continue
		}
		key, val, ok := parseEnvAssignment(raw)
		if !ok {
			continue
		}

		upperKey := strings.ToUpper(key)
		upperVal := strings.ToUpper(val)
		if (upperKey == "DEBUG" || strings.HasSuffix(upperKey, "_DEBUG")) && (upperVal == "TRUE" || upperVal == "1") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DEBUG-ENABLED",
				Description: "Debug mode is enabled in " + displayPath,
				Match:       key + "=" + val,
				Severity:    SeverityMedium,
				FixHint:     "Ensure DEBUG=false in production environments.",
			})
		}
	}
	return findings, nil
}
