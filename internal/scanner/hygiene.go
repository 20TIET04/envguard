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
	weakPasswordPattern      = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret)[A-Za-z0-9_.-]*)["']?\s*([:=])\s*["']?(admin|root|password|1234|12345|123456|12345678|postgres|mysql|mongo|redis|secret|changeme|default|test|qwerty)["']?(?:[,;\s}\]]|$)`)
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

func isRegularNonSymlink(p string) (bool, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	return true, nil
}

func CheckConfigHygiene(root string) ([]Finding, error) {
	return checkConfigHygiene(root, LoadIgnoreMatcher(root), ScanOptions{})
}

func checkConfigHygiene(root string, matcher *IgnoreMatcher, opts ScanOptions) ([]Finding, error) {
	var findings []Finding
	var errs []error
	var envRelPaths []string
	isRepo := gitutil.IsGitRepo(root)

	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if p != root {
				if shouldSkipWalkDir(d.Name(), isRepo) {
					return filepath.SkipDir
				}
				if _, statErr := os.Lstat(filepath.Join(p, ".git")); statErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		rel, err := filepath.Rel(root, p)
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

	if len(envRelPaths) == 0 {
		return findings, errors.Join(errs...)
	}
	sort.Strings(envRelPaths)

	ignoredMap := map[string]bool{}
	if isRepo {
		var ignErr error
		ignoredMap, ignErr = gitutil.IgnoredFiles(root, envRelPaths)
		if ignErr != nil {
			errs = append(errs, ignErr)
		}
	}

	for _, rel := range envRelPaths {
		fullEnvPath := filepath.Join(root, filepath.FromSlash(rel))
		ok, lstatErr := isRegularNonSymlink(fullEnvPath)
		if lstatErr != nil || !ok {
			continue
		}

		var ignored bool
		if isRepo {
			ignored = ignoredMap[rel]
		} else {
			ignored = isEnvIgnoredInHierarchy(root, rel)
		}

		if !ignored {
			findings = append(findings, Finding{
				File:        ".gitignore",
				Line:        0,
				RuleID:      "HYGIENE-ENV-NOT-IGNORED",
				Description: fmt.Sprintf("%s file exists in project but is not listed in .gitignore", rel),
				Match:       rel,
				Severity:    SeverityHigh,
				FixHint:     fmt.Sprintf("Add '%s' to your .gitignore file before committing.", rel),
			})
			unsafeFindings, uErr := checkUnsafeEnvFlagsWithOptions(fullEnvPath, rel, opts)
			findings = append(findings, unsafeFindings...)
			if uErr != nil {
				errs = append(errs, uErr)
			}
		}

		if strings.ToLower(path.Base(rel)) == ".env" {
			relDir := path.Dir(rel)
			dirFull := filepath.Dir(fullEnvPath)
			findings = append(findings, checkEnvExampleDrift(dirFull, relDir, fullEnvPath)...)
		}
	}

	return findings, errors.Join(errs...)
}

func IsSensitiveEnvFile(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	switch base {
	case ".env.example", ".env.sample", ".env.template", ".env.dist":
		return false
	}
	return base == ".env" || strings.HasPrefix(base, ".env.")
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
	ok, err := isRegularNonSymlink(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", displayPath, err)
	}
	if !ok {
		return nil, nil
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", displayPath, err)
	}
	text, isBin := prepareTextContent(data)
	if isBin {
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

	type findingKey struct {
		line   int
		ruleID string
		match  string
	}
	seen := make(map[findingKey]bool)
	var findings []Finding
	emit := func(f Finding) {
		k := findingKey{line: f.Line, ruleID: f.RuleID, match: f.Match}
		if seen[k] {
			return
		}
		seen[k] = true
		findings = append(findings, f)
	}

	for _, doc := range docs {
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

		rootEntries := yamlMappingEntries(root, nil)
		var servicesNode *yaml.Node
		for _, e := range rootEntries {
			if strings.EqualFold(strings.TrimSpace(e.key.Value), "services") {
				servicesNode = resolveYAMLAlias(e.val)
				break
			}
		}

		if servicesNode != nil && servicesNode.Kind == yaml.MappingNode {
			for _, svcEntry := range yamlMappingEntries(servicesNode, nil) {
				svcNode := resolveYAMLAlias(svcEntry.val)
				if svcNode != nil && svcNode.Kind == yaml.MappingNode {
					inspectComposeService(svcNode, lines, displayPath, opts, emit)
				}
			}
			continue
		}

		// Compose v1 fallback: services declared at top-level mapping.
		for _, e := range rootEntries {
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
				inspectComposeService(svcNode, lines, displayPath, opts, emit)
			}
		}
	}

	return findings, nil
}

type yamlMapEntry struct {
	key *yaml.Node
	val *yaml.Node
}

func resolveYAMLAlias(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode && n.Alias != nil && depth < 16; depth++ {
		n = n.Alias
	}
	return n
}

func yamlMappingEntries(m *yaml.Node, visited map[*yaml.Node]bool) []yamlMapEntry {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	if visited == nil {
		visited = make(map[*yaml.Node]bool)
	}
	if visited[m] {
		return nil
	}
	visited[m] = true
	defer delete(visited, m)

	var direct []yamlMapEntry
	explicitKeys := make(map[string]bool)
	var mergeSources []*yaml.Node

	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		v := m.Content[i+1]
		if k.Tag == "!!merge" || (k.Kind == yaml.ScalarNode && k.Value == "<<") {
			resolved := resolveYAMLAlias(v)
			if resolved == nil {
				continue
			}
			switch resolved.Kind {
			case yaml.MappingNode:
				mergeSources = append(mergeSources, resolved)
			case yaml.SequenceNode:
				for _, item := range resolved.Content {
					if target := resolveYAMLAlias(item); target != nil && target.Kind == yaml.MappingNode {
						mergeSources = append(mergeSources, target)
					}
				}
			}
			continue
		}
		direct = append(direct, yamlMapEntry{key: k, val: v})
		explicitKeys[k.Value] = true
	}

	if len(mergeSources) == 0 {
		return direct
	}

	seenMerged := make(map[string]bool)
	for _, src := range mergeSources {
		for _, me := range yamlMappingEntries(src, visited) {
			if explicitKeys[me.key.Value] || seenMerged[me.key.Value] {
				continue
			}
			seenMerged[me.key.Value] = true
			direct = append(direct, me)
		}
	}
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

func inspectComposeService(svcNode *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding)) {
	for _, entry := range yamlMappingEntries(svcNode, nil) {
		keyName := strings.ToLower(strings.TrimSpace(entry.key.Value))
		valNode := resolveYAMLAlias(entry.val)
		if valNode == nil {
			continue
		}

		switch keyName {
		case "privileged":
			if valNode.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(valNode.Value), "true") {
				if !isYAMLNodeIgnored("HYGIENE-DOCKER-PRIVILEGED", opts, entry.val, entry.key) {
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
			if valNode.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(valNode.Value), "host") {
				if !isYAMLNodeIgnored("HYGIENE-DOCKER-HOST-NETWORK", opts, entry.val, entry.key) {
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
			inspectComposeVolumes(valNode, lines, displayPath, opts, emit)

		case "ports":
			inspectComposePorts(valNode, displayPath, opts, emit)

		case "environment":
			inspectComposeEnvOrArgs(valNode, lines, displayPath, opts, emit)

		case "build":
			if valNode.Kind == yaml.MappingNode {
				for _, be := range yamlMappingEntries(valNode, nil) {
					if strings.EqualFold(strings.TrimSpace(be.key.Value), "args") {
						if argsNode := resolveYAMLAlias(be.val); argsNode != nil {
							inspectComposeEnvOrArgs(argsNode, lines, displayPath, opts, emit)
						}
					}
				}
			}

		case "command", "entrypoint":
			inspectComposeGenericScalars(entry.val, valNode, lines, displayPath, opts, emit)
		}
	}
}

func inspectComposeVolumes(valNode *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding)) {
	if valNode.Kind != yaml.SequenceNode {
		return
	}
	var flowSeqComment *yaml.Node
	if valNode.Style&yaml.FlowStyle != 0 {
		flowSeqComment = valNode
	}

	for _, rawItem := range valNode.Content {
		item := resolveYAMLAlias(rawItem)
		if item == nil {
			continue
		}
		switch item.Kind {
		case yaml.ScalarNode:
			if rawItem == item {
				if ml := scalarSourceLines(item, lines); len(ml) > 0 {
					for _, sl := range ml {
						if strings.Contains(sl.text, "/var/run/docker.sock") {
							emit(dockerSocketFinding(displayPath, sl.lineNum))
						}
					}
					continue
				}
			}
			if strings.Contains(item.Value, "/var/run/docker.sock") {
				commentNodes := []*yaml.Node{rawItem, item}
				if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
					commentNodes = append(commentNodes, flowSeqComment)
				}
				if !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
					emit(dockerSocketFinding(displayPath, nodeLine(rawItem, item)))
				}
			}
		case yaml.MappingNode:
			for _, ve := range yamlMappingEntries(item, nil) {
				vKey := strings.ToLower(strings.TrimSpace(ve.key.Value))
				if vKey != "source" && vKey != "target" {
					continue
				}
				vVal := resolveYAMLAlias(ve.val)
				if vVal != nil && vVal.Kind == yaml.ScalarNode && strings.Contains(vVal.Value, "/var/run/docker.sock") {
					if !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, ve.val, ve.key, rawItem, item) {
						emit(dockerSocketFinding(displayPath, nodeLine(ve.val, ve.key)))
					}
					break
				}
			}
		}
	}
}

func dockerSocketFinding(displayPath string, lineNum int) Finding {
	return Finding{
		File:        displayPath,
		Line:        lineNum,
		RuleID:      "HYGIENE-DOCKER-SOCKET",
		Description: "Docker socket (/var/run/docker.sock) is mounted inside container",
		Match:       "/var/run/docker.sock",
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

func inspectComposeEnvOrArgs(node *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding)) {
	switch node.Kind {
	case yaml.MappingNode:
		var flowMapComment *yaml.Node
		if node.Style&yaml.FlowStyle != 0 {
			flowMapComment = node
		}
		for _, e := range yamlMappingEntries(node, nil) {
			envKey := strings.TrimSpace(e.key.Value)
			envVal := resolveYAMLAlias(e.val)
			if envVal == nil || envVal.Kind != yaml.ScalarNode {
				continue
			}

			commentNodes := []*yaml.Node{e.val, e.key}
			if flowMapComment != nil && flowMapComment.Line == e.val.Line {
				commentNodes = append(commentNodes, flowMapComment)
			}

			var ml []struct {
				lineNum int
				text    string
			}
			if e.val == envVal {
				ml = scalarSourceLines(envVal, lines)
			}

			// Direct key: weak_password check (covers block, flow, alias, and block scalar values).
			trimmedVal := strings.TrimSpace(envVal.Value)
			if weakPasswordKeyPattern.MatchString(envKey) && isWeakPasswordValue(trimmedVal) {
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
					emit(weakPasswordFinding(displayPath, lineNum, envKey, ":", trimmedVal))
				}
				continue
			}

			// Multiline scalar body inspection (comments inside scalar text never suppress).
			if len(ml) > 0 {
				for _, sl := range ml {
					if strings.Contains(sl.text, "/var/run/docker.sock") {
						emit(dockerSocketFinding(displayPath, sl.lineNum))
					}
					for _, m := range weakPasswordPattern.FindAllStringSubmatch(sl.text, -1) {
						if len(m) < 4 {
							continue
						}
						emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
					}
				}
				continue
			}

			// Single-line scalar embedded values.
			lineNum := nodeLine(e.val, e.key)
			if strings.Contains(envVal.Value, "/var/run/docker.sock") && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
				emit(dockerSocketFinding(displayPath, lineNum))
			}
			if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
				for _, m := range weakPasswordPattern.FindAllStringSubmatch(envVal.Value, -1) {
					if len(m) < 4 {
						continue
					}
					emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
				}
			}
		}

	case yaml.SequenceNode:
		var flowSeqComment *yaml.Node
		if node.Style&yaml.FlowStyle != 0 {
			flowSeqComment = node
		}
		for _, rawItem := range node.Content {
			item := resolveYAMLAlias(rawItem)
			if item == nil || item.Kind != yaml.ScalarNode {
				continue
			}
			commentNodes := []*yaml.Node{rawItem}
			if flowSeqComment != nil && flowSeqComment.Line == rawItem.Line {
				commentNodes = append(commentNodes, flowSeqComment)
			}

			if rawItem == item {
				if ml := scalarSourceLines(item, lines); len(ml) > 0 {
					for _, sl := range ml {
						if strings.Contains(sl.text, "/var/run/docker.sock") {
							emit(dockerSocketFinding(displayPath, sl.lineNum))
						}
						for _, m := range weakPasswordPattern.FindAllStringSubmatch(sl.text, -1) {
							if len(m) < 4 {
								continue
							}
							emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
						}
					}
					continue
				}
			}

			lineNum := nodeLine(rawItem, item)
			val := item.Value
			if strings.Contains(val, "/var/run/docker.sock") && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, commentNodes...) {
				emit(dockerSocketFinding(displayPath, lineNum))
			}

			if k, v, hasEq := strings.Cut(val, "="); hasEq {
				k = strings.TrimSpace(k)
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				if weakPasswordKeyPattern.MatchString(k) && isWeakPasswordValue(v) {
					if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
						emit(weakPasswordFinding(displayPath, lineNum, k, "=", v))
					}
					continue
				}
			}

			if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, commentNodes...) {
				for _, m := range weakPasswordPattern.FindAllStringSubmatch(val, -1) {
					if len(m) < 4 {
						continue
					}
					emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
				}
			}
		}
	}
}

func inspectComposeGenericScalars(rawNode, resolved *yaml.Node, lines []string, displayPath string, opts ScanOptions, emit func(Finding)) {
	switch resolved.Kind {
	case yaml.ScalarNode:
		if rawNode == resolved {
			if ml := scalarSourceLines(resolved, lines); len(ml) > 0 {
				for _, sl := range ml {
					if strings.Contains(sl.text, "/var/run/docker.sock") {
						emit(dockerSocketFinding(displayPath, sl.lineNum))
					}
					for _, m := range weakPasswordPattern.FindAllStringSubmatch(sl.text, -1) {
						if len(m) < 4 {
							continue
						}
						emit(weakPasswordFinding(displayPath, sl.lineNum, m[1], m[2], m[3]))
					}
				}
				return
			}
		}
		lineNum := nodeLine(rawNode, resolved)
		if strings.Contains(resolved.Value, "/var/run/docker.sock") && !isYAMLNodeIgnored("HYGIENE-DOCKER-SOCKET", opts, rawNode) {
			emit(dockerSocketFinding(displayPath, lineNum))
		}
		if !isYAMLNodeIgnored("HYGIENE-WEAK-PASSWORD", opts, rawNode) {
			for _, m := range weakPasswordPattern.FindAllStringSubmatch(resolved.Value, -1) {
				if len(m) < 4 {
					continue
				}
				emit(weakPasswordFinding(displayPath, lineNum, m[1], m[2], m[3]))
			}
		}
	case yaml.SequenceNode:
		for _, item := range resolved.Content {
			if rItem := resolveYAMLAlias(item); rItem != nil {
				inspectComposeGenericScalars(item, rItem, lines, displayPath, opts, emit)
			}
		}
	}
}

func inspectComposePorts(valNode *yaml.Node, displayPath string, opts ScanOptions, emit func(Finding)) {
	if valNode.Kind != yaml.SequenceNode {
		return
	}
	var flowSeqComment *yaml.Node
	if valNode.Style&yaml.FlowStyle != 0 {
		flowSeqComment = valNode
	}

	for _, rawItem := range valNode.Content {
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
			for _, pe := range yamlMappingEntries(item, nil) {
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

func parseComposeShortPort(spec string) (hostIP, published, target string) {
	s := strings.TrimSpace(spec)
	if slash := strings.LastIndexByte(s, '/'); slash != -1 {
		proto := strings.ToLower(s[slash+1:])
		if proto == "tcp" || proto == "udp" || proto == "sctp" {
			s = s[:slash]
		}
	}
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.IndexByte(s, ']'); closeIdx != -1 {
			hostIP = s[1:closeIdx]
			rest := strings.TrimPrefix(s[closeIdx+1:], ":")
			parts := strings.Split(rest, ":")
			if len(parts) == 2 {
				return hostIP, parts[0], parts[1]
			}
			if len(parts) == 1 {
				return hostIP, "", parts[0]
			}
			return hostIP, "", ""
		}
	}
	if strings.HasPrefix(s, ":::") {
		hostIP = "::"
		rest := s[3:]
		parts := strings.Split(rest, ":")
		if len(parts) == 2 {
			return hostIP, parts[0], parts[1]
		}
		return hostIP, "", rest
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 3:
		return parts[0], parts[1], parts[2]
	case 2:
		return "", parts[0], parts[1]
	case 1:
		return "", "", parts[0]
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
	ipStr := strings.Trim(strings.TrimSpace(hostIP), "[]")
	return ipStr == "0.0.0.0" || ipStr == "::" || ipStr == "*"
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

		if strings.Contains(line, "/var/run/docker.sock") && !isIgnored("HYGIENE-DOCKER-SOCKET") {
			findings = append(findings, dockerSocketFinding(displayPath, lineNum))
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

func checkEnvExampleDrift(dirFull, relDir, envPath string) []Finding {
	exampleNames := []string{".env.example", ".env.sample", ".env.template"}
	exampleFile := ""
	for _, name := range exampleNames {
		candidate := filepath.Join(dirFull, name)
		if ok, err := isRegularNonSymlink(candidate); err == nil && ok {
			exampleFile = name
			break
		}
	}
	if exampleFile == "" {
		return nil
	}

	envKeys := parseEnvKeys(envPath)
	exampleKeys := parseEnvKeys(filepath.Join(dirFull, exampleFile))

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

func parseEnvKeys(p string) map[string]bool {
	keys := make(map[string]bool)
	if ok, err := isRegularNonSymlink(p); err != nil || !ok {
		return keys
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return keys
	}
	text, isBin := prepareTextContent(data)
	if isBin {
		return keys
	}

	lines, err := readAllLines(bytes.NewReader(text))
	if err != nil {
		return keys
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if key != "" {
			keys[key] = true
		}
	}
	return keys
}

func isEnvIgnoredInHierarchy(root, relPath string) bool {
	curDir := path.Dir(relPath)
	for {
		gitignorePath := filepath.Join(root, ".gitignore")
		subRel := relPath
		if curDir != "." && curDir != "" {
			gitignorePath = filepath.Join(root, filepath.FromSlash(curDir), ".gitignore")
			subRel = strings.TrimPrefix(relPath, curDir+"/")
		}
		if isRelPathIgnoredInFile(gitignorePath, subRel) {
			return true
		}
		if curDir == "." || curDir == "" {
			break
		}
		curDir = path.Dir(curDir)
	}
	return false
}

func isRelPathIgnoredInFile(gitignorePath, subRel string) bool {
	if ok, err := isRegularNonSymlink(gitignorePath); err != nil || !ok {
		return false
	}
	data, err := os.ReadFile(gitignorePath)
	if err != nil {
		return false
	}
	base := path.Base(subRel)
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "./")
		anchored := strings.HasPrefix(trimmed, "/")
		pattern := strings.TrimPrefix(trimmed, "/")
		if strings.HasPrefix(pattern, "**/") {
			pattern = strings.TrimPrefix(pattern, "**/")
			anchored = false
		}

		if anchored || strings.Contains(pattern, "/") {
			if subRel == pattern {
				return true
			}
			if ok, _ := path.Match(pattern, subRel); ok {
				return true
			}
			continue
		}

		if base == pattern {
			return true
		}
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

func checkUnsafeEnvFlagsWithOptions(envPath, displayPath string, opts ScanOptions) ([]Finding, error) {
	ok, err := isRegularNonSymlink(envPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", displayPath, err)
	}
	if !ok {
		return nil, nil
	}
	data, err := os.ReadFile(envPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", displayPath, err)
	}
	text, isBin := prepareTextContent(data)
	if isBin {
		return nil, nil
	}
	return checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(text), displayPath, opts)
}

func checkUnsafeEnvFlagsReaderWithOptions(r io.Reader, displayPath string, opts ScanOptions) ([]Finding, error) {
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
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		if cIdx := strings.Index(line, " #"); cIdx != -1 {
			line = strings.TrimSpace(line[:cIdx])
		}

		upper := strings.ToUpper(strings.ReplaceAll(line, " ", ""))
		if upper == "DEBUG=TRUE" || upper == "DEBUG=1" {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DEBUG-ENABLED",
				Description: "Debug mode is enabled in " + displayPath,
				Match:       line,
				Severity:    SeverityMedium,
				FixHint:     "Ensure DEBUG=false in production environments.",
			})
		}
	}
	return findings, nil
}
