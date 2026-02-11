package antpathmatcher

import (
	"errors"
	"regexp"
	"strings"
	"sync"
)

const (
	// DefaultPathSeparator is the default path separator: "/".
	DefaultPathSeparator  = "/"
	cacheTurnoffThreshold = 65536
)

var wildcardChars = []byte{'*', '?', '{'}

// AntPathMatcher is a matcher for Ant-style path patterns.
//
// Rules:
//   - '?' matches one character
//   - '*' matches zero or more characters
//   - '**' matches zero or more directories in a path
//   - '{var:regex}' matches the regex as a path variable named "var"
//
// This implementation is based on Spring's AntPathMatcher.
// It is suitable for Casbin-style path matching.
//
// Note: pattern and path must both be absolute or both be relative.
//
// Use New() for defaults.
type AntPathMatcher struct {
	pathSeparator string

	caseSensitive bool
	trimTokens    bool

	cachePatterns *bool

	mu                    sync.RWMutex
	tokenizedPatternCache map[string][]string
	stringMatcherCache    map[string]*AntPathStringMatcher

	pathSeparatorPatternCache pathSeparatorPatternCache
}

// New creates a new matcher with the default path separator "/".
func New() *AntPathMatcher {
	return NewWithSeparator(DefaultPathSeparator)
}

// NewWithSeparator creates a new matcher with a custom path separator.
func NewWithSeparator(pathSeparator string) *AntPathMatcher {
	if pathSeparator == "" {
		pathSeparator = DefaultPathSeparator
	}
	return &AntPathMatcher{
		pathSeparator:             pathSeparator,
		caseSensitive:             true,
		trimTokens:                false,
		tokenizedPatternCache:     make(map[string][]string, 256),
		stringMatcherCache:        make(map[string]*AntPathStringMatcher, 256),
		pathSeparatorPatternCache: newPathSeparatorPatternCache(pathSeparator),
	}
}

// SetPathSeparator sets the path separator used for pattern parsing.
func (m *AntPathMatcher) SetPathSeparator(pathSeparator string) {
	if pathSeparator == "" {
		pathSeparator = DefaultPathSeparator
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pathSeparator = pathSeparator
	m.pathSeparatorPatternCache = newPathSeparatorPatternCache(pathSeparator)
}

// SetCaseSensitive toggles case-sensitive matching (default true).
func (m *AntPathMatcher) SetCaseSensitive(caseSensitive bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.caseSensitive = caseSensitive
}

// SetTrimTokens toggles trimming of tokenized paths and patterns (default false).
func (m *AntPathMatcher) SetTrimTokens(trimTokens bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.trimTokens = trimTokens
}

// SetCachePatterns controls caching of parsed patterns.
func (m *AntPathMatcher) SetCachePatterns(cachePatterns bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cachePatterns = &cachePatterns
}

// IsPattern returns true if the path contains Ant-style wildcards or URI templates.
func (m *AntPathMatcher) IsPattern(path string) bool {
	if path == "" {
		return false
	}
	uriVar := false
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '*', '?':
			return true
		case '{':
			uriVar = true
		case '}':
			if uriVar {
				return true
			}
		}
	}
	return false
}

// Match matches a path against a pattern (full match required).
func (m *AntPathMatcher) Match(pattern, path string) bool {
	return m.doMatch(pattern, path, true, nil)
}

// MatchStart matches a path against a pattern as far as the base path goes.
func (m *AntPathMatcher) MatchStart(pattern, path string) bool {
	return m.doMatch(pattern, path, false, nil)
}

// ExtractUriTemplateVariables extracts variables from a pattern and path.
// It returns an error if the pattern does not match the path.
func (m *AntPathMatcher) ExtractUriTemplateVariables(pattern, path string) (map[string]string, error) {
	variables := make(map[string]string)
	if ok := m.doMatch(pattern, path, true, variables); !ok {
		return nil, errors.New("pattern is not a match for path")
	}
	return variables, nil
}

func (m *AntPathMatcher) doMatch(pattern, path string, fullMatch bool, uriTemplateVariables map[string]string) bool {
	if path == "" {
		return false
	}
	if strings.HasPrefix(path, m.pathSeparator) != strings.HasPrefix(pattern, m.pathSeparator) {
		return false
	}

	pattDirs := m.tokenizePattern(pattern)
	if fullMatch && m.caseSensitive && !m.isPotentialMatch(path, pattDirs) {
		return false
	}

	pathDirs := m.tokenizePath(path)
	pattIdxStart := 0
	pattIdxEnd := len(pattDirs) - 1
	pathIdxStart := 0
	pathIdxEnd := len(pathDirs) - 1

	for pattIdxStart <= pattIdxEnd && pathIdxStart <= pathIdxEnd {
		pattDir := pattDirs[pattIdxStart]
		if pattDir == "**" {
			break
		}
		if !m.matchStrings(pattDir, pathDirs[pathIdxStart], uriTemplateVariables) {
			return false
		}
		pattIdxStart++
		pathIdxStart++
	}

	if pathIdxStart > pathIdxEnd {
		if pattIdxStart > pattIdxEnd {
			return strings.HasSuffix(pattern, m.pathSeparator) == strings.HasSuffix(path, m.pathSeparator)
		}
		if !fullMatch {
			return true
		}
		if pattIdxStart == pattIdxEnd && pattDirs[pattIdxStart] == "*" && strings.HasSuffix(path, m.pathSeparator) {
			return true
		}
		for i := pattIdxStart; i <= pattIdxEnd; i++ {
			if pattDirs[i] != "**" {
				return false
			}
		}
		return true
	}
	if pattIdxStart > pattIdxEnd {
		return false
	}
	if !fullMatch && pattDirs[pattIdxStart] == "**" {
		return true
	}

	for pattIdxStart <= pattIdxEnd && pathIdxStart <= pathIdxEnd {
		pattDir := pattDirs[pattIdxEnd]
		if pattDir == "**" {
			break
		}
		if !m.matchStrings(pattDir, pathDirs[pathIdxEnd], uriTemplateVariables) {
			return false
		}
		if pattIdxEnd == len(pattDirs)-1 && strings.HasSuffix(pattern, m.pathSeparator) != strings.HasSuffix(path, m.pathSeparator) {
			return false
		}
		pattIdxEnd--
		pathIdxEnd--
	}
	if pathIdxStart > pathIdxEnd {
		for i := pattIdxStart; i <= pattIdxEnd; i++ {
			if pattDirs[i] != "**" {
				return false
			}
		}
		return true
	}

	for pattIdxStart != pattIdxEnd && pathIdxStart <= pathIdxEnd {
		patIdxTmp := -1
		for i := pattIdxStart + 1; i <= pattIdxEnd; i++ {
			if pattDirs[i] == "**" {
				patIdxTmp = i
				break
			}
		}
		if patIdxTmp == pattIdxStart+1 {
			pattIdxStart++
			continue
		}

		patLength := patIdxTmp - pattIdxStart - 1
		strLength := pathIdxEnd - pathIdxStart + 1
		foundIdx := -1

		for i := 0; i <= strLength-patLength; i++ {
			matched := true
			for j := 0; j < patLength; j++ {
				subPat := pattDirs[pattIdxStart+j+1]
				subStr := pathDirs[pathIdxStart+i+j]
				if !m.matchStrings(subPat, subStr, uriTemplateVariables) {
					matched = false
					break
				}
			}
			if matched {
				foundIdx = pathIdxStart + i
				break
			}
		}

		if foundIdx == -1 {
			return false
		}

		pattIdxStart = patIdxTmp
		pathIdxStart = foundIdx + patLength
	}

	for i := pattIdxStart; i <= pattIdxEnd; i++ {
		if pattDirs[i] != "**" {
			return false
		}
	}

	return true
}

func (m *AntPathMatcher) isPotentialMatch(path string, pattDirs []string) bool {
	if m.trimTokens {
		return true
	}
	pos := 0
	for _, pattDir := range pattDirs {
		skipped := m.skipSeparator(path, pos)
		pos += skipped
		skipped = skipSegment(path, pos, pattDir)
		if skipped < len(pattDir) {
			return skipped > 0 || (len(pattDir) > 0 && isWildcardChar(pattDir[0]))
		}
		pos += skipped
	}
	return true
}

func (m *AntPathMatcher) skipSeparator(path string, pos int) int {
	skipped := 0
	for pos+skipped <= len(path) && strings.HasPrefix(path[pos+skipped:], m.pathSeparator) {
		skipped += len(m.pathSeparator)
	}
	return skipped
}

func skipSegment(path string, pos int, prefix string) int {
	skipped := 0
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if isWildcardChar(c) {
			return skipped
		}
		currPos := pos + skipped
		if currPos >= len(path) {
			return 0
		}
		if c == path[currPos] {
			skipped++
		}
	}
	return skipped
}

func isWildcardChar(c byte) bool {
	for _, candidate := range wildcardChars {
		if c == candidate {
			return true
		}
	}
	return false
}

func (m *AntPathMatcher) tokenizePattern(pattern string) []string {
	m.mu.RLock()
	cachePatterns := m.cachePatterns
	if cachePatterns == nil || *cachePatterns {
		if tokenized, ok := m.tokenizedPatternCache[pattern]; ok {
			m.mu.RUnlock()
			return tokenized
		}
	}
	m.mu.RUnlock()

	tokenized := m.tokenizePath(pattern)

	m.mu.Lock()
	defer m.mu.Unlock()
	if cachePatterns == nil && len(m.tokenizedPatternCache) >= cacheTurnoffThreshold {
		m.cachePatterns = boolPtr(false)
		m.tokenizedPatternCache = make(map[string][]string)
		m.stringMatcherCache = make(map[string]*AntPathStringMatcher)
		return tokenized
	}
	if cachePatterns == nil || *cachePatterns {
		m.tokenizedPatternCache[pattern] = tokenized
	}
	return tokenized
}

func (m *AntPathMatcher) tokenizePath(path string) []string {
	if path == "" {
		return []string{}
	}
	parts := strings.Split(path, m.pathSeparator)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if m.trimTokens {
			part = strings.TrimSpace(part)
		}
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	return out
}

func (m *AntPathMatcher) matchStrings(pattern, str string, uriTemplateVariables map[string]string) bool {
	matcher := m.getStringMatcher(pattern)
	return matcher.matchStrings(str, uriTemplateVariables)
}

func (m *AntPathMatcher) getStringMatcher(pattern string) *AntPathStringMatcher {
	m.mu.RLock()
	cachePatterns := m.cachePatterns
	if cachePatterns == nil || *cachePatterns {
		if matcher, ok := m.stringMatcherCache[pattern]; ok {
			m.mu.RUnlock()
			return matcher
		}
	}
	m.mu.RUnlock()

	matcher := newAntPathStringMatcher(pattern, m.pathSeparator, m.caseSensitive)

	m.mu.Lock()
	defer m.mu.Unlock()
	if cachePatterns == nil && len(m.stringMatcherCache) >= cacheTurnoffThreshold {
		m.cachePatterns = boolPtr(false)
		m.tokenizedPatternCache = make(map[string][]string)
		m.stringMatcherCache = make(map[string]*AntPathStringMatcher)
		return matcher
	}
	if cachePatterns == nil || *cachePatterns {
		m.stringMatcherCache[pattern] = matcher
	}
	return matcher
}

func boolPtr(v bool) *bool {
	return &v
}

// AntPathStringMatcher matches a single path segment.
type AntPathStringMatcher struct {
	rawPattern    string
	caseSensitive bool
	exactMatch    bool
	re            *regexp.Regexp
	variableNames []string
}

func newAntPathStringMatcher(pattern, pathSeparator string, caseSensitive bool) *AntPathStringMatcher {
	m := &AntPathStringMatcher{rawPattern: pattern, caseSensitive: caseSensitive}
	var patternBuilder strings.Builder
	end := 0
	foundToken := false

	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '?', '*':
			foundToken = true
			patternBuilder.WriteString(regexp.QuoteMeta(pattern[end:i]))
			if pattern[i] == '?' {
				patternBuilder.WriteByte('.')
			} else {
				patternBuilder.WriteString(".*")
			}
			end = i + 1
		case '{':
			endIdx := findClosingBrace(pattern, i)
			if endIdx == -1 {
				continue
			}
			foundToken = true
			patternBuilder.WriteString(regexp.QuoteMeta(pattern[end:i]))
			content := pattern[i+1 : endIdx]
			name, expr := parseVariable(content)
			if expr == "" {
				expr = "(?s).*"
			}
			patternBuilder.WriteByte('(')
			patternBuilder.WriteString(expr)
			patternBuilder.WriteByte(')')
			m.variableNames = append(m.variableNames, name)
			end = endIdx + 1
			i = endIdx
		}
	}

	if !foundToken {
		m.exactMatch = true
		return m
	}

	patternBuilder.WriteString(regexp.QuoteMeta(pattern[end:]))
	regex := patternBuilder.String()
	if !caseSensitive {
		regex = "(?i)" + regex
	}
	m.re = regexp.MustCompile("^" + regex + "$")
	return m
}

func parseVariable(content string) (name, expr string) {
	colon := strings.IndexByte(content, ':')
	if colon == -1 {
		return content, ""
	}
	name = content[:colon]
	expr = content[colon+1:]
	return name, expr
}

func findClosingBrace(s string, start int) int {
	depth := 0
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
			}
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func (m *AntPathStringMatcher) matchStrings(str string, uriTemplateVariables map[string]string) bool {
	if m.exactMatch {
		if m.caseSensitive {
			return m.rawPattern == str
		}
		return strings.EqualFold(m.rawPattern, str)
	}
	if m.re == nil {
		return false
	}
	matches := m.re.FindStringSubmatch(str)
	if matches == nil {
		return false
	}
	if uriTemplateVariables != nil {
		if len(matches)-1 != len(m.variableNames) {
			panic("capturing group count does not match variable count")
		}
		for i := 1; i < len(matches); i++ {
			name := m.variableNames[i-1]
			if strings.HasPrefix(name, "*") {
				panic("capturing patterns not supported")
			}
			uriTemplateVariables[name] = matches[i]
		}
	}
	return true
}

type pathSeparatorPatternCache struct {
	endsOnWildCard       string
	endsOnDoubleWildCard string
}

func newPathSeparatorPatternCache(pathSeparator string) pathSeparatorPatternCache {
	return pathSeparatorPatternCache{
		endsOnWildCard:       pathSeparator + "*",
		endsOnDoubleWildCard: pathSeparator + "**",
	}
}

// DefaultMatcher is a ready-to-use matcher with default settings.
var DefaultMatcher = New()

// Match matches path against pattern using DefaultMatcher.
func Match(pattern, path string) bool {
	return DefaultMatcher.Match(pattern, path)
}

// MatchPath is casbin-friendly: key1 is the path, key2 is the pattern.
func MatchPath(path, pattern string) bool {
	return DefaultMatcher.Match(pattern, path)
}

// MatchFunc adapts AntPathMatcher for Casbin AddFunction.
// It expects two string arguments: (path, pattern).
func MatchFunc(args ...interface{}) (interface{}, error) {
	if len(args) != 2 {
		return false, errors.New("expected 2 arguments")
	}
	path, ok1 := args[0].(string)
	pattern, ok2 := args[1].(string)
	if !ok1 || !ok2 {
		return false, errors.New("arguments must be strings")
	}
	return MatchPath(path, pattern), nil
}
