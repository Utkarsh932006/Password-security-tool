package auditor

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

type ComplexityResult struct {
	HasUppercase bool `json:"has_uppercase"`
	HasLowercase bool `json:"has_lowercase"`
	HasNumber    bool `json:"has_number"`
	HasSymbol    bool `json:"has_symbol"`
}

type PatternMatch struct {
	Type     string `json:"type"`
	Pattern  string `json:"pattern"`
	Position int    `json:"position"`
}

func CheckLength(password string, minLength int) bool {
	return utf8.RuneCountInString(password) >= minLength
}

func CheckComplexity(password string) ComplexityResult {
	var (
		hasUpper  bool
		hasLower  bool
		hasNumber bool
		hasSymbol bool
	)
	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			hasUpper = true
		case unicode.IsLower(char):
			hasLower = true
		case unicode.IsNumber(char):
			hasNumber = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			hasSymbol = true
		}
	}
	return ComplexityResult{
		HasUppercase: hasUpper,
		HasLowercase: hasLower,
		HasNumber:    hasNumber,
		HasSymbol:    hasSymbol,
	}
}

func CheckCommonPatterns(password string) []PatternMatch {
	var patterns []PatternMatch

	lowerPass := strings.ToLower(password)

	commonPatterns := []string{"password", "123456", "qwerty", "admin", "12345678", "111111"}
	for _, pat := range commonPatterns {
		idx := strings.Index(lowerPass, pat)
		if idx != -1 {
			patterns = append(patterns, PatternMatch{Type: "common_password", Pattern: pat, Position: idx})
		}
	}

	patterns = append(patterns, detectKeyboardWalks(lowerPass)...)
	patterns = append(patterns, detectSequences(lowerPass)...)
	patterns = append(patterns, detectRepeats(password)...)
	patterns = append(patterns, detectDates(password)...)

	return patterns
}

func detectKeyboardWalks(s string) []PatternMatch {
	var results []PatternMatch
	rows := []string{"qwertyuiop", "asdfghjkl", "zxcvbnm"}
	walkRows := make([]string, 0, len(rows)*2)
	for _, row := range rows {
		walkRows = append(walkRows, row, reverse(row))
	}
	minWalk := 4

	i := 0
	for i < len(s) {
		best := 0
		for _, row := range walkRows {
			idx := strings.IndexByte(row, s[i])
			if idx == -1 {
				continue
			}
			walkLen := 1
			for i+walkLen < len(s) && idx+walkLen < len(row) && s[i+walkLen] == row[idx+walkLen] {
				walkLen++
			}
			if walkLen > best {
				best = walkLen
			}
		}
		if best >= minWalk {
			results = append(results, PatternMatch{Type: "keyboard_walk", Pattern: s[i : i+best], Position: i})
			i += best
		} else {
			i++
		}
	}
	return results
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func detectSequences(s string) []PatternMatch {
	var results []PatternMatch
	i := 0
	for i < len(s) {
		longest := ""
		longestEnd := i
		for j := i + 3; j <= len(s); j++ {
			sub := s[i:j]
			if isSequential(sub) || isSequential(reverse(sub)) {
				longest = sub
				longestEnd = j
			}
		}
		if longest != "" {
			results = append(results, PatternMatch{Type: "sequence", Pattern: longest, Position: i})
			i = longestEnd
		} else {
			i++
		}
	}
	return results
}

func isSequential(s string) bool {
	if len(s) < 3 {
		return false
	}
	step := int(s[1]) - int(s[0])
	if step == 0 {
		return false
	}
	for i := 2; i < len(s); i++ {
		if int(s[i])-int(s[i-1]) != step {
			return false
		}
	}
	return true
}

func detectRepeats(s string) []PatternMatch {
	var results []PatternMatch
	runes := []rune(s)
	i := 0
	for i < len(runes) {
		j := i
		for j < len(runes) && runes[j] == runes[i] {
			j++
		}
		if j-i >= 3 {
			byteStart := len(string(runes[:i]))
			byteEnd := len(string(runes[:j]))
			results = append(results, PatternMatch{
				Type: "repeated_char", Pattern: s[byteStart:byteEnd], Position: byteStart,
			})
		}
		i = j
	}
	return results
}

var datePattern = regexp.MustCompile(`\d{4}[/\-]\d{2}[/\-]\d{2}|\d{2}[/\-]\d{2}[/\-]\d{4}`)
var yearPattern = regexp.MustCompile(`\d{4}`)

func detectDates(s string) []PatternMatch {
	var results []PatternMatch
	for _, m := range datePattern.FindAllStringIndex(s, -1) {
		results = append(results, PatternMatch{Type: "date", Pattern: s[m[0]:m[1]], Position: m[0]})
	}
	for _, m := range yearPattern.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		prevOK := start == 0 || s[start-1] < '0' || s[start-1] > '9'
		nextOK := end >= len(s) || s[end] < '0' || s[end] > '9'
		if prevOK && nextOK {
			dup := false
			for _, r := range results {
				if r.Position == start {
					dup = true
					break
				}
			}
			if !dup {
				results = append(results, PatternMatch{Type: "date", Pattern: s[start:end], Position: start})
			}
		}
	}
	return results
}
