package entropy

import (
	"math"
	"unicode"
	"unicode/utf8"

	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
)

func Calculate(s string) float64 {
	if s == "" {
		return 0.0
	}
	freq := make(map[rune]int)
	for _, char := range s {
		freq[char]++
	}

	var entropy float64
	length := float64(utf8.RuneCountInString(s))
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}

func CalculateHybrid(password string, patterns []auditor.PatternMatch) float64 {
	if password == "" {
		return 0
	}

	L := utf8.RuneCountInString(password)

	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, ch := range password {
		switch {
		case unicode.IsLower(ch):
			hasLower = true
		case unicode.IsUpper(ch):
			hasUpper = true
		case unicode.IsDigit(ch):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}

	poolSize := 0
	if hasLower {
		poolSize += 26
	}
	if hasUpper {
		poolSize += 26
	}
	if hasDigit {
		poolSize += 10
	}
	if hasSymbol {
		poolSize += 33
	}
	if poolSize == 0 {
		poolSize = 26
	}

	poolBased := float64(L) * math.Log2(float64(poolSize))

	patternDeductions := map[string]float64{
		"keyboard_walk":   10,
		"sequence":        8,
		"repeated_char":   8,
		"date":            6,
		"common_password": 12,
	}

	deduction := 0.0
	seen := make(map[string]bool)
	for _, p := range patterns {
		if !seen[p.Type] {
			deduction += patternDeductions[p.Type]
			seen[p.Type] = true
		}
	}

	hybrid := poolBased - deduction

	shannon := Calculate(password)
	if hybrid < shannon {
		hybrid = shannon
	}
	if hybrid < 0 {
		hybrid = 0
	}

	return hybrid
}

type Strength string

const (
	StrengthWeak       Strength = "Weak"
	StrengthFair       Strength = "Fair"
	StrengthStrong     Strength = "Strong"
	StrengthVeryStrong Strength = "Very Strong"
)

func Classify(bits float64) Strength {
	switch {
	case bits < 40:
		return StrengthWeak
	case bits < 60:
		return StrengthFair
	case bits < 80:
		return StrengthStrong
	default:
		return StrengthVeryStrong
	}
}
