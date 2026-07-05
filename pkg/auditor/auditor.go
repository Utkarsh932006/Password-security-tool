package auditor

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func CheckLength(password string, minLength int) bool {
	return utf8.RuneCountInString(password) >= minLength
}

func CheckComplexity(password string) (bool, bool, bool, bool) {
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
	return hasUpper, hasLower, hasNumber, hasSymbol
}

func CheckCommonPatterns(password string) bool {
	commonPatterns := []string{"password", "123456", "qwerty", "admin", "12345678", "111111"}
	lowerPass := strings.ToLower(password)
	for _, pattern := range commonPatterns {
		if strings.Contains(lowerPass, pattern) {
			return true
		}
	}
	return false
}
