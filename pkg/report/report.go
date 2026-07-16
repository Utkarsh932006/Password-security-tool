package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
)

type AuditResult struct {
	Password           string                   `json:"-"`
	ShannonEntropy     float64                  `json:"shannon_entropy"`
	HybridEntropy      float64                  `json:"hybrid_entropy"`
	Strength           string                   `json:"strength"`
	LengthOK           bool                     `json:"length_ok"`
	Complexity         auditor.ComplexityResult `json:"complexity"`
	FoundInDictionary  bool                     `json:"found_in_dictionary"`
	CommonPattern      bool                     `json:"common_pattern"`
	Patterns           []auditor.PatternMatch   `json:"patterns,omitempty"`
	Pwned              bool                     `json:"pwned"`
	BreachCount        int                      `json:"breach_count"`
	BreachCheckSkipped bool                     `json:"breach_check_skipped"`
	BreachError        string                   `json:"breach_error,omitempty"`
	Suggestions        []string                 `json:"suggestions,omitempty"`
}

func Generate(password string, shannonEntropy, hybridEntropy float64, strength string, lengthOK bool, complexity auditor.ComplexityResult, dictMatch bool, patterns []auditor.PatternMatch, pwned bool, breachCount int, skipped bool, breachErr string, suggestions []string) *AuditResult {
	return &AuditResult{
		Password:           password,
		ShannonEntropy:     shannonEntropy,
		HybridEntropy:      hybridEntropy,
		Strength:           strength,
		LengthOK:           lengthOK,
		Complexity:         complexity,
		FoundInDictionary:  dictMatch,
		CommonPattern:      len(patterns) > 0,
		Patterns:           patterns,
		Pwned:              pwned,
		BreachCount:        breachCount,
		BreachCheckSkipped: skipped,
		BreachError:        breachErr,
		Suggestions:        suggestions,
	}
}

func (r *AuditResult) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

func (r *AuditResult) ToText(minLength int) string {
	var b strings.Builder

	b.WriteString("Password Security Report\n")
	b.WriteString("════════════════════════\n\n")

	runeCount := utf8.RuneCountInString(r.Password)
	fmt.Fprintf(&b, "  Minimum length required: %d\n\n", minLength)
	fmt.Fprintf(&b, "  Length:  %d chars  %s\n", runeCount, checkmark(r.LengthOK))
	fmt.Fprintf(&b, "  Upper:   %s\n", checkmark(r.Complexity.HasUppercase))
	fmt.Fprintf(&b, "  Lower:   %s\n", checkmark(r.Complexity.HasLowercase))
	fmt.Fprintf(&b, "  Number:  %s\n", checkmark(r.Complexity.HasNumber))
	fmt.Fprintf(&b, "  Symbol:  %s\n\n", checkmark(r.Complexity.HasSymbol))

	fmt.Fprintf(&b, "  Entropy:\n")
	fmt.Fprintf(&b, "    Shannon:  %.2f bits\n", r.ShannonEntropy)
	fmt.Fprintf(&b, "    Hybrid:   %.2f bits  Strength: %s\n\n", r.HybridEntropy, r.Strength)

	dictStatus := "Not found"
	dictOK := checkmark(true)
	if r.FoundInDictionary {
		dictStatus = "Found"
		dictOK = checkmark(false)
	}
	fmt.Fprintf(&b, "  Found in dictionary:  %s  %s\n\n", dictStatus, dictOK)

	breachStatus := "Safe"
	breachOK := checkmark(true)
	if r.BreachCheckSkipped {
		breachStatus = "Skipped"
		breachOK = " "
		if r.BreachError != "" {
			breachStatus = fmt.Sprintf("Error (%s)", r.BreachError)
			breachOK = "⚠"
		}
	} else if r.Pwned {
		breachStatus = fmt.Sprintf("Pwned! Found in %d breaches", r.BreachCount)
		breachOK = checkmark(false)
	}
	fmt.Fprintf(&b, "  Breach status:        %s  %s\n\n", breachStatus, breachOK)

	if len(r.Patterns) > 0 {
		fmt.Fprintf(&b, "  Patterns detected:\n")
		for _, p := range r.Patterns {
			fmt.Fprintf(&b, "    \u2022 %s %q at position %d\n", p.Type, p.Pattern, p.Position)
		}
		b.WriteString("\n")
	}

	if len(r.Suggestions) > 0 {
		fmt.Fprintf(&b, "  Suggestions:\n")
		for _, s := range r.Suggestions {
			fmt.Fprintf(&b, "    \u2022 %s\n", s)
		}
		b.WriteString("\n")
	}

	return b.String()
}

func checkmark(ok bool) string {
	if ok {
		return "✓"
	}
	return "✗"
}
