package report

import (
	"encoding/json"

	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
)

type AuditResult struct {
	Password          string                  `json:"-"`
	Entropy           float64                 `json:"entropy"`
	LengthOK          bool                    `json:"length_ok"`
	Complexity        auditor.ComplexityResult `json:"complexity"`
	FoundInDictionary bool                    `json:"found_in_dictionary"`
	CommonPattern     bool                    `json:"common_pattern"`
	Patterns          []auditor.PatternMatch  `json:"patterns,omitempty"`
}

func Generate(password string, entropy float64, lengthOK bool, complexity auditor.ComplexityResult, dictMatch bool, patterns []auditor.PatternMatch) *AuditResult {
	return &AuditResult{
		Password:          password,
		Entropy:           entropy,
		LengthOK:          lengthOK,
		Complexity:        complexity,
		FoundInDictionary: dictMatch,
		CommonPattern:     len(patterns) > 0,
		Patterns:          patterns,
	}
}

func (r *AuditResult) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
