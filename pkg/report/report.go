package report

import "encoding/json"

type ComplexityResult struct {
	HasUppercase bool `json:"has_uppercase"`
	HasLowercase bool `json:"has_lowercase"`
	HasNumber    bool `json:"has_number"`
	HasSymbol    bool `json:"has_symbol"`
}

type AuditResult struct {
	Password          string           `json:"-"`
	Entropy           float64          `json:"entropy"`
	LengthOK          bool             `json:"length_ok"`
	Complexity        ComplexityResult `json:"complexity"`
	FoundInDictionary bool             `json:"found_in_dictionary"`
	CommonPattern     bool             `json:"common_pattern"`
}

func Generate(password string, entropy float64, lengthOK bool, complexity ComplexityResult, dictMatch, commonPattern bool) *AuditResult {
	return &AuditResult{
		Password:          password,
		Entropy:           entropy,
		LengthOK:          lengthOK,
		Complexity:        complexity,
		FoundInDictionary: dictMatch,
		CommonPattern:     commonPattern,
	}
}

func (r *AuditResult) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
