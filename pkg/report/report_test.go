package report

import (
	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
	"testing"
)

func TestGenerate(t *testing.T) {
	comp := auditor.ComplexityResult{HasUppercase: true, HasLowercase: true}
	res := Generate("Pass123!", 40.0, 40.0, "Strong", true, comp, false, nil, false, 0, false, "", nil)
	if res.Password != "Pass123!" {
		t.Errorf("Generate() password mismatch, got %q, want 'Pass123!'", res.Password)
	}
}
