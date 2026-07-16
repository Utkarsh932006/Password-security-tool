package entropy

import (
	"testing"
)

func TestCalculate(t *testing.T) {
	if got := Calculate(""); got != 0 {
		t.Errorf("Calculate('') = %f, want 0", got)
	}
	if got := Calculate("a"); got != 0 {
		t.Errorf("Calculate('a') = %f, want 0", got)
	}
	if got := Calculate("ab"); got != 1 {
		t.Errorf("Calculate('ab') = %f, want 1", got)
	}
	if got := Calculate("😊😊ab"); got != 1.5 {
		t.Errorf("Calculate('😊😊ab') = %f, want 1.5", got)
	}
}

func TestClassify(t *testing.T) {
	if got := Classify(20); got != StrengthWeak {
		t.Errorf("Classify(20) = %v, want Weak", got)
	}
	if got := Classify(50); got != StrengthFair {
		t.Errorf("Classify(50) = %v, want Fair", got)
	}
}
