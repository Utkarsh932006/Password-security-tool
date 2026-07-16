//go:build integration

package breach

import "testing"

func TestCheckAgainstHIBP(t *testing.T) {
	count, pwned, err := Check("password123")
	if err != nil {
		t.Fatalf("HIBP password check failed: %v", err)
	}
	if !pwned || count == 0 {
		t.Fatalf("Check(\"password123\") = (%d, %v), want a positive breach count and true", count, pwned)
	}
}
