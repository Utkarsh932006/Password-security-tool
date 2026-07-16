package auditor

import (
	"testing"
)

func TestCheckLength(t *testing.T) {
	tests := []struct {
		password  string
		minLength int
		want      bool
	}{
		{"short", 8, false},
		{"longpassword", 8, true},
		{"😊😊😊😊", 8, false}, // Four runes, despite occupying 16 UTF-8 bytes.
	}
	for _, tt := range tests {
		if got := CheckLength(tt.password, tt.minLength); got != tt.want {
			t.Errorf("CheckLength(%q, %d) = %v, want %v", tt.password, tt.minLength, got, tt.want)
		}
	}
}
