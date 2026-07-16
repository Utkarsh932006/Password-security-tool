package dictionary

import (
	"testing"
)

func TestCheck(t *testing.T) {
	// Assuming common-passwords.txt has "password" as a common password
	if !Check("password") {
		t.Errorf("Check('password') = false, want true")
	}
	if Check("thisisnotacommonpassword12345") {
		t.Errorf("Check('thisisnotacommonpassword12345') = true, want false")
	}
}
