package auditor

import "fmt"

func GenerateSuggestions(password string, lengthOk bool, minLength int, complexity ComplexityResult, patterns []PatternMatch, dictMatch bool, hybridEntropy float64, pwned bool) []string {
	var suggestions []string

	if pwned {
		suggestions = append(suggestions, "This password has been exposed in a data breach — change it immediately!")
	}

	if !lengthOk {
		suggestions = append(suggestions, fmt.Sprintf("Make the password at least %d characters long", minLength))
	}

	if !complexity.HasUppercase {
		suggestions = append(suggestions, "Add at least one uppercase letter")
	}
	if !complexity.HasLowercase {
		suggestions = append(suggestions, "Add at least one lowercase letter")
	}
	if !complexity.HasNumber {
		suggestions = append(suggestions, "Add at least one number")
	}
	if !complexity.HasSymbol {
		suggestions = append(suggestions, "Add at least one symbol character (!@#$%^&*)")
	}

	if dictMatch {
		suggestions = append(suggestions, "This password appears in common password lists — choose something more unique")
	}

	seenTypes := make(map[string]bool)
	for _, p := range patterns {
		if !seenTypes[p.Type] {
			seenTypes[p.Type] = true
			var msg string
			switch p.Type {
			case "keyboard_walk":
				msg = fmt.Sprintf("Avoid keyboard patterns like %q", p.Pattern)
			case "sequence":
				msg = fmt.Sprintf("Avoid sequential patterns like %q", p.Pattern)
			case "repeated_char":
				msg = fmt.Sprintf("Avoid repeated characters like %q", p.Pattern)
			case "date":
				msg = fmt.Sprintf("Avoid date patterns like %q", p.Pattern)
			case "common_password":
				msg = fmt.Sprintf("Avoid common passwords like %q", p.Pattern)
			default:
				msg = fmt.Sprintf("Avoid %s pattern %q", p.Type, p.Pattern)
			}
			suggestions = append(suggestions, msg)
		}
	}

	if hybridEntropy < 40 && len(suggestions) == 0 {
		suggestions = append(suggestions, "Password is too weak — consider making it longer and more complex")
	}

	if len(suggestions) == 0 {
		suggestions = append(suggestions, "Your password looks good. No improvements needed.")
	}

	return suggestions
}
