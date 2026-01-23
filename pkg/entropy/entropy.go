package entropy

import "math"

func Calculate(s string) float64 {
	if s == "" {
		return 0.0
	}
	freq := make(map[rune]int)
	for _, char := range s {
		freq[char]++
	}

	var entropy float64
	length := float64(len(s))
	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}
