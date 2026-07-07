package dictionary

import (
	_ "embed"
	"strings"
)

//go:embed common-passwords.txt
var dictContent string

var dict map[string]struct{}

func init() {
	dict = make(map[string]struct{})
	for _, line := range strings.Split(dictContent, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			dict[line] = struct{}{}
		}
	}
}

func Check(password string) bool {
	_, ok := dict[password]
	return ok
}
