package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
	"github.com/Utkarsh932006/password-security-tool/pkg/dictionary"
	"github.com/Utkarsh932006/password-security-tool/pkg/entropy"
	"github.com/Utkarsh932006/password-security-tool/pkg/report"
)

const dictionaryFile = "common-passwords.txt"
const minLength = 8

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("Usage: go run %s/cmd/tool/main.go <password>", "password-security-tool")
	}
	password := os.Args[1]

	entropyValue := entropy.Calculate(password)
	lengthOK := auditor.CheckLength(password, minLength)
	hasUpper, hasLower, hasNumber, hasSymbol := auditor.CheckComplexity(password)
	commonPattern := auditor.CheckCommonPatterns(password)

	dictMatch, err := dictionary.Check(password, dictionaryFile)
	if err != nil {
		log.Printf("Warning: Could not check dictionary: %v", err)
	}

	complexity := report.ComplexityResult{
		HasUppercase: hasUpper,
		HasLowercase: hasLower,
		HasNumber:    hasNumber,
		HasSymbol:    hasSymbol,
	}

	finalReport := report.Generate(password, entropyValue, lengthOK, complexity, dictMatch, commonPattern)

	jsonOutput, err := finalReport.ToJSON()
	if err != nil {
		log.Fatalf("Failed to generate JSON report: %v", err)
	}

	fmt.Println(string(jsonOutput))
}
