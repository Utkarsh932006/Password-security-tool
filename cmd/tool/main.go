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

const minLength = 8

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("Usage: go run %s/cmd/tool/main.go <password>", "password-security-tool")
	}
	password := os.Args[1]

	entropyValue := entropy.Calculate(password)
	lengthOK := auditor.CheckLength(password, minLength)
	complexity := auditor.CheckComplexity(password)
	patterns := auditor.CheckCommonPatterns(password)
	dictMatch := dictionary.Check(password)

	finalReport := report.Generate(password, entropyValue, lengthOK, complexity, dictMatch, patterns)

	jsonOutput, err := finalReport.ToJSON()
	if err != nil {
		log.Fatalf("Failed to generate JSON report: %v", err)
	}

	fmt.Println(string(jsonOutput))
}
