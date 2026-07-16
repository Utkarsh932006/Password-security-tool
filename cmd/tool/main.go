package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/Utkarsh932006/password-security-tool/pkg/auditor"
	"github.com/Utkarsh932006/password-security-tool/pkg/breach"
	"github.com/Utkarsh932006/password-security-tool/pkg/dictionary"
	"github.com/Utkarsh932006/password-security-tool/pkg/entropy"
	"github.com/Utkarsh932006/password-security-tool/pkg/report"
)

func main() {
	minLength := flag.Int("min-length", 8, "minimum password length")
	outputFmt := flag.String("output", "text", "output format: text or json")
	noBreach := flag.Bool("no-breach", false, "skip breach check")
	flag.Parse()

	var password string
	if flag.NArg() >= 1 {
		password = flag.Arg(0)
	} else if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Print("Enter password: ")
		bytePW, err := term.ReadPassword(int(os.Stdin.Fd()))
		if err != nil {
			log.Fatalf("Failed to read password: %v", err)
		}
		password = string(bytePW)
		fmt.Println()
	} else {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			log.Fatalf("Failed to read password from stdin: %v", err)
		}
		password = strings.TrimRight(string(data), "\n\r")
	}

	lengthOK := auditor.CheckLength(password, *minLength)
	complexity := auditor.CheckComplexity(password)
	patterns := auditor.CheckCommonPatterns(password)
	dictMatch := dictionary.Check(password)

	var (
		pwned       bool
		breachCount int
		skipped     bool
		breachErr   string
	)

	if *noBreach {
		skipped = true
	} else {
		count, isPwned, err := breach.Check(password)
		if err != nil {
			skipped = true
			breachErr = err.Error()
		} else {
			pwned = isPwned
			breachCount = count
		}
	}

	shannonEntropy := entropy.Calculate(password)
	hybridEntropy := entropy.CalculateHybrid(password, patterns)
	strength := entropy.Classify(hybridEntropy)
	suggestions := auditor.GenerateSuggestions(password, lengthOK, *minLength, complexity, patterns, dictMatch, hybridEntropy, pwned)

	finalReport := report.Generate(password, shannonEntropy, hybridEntropy, string(strength), lengthOK, complexity, dictMatch, patterns, pwned, breachCount, skipped, breachErr, suggestions)

	switch *outputFmt {
	case "json":
		jsonOutput, err := finalReport.ToJSON()
		if err != nil {
			log.Fatalf("Failed to generate JSON report: %v", err)
		}
		fmt.Println(string(jsonOutput))
	default:
		fmt.Print(finalReport.ToText(*minLength))
	}
}
