# Password Security Tool

A Go command-line tool that audits password strength locally and reports common weaknesses. It checks length and character classes, common-password matches, predictable patterns, entropy estimates, and—optionally—whether the password appears in the Have I Been Pwned (HIBP) Pwned Passwords dataset.

> This is an educational auditing tool. A report of “not found” or “strong” is not a guarantee that a password is safe. Prefer unique passwords generated and stored by a password manager.

## Features

- Rune-aware password length and character-class checks
- Embedded common-password dictionary
- Detection of common words, keyboard walks, sequences, repeated characters, and date-like patterns
- Shannon character-distribution entropy and hybrid strength estimates
- Strength labels: Weak, Fair, Strong, and Very Strong
- Actionable suggestions for improving a password
- Readable text output or machine-readable JSON
- Optional HIBP Pwned Passwords lookup using k-anonymity

## Requirements

- Go 1.25 or later

## Usage

Run the tool without a password argument to enter a password through a masked terminal prompt:

```bash
go run ./cmd/tool
```

Avoid supplying passwords as command-line arguments. Shell history and process listings can expose them.

For scripts, the tool also accepts a password on standard input:

```bash
printf '%s' "$PASSWORD" | go run ./cmd/tool --no-breach --output json
```

Take care that the mechanism used to provide standard input does not log the password.

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `--min-length N` | `8` | Minimum accepted password length in Unicode characters. |
| `--output text\|json` | `text` | Select the report format. |
| `--no-breach` | off | Skip the HIBP breach lookup. |

For example, to get a JSON report without a network request:

```bash
go run ./cmd/tool --no-breach --output json
```

## Example output

The default output is a readable report containing the length and complexity checks, entropy estimates, detected patterns, dictionary result, breach status, and suggestions.

With `--output json`, the result has this shape:

```json
{
  "shannon_entropy": 3.58,
  "hybrid_entropy": 70.38,
  "strength": "Strong",
  "length_ok": true,
  "complexity": {
    "has_uppercase": true,
    "has_lowercase": true,
    "has_number": true,
    "has_symbol": true
  },
  "found_in_dictionary": false,
  "common_pattern": false,
  "pwned": false,
  "breach_count": 0,
  "breach_check_skipped": true,
  "suggestions": [
    "Your password looks good. No improvements needed."
  ]
}
```

## HIBP breach checks and privacy

Unless `--no-breach` is set, the tool queries the free HIBP Pwned Passwords range API. The password is SHA-1 hashed locally; only the first five hexadecimal characters of that hash are sent to HIBP. The remaining hash suffix is compared locally against the returned range.

This means the plaintext password and its complete hash are not sent to HIBP. A result of “not found” only means that the password was not found in that dataset; it does not establish that the password is safe.

## Dictionary customization

The common-password list is located at `pkg/dictionary/common-passwords.txt` and embedded into the binary during compilation. Add one password or word per line, then rebuild the tool for the change to take effect.

## Development checks

Run the normal test and static-analysis checks with:

```bash
go test ./...
go test -race ./...
go vet ./...
```

The HIBP integration test contacts the real service and is therefore opt-in:

```bash
go test -tags=integration ./pkg/breach
```
