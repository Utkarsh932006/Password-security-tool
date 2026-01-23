# Password Security Tool

A modular Go application designed to audit the strength of a given password. It provides insights into password entropy, adherence to complexity rules, susceptibility to dictionary attacks, and detection of common patterns.

## Features

This tool leverages several distinct packages to perform a comprehensive password audit:

*   **`pkg/entropy`**: Calculates the Shannon entropy of a password, providing a measure of its randomness and unpredictability.
*   **`pkg/dictionary`**: Simulates a dictionary attack by checking the password against a list of common passwords (found in `common-passwords.txt`).
*   **`pkg/auditor`**: Performs checks on password length, complexity requirements (uppercase, lowercase, numbers, symbols), and identifies known common patterns.
*   **`pkg/report`**: Structures and marshals the audit results into a clean, readable JSON format.

## Getting Started

### Prerequisites

*   Go (version 1.16 or higher recommended) installed on your system.

### How to Run

1.  Navigate into the project directory:
    ```bash
    cd password-security-tool
    ```
2.  Run the tool with a password as an argument:
    ```bash
    go run cmd/tool/main.go "YourSuperSecurePassword123!"
    ```
    Replace `"YourSuperSecurePassword123!"` with the password you wish to audit.

### Example Output

```json
{
  "entropy": 4.584962500721156,
  "length_ok": true,
  "complexity": {
    "has_uppercase": true,
    "has_lowercase": true,
    "has_number": true,
    "has_symbol": true
  },
  "found_in_dictionary": false,
  "common_pattern": false
}
```

## Customization

### `common-passwords.txt`

The `pkg/dictionary` package uses a file named `common-passwords.txt` located in the root of the project directory. You can customize this file with your own list of passwords to be used in the dictionary attack simulation. Each password should be on a new line.
