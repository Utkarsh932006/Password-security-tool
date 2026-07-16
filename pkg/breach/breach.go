package breach

import (
	"bufio"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const rangeAPIURL = "https://api.pwnedpasswords.com/range/"

var defaultHTTPClient = &http.Client{Timeout: 5 * time.Second}

// Check queries the HaveIBeenPwned API using k-anonymity to check if the password has been leaked.
// It returns the breach count, whether it was pwned, and any error encountered.
func Check(password string) (int, bool, error) {
	return check(password, defaultHTTPClient, rangeAPIURL)
}

func check(password string, client *http.Client, rangeURL string) (int, bool, error) {
	if password == "" {
		return 0, false, nil
	}

	hash := sha1.Sum([]byte(password))
	sha1Sum := strings.ToUpper(hex.EncodeToString(hash[:]))

	prefix := sha1Sum[:5]
	suffix := sha1Sum[5:]

	req, err := http.NewRequest(http.MethodGet, rangeURL+prefix, nil)
	if err != nil {
		return 0, false, fmt.Errorf("failed to create HTTP request: %w", err)
	}

	// HIBP requests a user-agent to prevent abuse
	req.Header.Set("User-Agent", "password-security-tool-agent")

	resp, err := client.Do(req)
	if err != nil {
		return 0, false, fmt.Errorf("network error querying HIBP API: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return 0, false, nil
	}

	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("HIBP API returned unexpected status: %s", resp.Status)
	}

	// Parse response line-by-line
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}

		respSuffix := parts[0]
		countStr := parts[1]

		if strings.EqualFold(respSuffix, suffix) {
			count, err := strconv.Atoi(countStr)
			if err != nil {
				return 0, true, fmt.Errorf("failed to parse breach count %q: %w", countStr, err)
			}
			return count, true, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return 0, false, fmt.Errorf("error reading HIBP API response: %w", err)
	}

	return 0, false, nil
}
