package breach

import (
	"crypto/sha1"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func response(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestCheckFindsMatchingSuffix(t *testing.T) {
	password := "password123"
	hashBytes := sha1.Sum([]byte(password))
	hash := strings.ToUpper(hex.EncodeToString(hashBytes[:]))

	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got, want := req.URL.String(), "https://example.test/range/"+hash[:5]; got != want {
			t.Errorf("request URL = %q, want %q", got, want)
		}
		if got := req.Header.Get("User-Agent"); got != "password-security-tool-agent" {
			t.Errorf("User-Agent = %q", got)
		}
		return response(http.StatusOK, hash[5:]+":42\r\nOTHER:1\r\n"), nil
	})}

	count, pwned, err := check(password, client, "https://example.test/range/")
	if err != nil {
		t.Fatalf("check() error = %v", err)
	}
	if !pwned || count != 42 {
		t.Errorf("check() = (%d, %v), want (42, true)", count, pwned)
	}
}

func TestCheckHandlesNoMatchAndAPIError(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.Path, "/error") {
			return response(http.StatusServiceUnavailable, ""), nil
		}
		return response(http.StatusOK, "ABCDEF:1\r\n"), nil
	})}

	count, pwned, err := check("unique-password", client, "https://example.test/")
	if err != nil || pwned || count != 0 {
		t.Errorf("no-match check() = (%d, %v, %v), want (0, false, nil)", count, pwned, err)
	}

	_, _, err = check("unique-password", client, "https://example.test/error")
	if err == nil {
		t.Error("error response returned nil error")
	}
}

func TestCheckEmptyPasswordDoesNotCallAPI(t *testing.T) {
	count, pwned, err := check("", nil, "")
	if err != nil || pwned || count != 0 {
		t.Errorf("empty check() = (%d, %v, %v), want (0, false, nil)", count, pwned, err)
	}
}
