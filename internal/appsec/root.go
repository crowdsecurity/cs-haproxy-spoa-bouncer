package appsec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crowdsecurity/crowdsec-spoa/internal/remediation"
	log "github.com/sirupsen/logrus"
)

// AppSecChallengeData holds the challenge page content returned by AppSec when
// it issues a JS PoW + fingerprint challenge instead of an outright block.
type AppSecChallengeData struct {
	StatusCode int
	Body       string
	Headers    map[string][]string
	Cookies    []string
}

// appsecJSONResponse mirrors the JSON body AppSec sends for HTTP 403 responses.
type appsecJSONResponse struct {
	Action          string              `json:"action"`
	HTTPStatus      int                 `json:"http_status"`
	UserBodyContent string              `json:"user_body_content"`
	UserCookies     []string            `json:"user_cookies"`
	UserHeaders     map[string][]string `json:"user_headers"`
}

const DefaultRequestTimeout = 200 * time.Millisecond

// maxAppSecResponseBodySize caps how much of an AppSec response body we'll
// buffer. AppSec is a trusted local service, but this is cheap insurance
// against a misbehaving or compromised instance sending an oversized body.
const maxAppSecResponseBodySize = 1 << 20 // 1 MiB

// AppSecRequest represents the HTTP request data to be validated by AppSec
type AppSecRequest struct {
	Host      string
	Method    string
	URL       string
	RemoteIP  string
	UserAgent string
	Version   string
	Headers   http.Header
	Body      []byte
}

// AppSecClient handles HTTP communication with the AppSec engine
type AppSecClient struct {
	HTTPClient *http.Client
	APIKey     string
	URL        string
	logger     *log.Entry
}

// AppSec represents the AppSec configuration for a host
type AppSec struct {
	AlwaysSend bool          `yaml:"always_send"`
	URL        string        `yaml:"url,omitempty"`     // Host-specific AppSec URL (overrides global)
	APIKey     string        `yaml:"api_key,omitempty"` // Host-specific API key (overrides global)
	Timeout    time.Duration `yaml:"timeout,omitempty"` // Request timeout override (default 200ms)
	Client     *AppSecClient
	logger     *log.Entry `yaml:"-"`
}

func (a *AppSec) Init(logger *log.Entry) error {
	a.InitLogger(logger)

	// Use only host-specific config (no global fallback - global AppSec is handled at SPOA level)
	url := a.URL
	apiKey := a.APIKey

	// Only create client if URL is configured
	if url != "" {
		// Configure transport with keep-alive enabled and optimized connection pooling
		transport := &http.Transport{
			MaxIdleConns:        100,              // Total idle connections across all hosts
			MaxIdleConnsPerHost: 10,               // Idle connections per host (default is 2)
			IdleConnTimeout:     90 * time.Second, // How long idle connections are kept
			DisableKeepAlives:   false,            // Enable keep-alive (default)
		}

		a.Client = &AppSecClient{
			HTTPClient: &http.Client{
				// No timeout here - rely on context timeout for request-level control
				Transport: transport,
			},
			APIKey: apiKey,
			URL:    url,
			logger: a.logger,
		}

		a.logger.WithFields(log.Fields{
			"url":         url,
			"api_key_set": apiKey != "",
		}).Debug("AppSec client initialized")
	} else {
		a.logger.Debug("AppSec override not configured for host; AppSec validation will default to global (if set)")
	}

	return nil
}

func (a *AppSec) IsValid() bool {
	return a.Client != nil && a.Client.URL != ""
}

func (a *AppSec) InitLogger(logger *log.Entry) {
	a.logger = logger.WithField("type", "appsec")
}

// TimeoutOrDefault returns the timeout configured for this AppSec entry, or the default if unset
func (a *AppSec) TimeoutOrDefault() time.Duration {
	if a == nil || a.Timeout <= 0 {
		return DefaultRequestTimeout
	}
	return a.Timeout
}

// AppSecResponse is AppSec's reply to one request: the decision plus the raw HTTP
// response, which the challenge relay hands back to the browser as-is.
type AppSecResponse struct {
	StatusCode    int
	Headers       http.Header
	Body          []byte
	Remediation   remediation.Remediation
	ChallengeData *AppSecChallengeData
}

// ValidateRequest sends the HTTP request to the AppSec engine and returns the
// resulting remediation. When AppSec issues a challenge, the second return value
// is non-nil and contains the page content to serve to the browser.
func (a *AppSec) ValidateRequest(ctx context.Context, req *AppSecRequest) (remediation.Remediation, *AppSecChallengeData, error) {
	if !a.IsValid() {
		a.logger.Debug("AppSec not configured, allowing request")
		return remediation.Allow, nil, nil
	}

	resp, err := a.Do(ctx, req)
	if err != nil {
		return remediation.Allow, nil, err
	}

	return resp.Remediation, resp.ChallengeData, nil
}

// Do sends the request to AppSec and returns the decision with its raw response. An
// error means no usable answer, so the caller should fall back to what it had.
func (a *AppSec) Do(ctx context.Context, req *AppSecRequest) (*AppSecResponse, error) {
	if !a.IsValid() {
		return nil, fmt.Errorf("appsec is not configured")
	}

	httpReq, err := a.createAppSecRequest(req)
	if err != nil {
		a.logger.Errorf("Failed to create AppSec request: %v", err)
		return nil, err
	}

	resp, err := a.Client.HTTPClient.Do(httpReq.WithContext(ctx))
	if err != nil {
		a.logger.Errorf("Failed to send request to AppSec engine: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAppSecResponseBodySize+1))
	if err != nil {
		a.logger.Errorf("Failed to read AppSec response body: %v", err)
		return nil, err
	}
	if len(body) > maxAppSecResponseBodySize {
		// Drain the remaining bytes so Go can reuse the keep-alive connection.
		_, _ = io.Copy(io.Discard, resp.Body)
		a.logger.Errorf("AppSec response body exceeds %d bytes, rejecting", maxAppSecResponseBodySize)
		return nil, fmt.Errorf("AppSec response body too large")
	}

	rem, challengeData, err := a.processAppSecResponse(resp.StatusCode, body)
	if err != nil {
		return nil, err
	}

	return &AppSecResponse{
		StatusCode:    resp.StatusCode,
		Headers:       resp.Header.Clone(),
		Body:          body,
		Remediation:   rem,
		ChallengeData: challengeData,
	}, nil
}

func (a *AppSec) createAppSecRequest(req *AppSecRequest) (*http.Request, error) {
	// Ensure we have a valid API key first (fail fast before processing headers)
	if a.Client.APIKey == "" {
		a.logger.Error("AppSec API key is empty")
		return nil, fmt.Errorf("appsec API key is not configured")
	}

	var httpReq *http.Request
	var err error

	// AppSec API only supports GET or POST methods
	// POST is used only when there's a body, otherwise GET
	if len(req.Body) > 0 {
		httpReq, err = http.NewRequest(http.MethodPost, a.Client.URL, bytes.NewReader(req.Body))
	} else {
		httpReq, err = http.NewRequest(http.MethodGet, a.Client.URL, http.NoBody)
	}

	if err != nil {
		return nil, err
	}

	// Copy original headers
	if req.Headers != nil {
		httpReq.Header = maps.Clone(req.Headers)
	}

	// Now override with our trusted CrowdSec headers
	target := normalizeRequestTarget(req.URL)
	if target != req.URL {
		a.logger.WithFields(log.Fields{
			"original_target": req.URL,
			"origin_form":     target,
		}).Debug("Normalized absolute-form request target for AppSec")
	}

	httpReq.Header.Set("X-Crowdsec-Appsec-Ip", req.RemoteIP)
	httpReq.Header.Set("X-Crowdsec-Appsec-Uri", target)
	httpReq.Header.Set("X-Crowdsec-Appsec-Host", req.Host)
	httpReq.Header.Set("X-Crowdsec-Appsec-Verb", req.Method)

	httpReq.Header.Set("X-Crowdsec-Appsec-Api-Key", a.Client.APIKey)
	httpReq.Header.Set("X-Crowdsec-Appsec-User-Agent", req.UserAgent)

	// Debug logging to see what we're actually sending (log after all headers are set)
	a.logger.WithFields(log.Fields{
		"host":       req.Host,
		"method":     req.Method,
		"url":        req.URL,
		"remote_ip":  req.RemoteIP,
		"user_agent": req.UserAgent,
	}).Debug("Created AppSec request with headers")

	httpReq.Header.Set("X-Crowdsec-Appsec-Http-Version", normalizeHTTPVersion(req.Version))

	return httpReq, nil
}

func (a *AppSec) processAppSecResponse(statusCode int, body []byte) (remediation.Remediation, *AppSecChallengeData, error) {
	switch statusCode {
	case http.StatusOK:
		return remediation.Allow, nil, nil

	case http.StatusForbidden:
		if len(body) == 0 {
			return remediation.Ban, nil, nil
		}

		var parsed appsecJSONResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			a.logger.WithError(err).Warn("failed to parse AppSec JSON response, defaulting to ban")
			return remediation.Ban, nil, nil
		}

		if parsed.Action != "challenge" {
			return remediation.Ban, nil, nil
		}

		cd := &AppSecChallengeData{
			StatusCode: parsed.HTTPStatus,
			Body:       parsed.UserBodyContent,
			Headers:    parsed.UserHeaders,
			Cookies:    parsed.UserCookies,
		}

		return remediation.Challenge, cd, nil

	case http.StatusUnauthorized:
		a.logger.Error("AppSec authentication failed - check API key")
		return remediation.Allow, nil, fmt.Errorf("AppSec authentication failed")

	case http.StatusInternalServerError:
		a.logger.Error("AppSec engine error")
		return remediation.Allow, nil, fmt.Errorf("AppSec engine error")

	default:
		a.logger.Warnf("Unexpected AppSec response code: %d", statusCode)
		return remediation.Allow, nil, fmt.Errorf("unexpected AppSec response code: %d", statusCode)
	}
}

// normalizeRequestTarget rewrites an absolute-form request target
// ("https://host/path?q=1") into the origin-form ("/path?q=1") that AppSec
// expects.
//
// HAProxy's %[url] is the request target exactly as the client sent it, and
// RFC 9112 section 3.2.2 permits a client to use absolute form. crowdsec 1.8.3
// tightened the AppSec request-target parser to reject a scheme, which surfaces
// as a "malformed_uri" protocol error that drops the request and applies
// remediation. Normalizing here keeps the bouncer compatible with every crowdsec
// version while leaving the WAF's smuggling protection intact.
//
// Only a scheme-prefixed, hierarchical URL is rewritten. Every other form is
// returned untouched so AppSec judges it on its own merits: origin-form, "*" for
// OPTIONS, authority-relative "//host/path" (whose host must not be dropped), and
// genuinely malformed input alike.
func normalizeRequestTarget(raw string) string {
	if raw == "" {
		return raw
	}

	// ParseRequestURI, not Parse: it is what net/http uses for a request target,
	// so "//host/path" stays a path instead of silently losing its authority, and
	// '#' is kept in the path rather than treated as a fragment delimiter. This
	// mirrors how crowdsec parses the value, keeping our decision aligned with
	// theirs.
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return raw
	}

	// An empty scheme means the target is already origin-form. A non-empty Opaque
	// means "scheme:rest" rather than "scheme://authority/path" (for example
	// "host:80"), where stripping the "scheme" would fabricate a path, so both
	// are passed through unchanged.
	if parsed.Scheme == "" || parsed.Opaque != "" {
		return raw
	}

	// RequestURI re-encodes path and query without the scheme or authority, and
	// normalizes an empty path to "/" as RFC 9112 requires.
	return parsed.RequestURI()
}

func normalizeHTTPVersion(raw string) string {
	if raw == "" {
		return "11"
	}

	normalized := strings.TrimPrefix(strings.TrimSpace(strings.ToUpper(raw)), "HTTP/")

	switch normalized {
	case "1.0", "1":
		return "10"
	case "1.1":
		return "11"
	case "2.0", "2":
		return "20"
	case "3.0", "3":
		return "30"
	}

	return strings.ReplaceAll(normalized, ".", "")
}
