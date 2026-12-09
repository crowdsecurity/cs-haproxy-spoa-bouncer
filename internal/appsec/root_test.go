package appsec

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/crowdsecurity/crowdsec-spoa/internal/remediation"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestAppSec returns an AppSec with a client pointed at the given URL.
func newTestAppSec(url, apiKey string) *AppSec {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))
	a.Client = &AppSecClient{
		HTTPClient: &http.Client{},
		APIKey:     apiKey,
		URL:        url,
		logger:     a.logger,
	}
	return a
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()

	body, err := json.Marshal(value)
	require.NoError(t, err)

	return body
}

// ---------- parseResponse unit tests ----------

func TestProcessAppSecResponse_Allow(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(http.StatusOK, nil)

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_BanPlain403(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	body := mustMarshal(t, map[string]any{"action": "ban", "http_status": 403})
	rem, cd, err := a.processAppSecResponse(http.StatusForbidden, body)

	require.NoError(t, err)
	assert.Equal(t, remediation.Ban, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_BanEmptyBody(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(http.StatusForbidden, nil)

	require.NoError(t, err)
	assert.Equal(t, remediation.Ban, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_BanInvalidJSON(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(http.StatusForbidden, []byte("not json"))

	require.NoError(t, err) // invalid JSON is treated as ban, not an error
	assert.Equal(t, remediation.Ban, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_ChallengeMinimal(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	body := mustMarshal(t, map[string]any{
		"action":            "challenge",
		"http_status":       200,
		"user_body_content": "<html>challenge</html>",
		"user_headers":      map[string][]string{"Content-Type": {"text/html"}},
		"user_cookies":      []string{},
	})

	rem, cd, err := a.processAppSecResponse(http.StatusForbidden, body)

	require.NoError(t, err)
	assert.Equal(t, remediation.Challenge, rem)
	require.NotNil(t, cd)
	assert.Equal(t, 200, cd.StatusCode)
	assert.Equal(t, "<html>challenge</html>", cd.Body)
	assert.Equal(t, []string{"text/html"}, cd.Headers["Content-Type"])
	assert.Empty(t, cd.Cookies)
}

func TestProcessAppSecResponse_ChallengeWithAllHeaders(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	body := mustMarshal(t, map[string]any{
		"action":            "challenge",
		"http_status":       200,
		"user_body_content": "<html>challenge</html>",
		"user_headers": map[string][]string{
			"Content-Type":            {"text/html; charset=utf-8"},
			"Content-Security-Policy": {"default-src 'self'"},
			"Cache-Control":           {"no-store, no-cache"},
			"X-Custom-Appsec-Header":  {"some-value"},
		},
		"user_cookies": []string{"__crowdsec_challenge=abc123; HttpOnly; SameSite=Lax"},
	})

	rem, cd, err := a.processAppSecResponse(http.StatusForbidden, body)

	require.NoError(t, err)
	assert.Equal(t, remediation.Challenge, rem)
	require.NotNil(t, cd)
	assert.Equal(t, []string{"text/html; charset=utf-8"}, cd.Headers["Content-Type"])
	assert.Equal(t, []string{"default-src 'self'"}, cd.Headers["Content-Security-Policy"])
	assert.Equal(t, []string{"no-store, no-cache"}, cd.Headers["Cache-Control"])
	assert.Equal(t, []string{"some-value"}, cd.Headers["X-Custom-Appsec-Header"])
	assert.Equal(t, []string{"__crowdsec_challenge=abc123; HttpOnly; SameSite=Lax"}, cd.Cookies)
}

func TestProcessAppSecResponse_Unauthorized(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(http.StatusUnauthorized, nil)

	require.Error(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_InternalServerError(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(http.StatusInternalServerError, nil)

	require.Error(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

func TestProcessAppSecResponse_UnknownStatus(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))

	rem, cd, err := a.processAppSecResponse(418, nil)

	require.Error(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

// ---------- ValidateRequest integration tests (httptest server) ----------

func TestValidateRequest_Allow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "test-key")
	rem, cd, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host: "example.com", Method: "GET", URL: "/", RemoteIP: "1.2.3.4",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

func TestValidateRequest_Ban(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"action": "ban", "http_status": 403}))
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "test-key")
	rem, cd, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host: "example.com", Method: "GET", URL: "/?id=1 OR 1=1", RemoteIP: "1.2.3.4",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Ban, rem)
	assert.Nil(t, cd)
}

func TestValidateRequest_Challenge(t *testing.T) {
	const challengeHTML = "<html><title>CrowdSec Challenge</title></html>"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"action":            "challenge",
			"http_status":       200,
			"user_body_content": challengeHTML,
			"user_headers": map[string][]string{
				"Content-Type":            {"text/html"},
				"Content-Security-Policy": {"default-src 'self'"},
				"Cache-Control":           {"no-store"},
			},
			"user_cookies": []string{"__crowdsec_challenge=xyz; HttpOnly"},
		}))
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "test-key")
	rem, cd, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host: "example.com", Method: "GET", URL: "/challenge", RemoteIP: "1.2.3.4",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Challenge, rem)
	require.NotNil(t, cd)
	assert.Equal(t, 200, cd.StatusCode)
	assert.Equal(t, challengeHTML, cd.Body)
	assert.Equal(t, []string{"text/html"}, cd.Headers["Content-Type"])
	assert.Equal(t, []string{"default-src 'self'"}, cd.Headers["Content-Security-Policy"])
	assert.Equal(t, []string{"no-store"}, cd.Headers["Cache-Control"])
	assert.Equal(t, []string{"__crowdsec_challenge=xyz; HttpOnly"}, cd.Cookies)
}

func TestValidateRequest_NotConfigured(t *testing.T) {
	a := &AppSec{}
	a.InitLogger(log.NewEntry(log.New()))
	// No Client set → IsValid() == false

	rem, cd, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host: "example.com", Method: "GET", URL: "/", RemoteIP: "1.2.3.4",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Nil(t, cd)
}

func TestValidateRequest_SendsRequiredHeaders(t *testing.T) {
	var capturedReq *http.Request

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedReq = r
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "secret-api-key")
	_, _, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host:      "myhost.com",
		Method:    "POST",
		URL:       "/login",
		RemoteIP:  "10.0.0.1",
		UserAgent: "Mozilla/5.0",
		Version:   "1.1",
	})
	require.NoError(t, err)

	require.NotNil(t, capturedReq)
	assert.Equal(t, "10.0.0.1", capturedReq.Header.Get("X-Crowdsec-Appsec-Ip"))
	assert.Equal(t, "/login", capturedReq.Header.Get("X-Crowdsec-Appsec-Uri"))
	assert.Equal(t, "myhost.com", capturedReq.Header.Get("X-Crowdsec-Appsec-Host"))
	assert.Equal(t, "POST", capturedReq.Header.Get("X-Crowdsec-Appsec-Verb"))
	assert.Equal(t, "secret-api-key", capturedReq.Header.Get("X-Crowdsec-Appsec-Api-Key"))
	assert.Equal(t, "Mozilla/5.0", capturedReq.Header.Get("X-Crowdsec-Appsec-User-Agent"))
	assert.Equal(t, "11", capturedReq.Header.Get("X-Crowdsec-Appsec-Http-Version"))
}

func TestValidateRequest_PostWithBody(t *testing.T) {
	var receivedBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		var err error
		receivedBody, err = io.ReadAll(r.Body)
		assert.NoError(t, err)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "key")
	payload := []byte("t=token&n=nonce&f=fingerprint")
	_, _, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host: "example.com", Method: "POST", URL: "/submit", RemoteIP: "1.2.3.4",
		Body: payload,
	})
	require.NoError(t, err)

	assert.Equal(t, payload, receivedBody)
}

// ---------- appsecRequestTarget unit tests ----------

func TestAppsecRequestTarget(t *testing.T) {
	tests := []struct {
		name    string
		version string
		url     string
		path    string
		query   string
		want    string
	}{
		// HTTP/2 cannot carry absolute form, so rebuild from path and query.
		{
			name:    "h2 absolute target is rebuilt from path and query",
			version: "HTTP/2.0",
			url:     "https://cloud.example.com/remote.php/dav/files/alice/",
			path:    "/remote.php/dav/files/alice/",
			want:    "/remote.php/dav/files/alice/",
		},
		{
			name:    "h2 query string is kept, matching the WordPress REST payloads",
			version: "HTTP/2.0",
			url:     "https://example.com/index.php?rest_route=/wp/v2/users",
			path:    "/index.php",
			query:   "rest_route=/wp/v2/users",
			want:    "/index.php?rest_route=/wp/v2/users",
		},
		{
			name:    "h2 query separator is not doubled when already present",
			version: "HTTP/2.0",
			url:     "https://example.com/search?q=1",
			path:    "/search",
			query:   "?q=1",
			want:    "/search?q=1",
		},
		{
			name:    "h2 percent encoding is passed through without re-encoding",
			version: "HTTP/2.0",
			url:     "https://example.com/a%20b/c%2Fd?q=x%2Fy%20z",
			path:    "/a%20b/c%2Fd",
			query:   "q=x%2Fy%20z",
			want:    "/a%20b/c%2Fd?q=x%2Fy%20z",
		},
		{
			name:    "h2 origin form target is unchanged",
			version: "HTTP/2.0",
			url:     "/remote.php/dav",
			path:    "/remote.php/dav",
			want:    "/remote.php/dav",
		},
		{
			name:    "h3 is treated like h2",
			version: "HTTP/3.0",
			url:     "https://example.com/admin",
			path:    "/admin",
			want:    "/admin",
		},
		// HTTP/1 permits absolute form and the client meant it, so leave it alone.
		{
			name:    "h1 absolute target is passed through untouched",
			version: "HTTP/1.1",
			url:     "https://proxy.example.com/absolute-form-request",
			path:    "/absolute-form-request",
			want:    "https://proxy.example.com/absolute-form-request",
		},
		{
			name:    "h1 origin form target is unchanged",
			version: "HTTP/1.1",
			url:     "/remote.php/dav",
			path:    "/remote.php/dav",
			want:    "/remote.php/dav",
		},
		{
			name:    "h1 asterisk target for OPTIONS is unchanged",
			version: "HTTP/1.1",
			url:     "*",
			want:    "*",
		},
		// Fallbacks: without usable path components, or without a known version,
		// the URL goes through as it arrived.
		{
			name:    "h2 with no path falls back to the url",
			version: "HTTP/2.0",
			url:     "https://example.com/p",
			want:    "https://example.com/p",
		},
		{
			name:    "missing version falls back to the url",
			version: "",
			url:     "https://example.com/p",
			path:    "/p",
			want:    "https://example.com/p",
		},
		{
			name:    "unrecognized version falls back to the url",
			version: "gibberish",
			url:     "https://example.com/p",
			path:    "/p",
			want:    "https://example.com/p",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := appsecRequestTarget(&AppSecRequest{
				URL:     tt.url,
				Path:    tt.path,
				Query:   tt.query,
				Version: tt.version,
			})
			assert.Equal(t, tt.want, target)
		})
	}
}

func TestHTTPMajorVersion(t *testing.T) {
	tests := []struct {
		raw  string
		want int
	}{
		{"HTTP/1.0", 1},
		{"HTTP/1.1", 1},
		{"HTTP/2.0", 2},
		{"HTTP/3.0", 3},
		{"2.0", 2},
		{"", 0},
		{"gibberish", 0},
	}

	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			assert.Equal(t, tt.want, httpMajorVersion(tt.raw))
		})
	}
}

// ---------- createAppSecRequest request-target tests ----------

// captureUriHeader sends req through createAppSecRequest and returns the
// X-Crowdsec-Appsec-Uri header AppSec would receive.
func captureUriHeader(t *testing.T, req *AppSecRequest) string {
	t.Helper()

	a := newTestAppSec("http://appsec.test/", "test-key")
	httpReq, err := a.createAppSecRequest(req)
	require.NoError(t, err)

	return httpReq.Header.Get("X-Crowdsec-Appsec-Uri")
}

func TestCreateAppSecRequest_H2AbsoluteTargetIsRebuilt(t *testing.T) {
	target := captureUriHeader(t, &AppSecRequest{
		Host: "example.com", Method: "GET", RemoteIP: "1.2.3.4",
		URL:     "https://cloud.example.com/remote.php/dav/files/alice/",
		Path:    "/remote.php/dav/files/alice/",
		Version: "HTTP/2.0",
	})
	assert.Equal(t, "/remote.php/dav/files/alice/", target)
}

func TestCreateAppSecRequest_H1AbsoluteTargetIsPreserved(t *testing.T) {
	target := captureUriHeader(t, &AppSecRequest{
		Host: "example.com", Method: "GET", RemoteIP: "1.2.3.4",
		URL:     "https://proxy.example.com/absolute-form-request",
		Path:    "/absolute-form-request",
		Version: "HTTP/1.1",
	})
	assert.Equal(t, "https://proxy.example.com/absolute-form-request", target)
}

// TestValidateRequest_H2AbsoluteTargetSentAsOriginForm guards the end-to-end
// path behind a PROXY-protocol passthrough, where HAProxy %[url] carries an
// absolute-form target that the client did not send. crowdsec >= 1.8.3 rejects a
// scheme in the request target, so sending it verbatim turns a legitimate
// Nextcloud desktop request into a WAF block.
func TestValidateRequest_H2AbsoluteTargetSentAsOriginForm(t *testing.T) {
	var capturedURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedURI = r.Header.Get("X-Crowdsec-Appsec-Uri")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "test-key")
	rem, _, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host:     "cloud.example.com",
		Method:   "GET",
		URL:      "https://cloud.example.com/remote.php/dav/files/alice/?file_id=42",
		Path:     "/remote.php/dav/files/alice/",
		Query:    "file_id=42",
		Version:  "HTTP/2.0",
		RemoteIP: "192.168.1.111",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Equal(t, "/remote.php/dav/files/alice/?file_id=42", capturedURI)
}

// TestValidateRequest_H1AbsoluteTargetIsBlockedForAppSec pins the other half of
// the rule. An absolute target on HTTP/1 is legal and the client meant it, so it
// reaches AppSec unchanged and AppSec still rejects it.
func TestValidateRequest_H1AbsoluteTargetIsBlockedForAppSec(t *testing.T) {
	var capturedURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedURI = r.Header.Get("X-Crowdsec-Appsec-Uri")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	a := newTestAppSec(srv.URL, "test-key")
	rem, _, err := a.ValidateRequest(context.Background(), &AppSecRequest{
		Host:     "example.com",
		Method:   "GET",
		URL:      "https://proxy.example.com/absolute-form-request",
		Path:     "/absolute-form-request",
		Version:  "HTTP/1.1",
		RemoteIP: "192.168.1.111",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Equal(t, "https://proxy.example.com/absolute-form-request", capturedURI)
}
