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

// ---------- normalizeRequestTarget unit tests ----------

func TestNormalizeRequestTarget(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "absolute form with https scheme and path",
			raw:  "https://cloud.example.com/remote.php/dav/files/alice/",
			want: "/remote.php/dav/files/alice/",
		},
		{
			name: "absolute form with http scheme",
			raw:  "http://example.com/login",
			want: "/login",
		},
		{
			name: "absolute form with port",
			raw:  "https://example.com:8443/api/v1/status",
			want: "/api/v1/status",
		},
		{
			name: "absolute form with query string",
			raw:  "https://example.com/search?q=crowdsec&page=2",
			want: "/search?q=crowdsec&page=2",
		},
		{
			name: "absolute form without path becomes slash",
			raw:  "https://example.com",
			want: "/",
		},
		{
			// Site root: scheme + authority + bare "/". Distinct from the case
			// above, which has no path at all, and this is the shape a browser
			// sends for ordinary navigation, so it is worth pinning explicitly.
			name: "absolute form with bare trailing slash becomes slash",
			raw:  "https://example.com/",
			want: "/",
		},
		{
			name: "absolute form with bare trailing slash and port becomes slash",
			raw:  "https://example.com:8443/",
			want: "/",
		},
		{
			name: "absolute form with bare trailing slash keeps query",
			raw:  "http://example.com/?file_id=42",
			want: "/?file_id=42",
		},
		{
			name: "absolute form without path keeps query",
			raw:  "https://example.com?q=1",
			want: "/?q=1",
		},
		{
			name: "uppercase scheme is lowered and path case is preserved",
			raw:  "HTTPS://Example.COM/Nextcloud/index.php/apps/files",
			want: "/Nextcloud/index.php/apps/files",
		},
		{
			name: "percent encoding in path and query is preserved",
			raw:  "https://example.com/a%20b/c%2Fd?q=x%2Fy%20z",
			want: "/a%20b/c%2Fd?q=x%2Fy%20z",
		},
		{
			name: "userinfo is dropped with the authority",
			raw:  "https://user:password@example.com/secret/path",
			want: "/secret/path",
		},
		{
			name: "empty authority keeps path",
			raw:  "https:///p",
			want: "/p",
		},
		{
			name: "matrix parameter is preserved",
			raw:  "https://example.com/p;sem",
			want: "/p;sem",
		},
		// Pass-through cases: anything that is not a scheme-prefixed hierarchical
		// URL is handed to AppSec unchanged.
		{
			name: "origin form path",
			raw:  "/remote.php/dav",
			want: "/remote.php/dav",
		},
		{
			name: "origin form root",
			raw:  "/",
			want: "/",
		},
		{
			name: "origin form with query",
			raw:  "/?id=1 OR 1=1",
			want: "/?id=1 OR 1=1",
		},
		{
			name: "asterisk form for OPTIONS",
			raw:  "*",
			want: "*",
		},
		{
			name: "empty string",
			raw:  "",
			want: "",
		},
		{
			name: "authority-relative target keeps its host",
			raw:  "//attacker.example/victim",
			want: "//attacker.example/victim",
		},
		{
			name: "triple slash is not mistaken for an authority",
			raw:  "///p",
			want: "///p",
		},
		{
			name: "opaque scheme-rest is not rewritten into a path",
			raw:  "host:80",
			want: "host:80",
		},
		{
			name: "unparseable target is passed through untouched",
			raw:  "foo/bar",
			want: "foo/bar",
		},
		{
			name: "query without path is passed through untouched",
			raw:  "?x=1",
			want: "?x=1",
		},
		{
			name: "hash stays in the path rather than becoming a fragment",
			raw:  "https://example.com/p#frag",
			want: "/p%23frag",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeRequestTarget(tt.raw))
		})
	}
}

// ---------- createAppSecRequest normalization tests ----------

// captureUriHeader sends reqURL through createAppSecRequest and returns the
// X-Crowdsec-Appsec-Uri header AppSec would receive.
func captureUriHeader(t *testing.T, reqURL string) string {
	t.Helper()

	a := newTestAppSec("http://appsec.test/", "test-key")
	httpReq, err := a.createAppSecRequest(&AppSecRequest{
		Host: "example.com", Method: "GET", URL: reqURL, RemoteIP: "1.2.3.4",
	})
	require.NoError(t, err)

	return httpReq.Header.Get("X-Crowdsec-Appsec-Uri")
}

func TestCreateAppSecRequest_AbsoluteFormIsNormalized(t *testing.T) {
	assert.Equal(t, "/remote.php/dav/files/alice/",
		captureUriHeader(t, "https://cloud.example.com/remote.php/dav/files/alice/"))
}

func TestCreateAppSecRequest_OriginFormIsUnchanged(t *testing.T) {
	assert.Equal(t, "/remote.php/dav/files/alice/",
		captureUriHeader(t, "/remote.php/dav/files/alice/"))
}

// TestValidateRequest_AbsoluteFormSentAsOriginForm guards the end-to-end path
// behind a PROXY-protocol passthrough, where HAProxy %[url] carries the client's
// absolute-form target. crowdsec >= 1.8.3 rejects a scheme in the request target,
// so sending it verbatim turns a legitimate Nextcloud desktop request into a WAF
// block.
func TestValidateRequest_AbsoluteFormSentAsOriginForm(t *testing.T) {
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
		RemoteIP: "192.168.1.111",
	})

	require.NoError(t, err)
	assert.Equal(t, remediation.Allow, rem)
	assert.Equal(t, "/remote.php/dav/files/alice/?file_id=42", capturedURI)
}
