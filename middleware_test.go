package product_security

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCSRFBlocksEvilOrigin(t *testing.T) {
	h := Wrap("https://bandy.chat", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/message", strings.NewReader("x=1"))
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestCSRFAllowsSameOrigin(t *testing.T) {
	h := Wrap("https://bandy.chat", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/message", strings.NewReader("x=1"))
	req.Header.Set("Origin", "https://bandy.chat")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestTrustedProxyLoopback(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:9"
	if !TrustedProxyRequest(req) {
		t.Fatal("loopback should be trusted")
	}
	req.RemoteAddr = "203.0.113.5:9"
	if TrustedProxyRequest(req) {
		t.Fatal("public peer not trusted by default")
	}
}

func TestHeaders(t *testing.T) {
	h := Wrap("https://defcon.chat", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing frame options")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "0trust.services") {
		t.Fatal("CSP should allow 0trust.services connect")
	}
}

func TestCDNAllowsLargeBodyAndCrossOrigin(t *testing.T) {
	// 2 MiB body would fail default 1 MiB cap — CDN option raises it.
	body := strings.Repeat("a", 2<<20)
	h := Middleware(Options{
		PublicOrigin:              "https://0trust.social",
		MaxBodyBytes:              70 << 20,
		CrossOriginResourcePolicy: "cross-origin",
		ServerToServerPrefixes:    []string{"/api/v1/content/upload"},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/content/upload", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("large S2S upload status %d body %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Fatalf("CORP %q", rec.Header().Get("Cross-Origin-Resource-Policy"))
	}
}

func TestProductCDNUploadPathAutoRaisesBodyLimit(t *testing.T) {
	body := strings.Repeat("b", 2<<20)
	h := Wrap("https://williwaw.app", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/cdn/upload", strings.NewReader(body))
	req.Header.Set("Origin", "https://williwaw.app")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("product /api/cdn/upload status %d body %q", rec.Code, rec.Body.String())
	}
}
