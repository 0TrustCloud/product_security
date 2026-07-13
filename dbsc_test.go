package product_security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionIDFromRequestOrder(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: "cookie-sid"})
	req.Header.Set("Authorization", "Bearer bearer-sid")
	if got := SessionIDFromRequest(req); got != "cookie-sid" {
		t.Fatalf("cookie first: got %q", got)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("X-0Trust-Session", "hdr-sid")
	if got := SessionIDFromRequest(req2); got != "hdr-sid" {
		t.Fatalf("header: got %q", got)
	}
}

func TestSessionIsDBSCBound(t *testing.T) {
	if SessionIsDBSCBound(SessionStatus{Valid: true}) {
		t.Fatal("valid without bind must fail")
	}
	if !SessionIsDBSCBound(SessionStatus{Valid: true, DBSCBound: true}) {
		t.Fatal("dbsc_bound must pass")
	}
	if !SessionIsDBSCBound(SessionStatus{Valid: true, HardwareBound: true}) {
		t.Fatal("hardware_bound must pass")
	}
}

func TestWriteDBSCRequiredJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/message", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "fetch")
	WriteDBSCRequired(rec, req, "https://example/auth/login/begin")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", rec.Code)
	}
	if rec.Header().Get("X-0Trust-DBSC") != "required" {
		t.Fatal("missing X-0Trust-DBSC required header")
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "dbsc_required" {
		t.Fatalf("body %v", body)
	}
}

func TestTrustedMeshIdentityRequiresDBSC(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:9"
	req.Header.Set("X-0Trust-Subject", "alice")
	if _, ok := TrustedMeshIdentity(req); ok {
		t.Fatal("subject without X-0Trust-DBSC=bound must be rejected")
	}
	req.Header.Set("X-0Trust-DBSC", "bound")
	sub, ok := TrustedMeshIdentity(req)
	if !ok || sub != "alice" {
		t.Fatalf("got %q %v", sub, ok)
	}
}

func TestDBSCMiddlewareProtectsAPI(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := DBSCMiddleware(DBSCOptions{
		SessionBase:     "http://127.0.0.1:1", // unreachable — forces fail closed
		LoginBeginURL:   "https://example/auth",
		ProtectPrefixes: []string{"/api/"},
		ExemptPrefixes:  []string{"/api/webhooks/"},
	}, inner)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/message", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "fetch")
	// no session
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d", rec.Code)
	}

	// exempt webhook
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/webhooks/x", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("webhook exempt got %d", rec2.Code)
	}
}
