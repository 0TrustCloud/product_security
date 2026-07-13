package product_security

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SessionCookie is the standard 0Trust browser / client session cookie name.
const SessionCookie = "session_id"

// SessionStatus is the IdP /api/v1/idp/session JSON shape used by Mesh Access,
// 0Trust Shield, VPN control, and all product otrust packages.
type SessionStatus struct {
	Subject       string `json:"sub"`
	Valid         bool   `json:"valid"`
	DBSCBound     bool   `json:"dbsc_bound"`
	HardwareBound bool   `json:"hardware_bound"`
}

// SessionIDFromRequest extracts the session from cookie, Bearer, Proxy-Authorization,
// or X-0Trust-Session — same order as vpn.0trust.services / Shield (services/dbsc.go).
func SessionIDFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if c, err := r.Cookie(SessionCookie); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if v := strings.TrimSpace(h[len("Bearer "):]); v != "" {
			return v
		}
	}
	if h := r.Header.Get("Proxy-Authorization"); strings.HasPrefix(h, "Bearer ") {
		if v := strings.TrimSpace(h[len("Bearer "):]); v != "" {
			return v
		}
	}
	if t := strings.TrimSpace(r.Header.Get("X-0Trust-Session")); t != "" {
		return t
	}
	return ""
}

// ForwardDBSCHeaders copies device-bound session ceremony headers onto an
// upstream IdP / session validation request.
func ForwardDBSCHeaders(dst, src *http.Request) {
	if dst == nil || src == nil {
		return
	}
	for _, h := range []string{"Sec-Session-Response", "Sec-Session-Challenge", "Sec-Session-Id"} {
		if v := src.Header.Get(h); v != "" {
			dst.Header.Set(h, v)
		}
	}
}

// LookupDBSCSession validates the request session against the IdP session API.
// sessionBase is typically the product identity URL (https://{product}.0trust.cloud)
// or the platform CloudURL — no trailing path.
func LookupDBSCSession(sessionBase string, r *http.Request) (SessionStatus, int) {
	sid := SessionIDFromRequest(r)
	if sid == "" {
		return SessionStatus{}, http.StatusUnauthorized
	}
	base := strings.TrimRight(strings.TrimSpace(sessionBase), "/")
	if base == "" {
		return SessionStatus{}, http.StatusBadGateway
	}

	req, err := http.NewRequest(http.MethodGet, base+"/api/v1/idp/session", nil)
	if err != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: sid})
	ForwardDBSCHeaders(req, r)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return SessionStatus{}, resp.StatusCode
	}
	var st SessionStatus
	if json.Unmarshal(body, &st) != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	return st, http.StatusOK
}

// SessionIsDBSCBound is true when the IdP session is valid and hardware/device bound.
func SessionIsDBSCBound(st SessionStatus) bool {
	return st.Valid && (st.DBSCBound || st.HardwareBound)
}

// WriteDBSCRequired returns 401 JSON for API/DoH clients or redirects browsers to
// complete device bind — same contract as 0trust.services Shield / ZTNA.
func WriteDBSCRequired(w http.ResponseWriter, r *http.Request, loginBeginURL string) {
	w.Header().Set("X-0Trust-DBSC", "required")
	w.Header().Set("WWW-Authenticate", `Bearer realm="0trust", error="dbsc_required"`)
	if prefersHTML(r) && strings.TrimSpace(loginBeginURL) != "" {
		dest := loginBeginURL
		if r != nil && r.URL != nil {
			sep := "?"
			if strings.Contains(dest, "?") {
				sep = "&"
			}
			dest = dest + sep + "dbsc=required&return_to=" + url.QueryEscape(r.URL.RequestURI())
		}
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"dbsc_required","message":"DBSC device-bound session required (passkey + device bind). Sign in, complete DBSC, then retry with session_id cookie or Authorization: Bearer <session_id>."}`))
}

// WriteUnauthorizedJSON is a plain unauthenticated API denial.
func WriteUnauthorizedJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}

// RequireDBSCSession looks up the IdP session and requires DBSC binding.
// On failure it writes the appropriate response (redirect or JSON) and returns false.
//
// Trusted mesh peers (0trust.services after requireDBSCSession, or product loopback
// proxies that already enforced DBSC) may present X-0Trust-Subject + X-0Trust-DBSC:bound.
func RequireDBSCSession(w http.ResponseWriter, r *http.Request, sessionBase, loginBeginURL string) (string, bool) {
	if sub, ok := TrustedMeshIdentity(r); ok {
		return sub, true
	}
	st, code := LookupDBSCSession(sessionBase, r)
	if code == http.StatusUnauthorized || !st.Valid {
		if prefersHTML(r) && strings.TrimSpace(loginBeginURL) != "" {
			http.Redirect(w, r, loginBeginURL, http.StatusSeeOther)
			return "", false
		}
		WriteUnauthorizedJSON(w)
		return "", false
	}
	if !SessionIsDBSCBound(st) {
		WriteDBSCRequired(w, r, loginBeginURL)
		return "", false
	}
	subject := strings.TrimSpace(st.Subject)
	if subject == "" || len(subject) > 128 {
		WriteUnauthorizedJSON(w)
		return "", false
	}
	return subject, true
}

// DBSCOptions configures HTTP middleware that enforces DBSC on selected paths.
type DBSCOptions struct {
	// SessionBase is the identity plane origin for /api/v1/idp/session.
	SessionBase string
	// LoginBeginURL is used for browser redirects when DBSC is missing
	// (e.g. https://defcon.0trust.cloud/auth/login/begin or product /auth).
	LoginBeginURL string
	// ProtectPrefixes force DBSC on matching paths (e.g. "/api/", "/c/", "/dm/").
	// Empty means only requests that already present a session are gated
	// (optional soft gate) — prefer explicit prefixes for products.
	ProtectPrefixes []string
	// ExemptPrefixes skip the gate even if under a protect prefix
	// (e.g. "/auth", "/api/webhooks/", static assets).
	ExemptPrefixes []string
	// GateAllWithSession when true, any request carrying a session cookie/bearer
	// must be DBSC-bound (prevents half-bound sessions from using the app).
	GateAllWithSession bool
}

// DBSCMiddleware enforces device-bound sessions for protected routes — the same
// gate used by vpn.0trust.services / 0trust.services ZTNA and Shield.
func DBSCMiddleware(opts DBSCOptions, next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !shouldGateDBSC(opts, r) {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := RequireDBSCSession(w, r, opts.SessionBase, opts.LoginBeginURL); !ok {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func shouldGateDBSC(opts DBSCOptions, r *http.Request) bool {
	if r == nil {
		return false
	}
	path := r.URL.Path
	for _, p := range opts.ExemptPrefixes {
		if p != "" && (path == p || strings.HasPrefix(path, p)) {
			return false
		}
	}
	for _, p := range opts.ProtectPrefixes {
		if p != "" && (path == p || strings.HasPrefix(path, p)) {
			return true
		}
	}
	if opts.GateAllWithSession && SessionIDFromRequest(r) != "" {
		return true
	}
	return false
}

func prefersHTML(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Method == http.MethodConnect {
		return false
	}
	path := r.URL.Path
	if path == "/dns-query" || path == "/api/v1/dns-query" {
		return false
	}
	// fetch/XHR and product API clients want JSON, not redirects.
	if r.Header.Get("X-Requested-With") == "fetch" {
		return false
	}
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		return false
	}
	return strings.Contains(accept, "text/html")
}

// TrustedMeshIdentity reads X-0Trust-Subject only from trusted mesh/loopback peers.
// DBSC is required: X-0Trust-DBSC must be "bound" (set by 0trust.services after requireDBSCSession).
func TrustedMeshIdentity(r *http.Request, extraProxyEnvs ...string) (subject string, ok bool) {
	if !TrustedProxyRequest(r, extraProxyEnvs...) {
		return "", false
	}
	sub := strings.TrimSpace(r.Header.Get("X-0Trust-Subject"))
	if sub == "" || len(sub) > 128 {
		return "", false
	}
	if r.Header.Get("X-0Trust-DBSC") != "bound" {
		return "", false
	}
	return sub, true
}
