package ipblocker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildIPRangeList(t *testing.T) {
	cfg := &Config{
		Whitelist: []string{
			"10.0.0.1",
			"10.0.0.0/8",
			"192.168.1.0/24",
			"2001:db8::1",
			"2001:db8::/32",
		},
	}

	whitelist, err := buildIPRangeList(cfg.Whitelist, "whitelist")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if whitelist.empty() {
		t.Fatalf("expected non-empty whitelist")
	}
}

func TestIPBlocker_AllowWhitelistOnly(t *testing.T) {
	cfg := &Config{
		Whitelist:          []string{"10.0.0.0/8"},
		Blocklist:          nil,
		TrustForwardHeader: false,
		Log:                false,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	mw, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.RemoteAddr = "10.1.2.3:5555"

	mw.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestIPBlocker_DenyOutsideWhitelist(t *testing.T) {
	cfg := &Config{
		Whitelist:          []string{"10.0.0.0/8"},
		Blocklist:          nil,
		TrustForwardHeader: false,
		Log:                false,
		DenyStatus:         403,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	mw, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.RemoteAddr = "192.168.1.10:5555"

	mw.ServeHTTP(rec, req)

	if rec.Code != 403 {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
}

func TestIPBlocker_BlocklistPrecedence(t *testing.T) {
	cfg := &Config{
		Whitelist:          []string{"10.0.0.0/8"},
		Blocklist:          []string{"10.1.2.3"},
		TrustForwardHeader: false,
		Log:                false,
		DenyStatus:         403,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	mw, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.RemoteAddr = "10.1.2.3:5555"

	mw.ServeHTTP(rec, req)

	if rec.Code != 403 {
		t.Fatalf("expected status 403, got %d", rec.Code)
	}
}

func TestIPBlocker_ForwardHeaders(t *testing.T) {
	cfg := &Config{
		Whitelist:          []string{"203.0.113.10"},
		Blocklist:          nil,
		TrustForwardHeader: true,
		Log:                false,
		DenyStatus:         403,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	mw, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.RemoteAddr = "1.1.1.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.10")

	mw.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func TestIPBlocker_ForwardedHeader(t *testing.T) {
	cfg := &Config{
		Whitelist:          []string{"2001:db8::1"},
		Blocklist:          nil,
		TrustForwardHeader: true,
		Log:                false,
		DenyStatus:         403,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	mw, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.Header.Set("Forwarded", `for="[2001:db8::1]";proto=https;by=1.1.1.1`)
	req.RemoteAddr = "1.1.1.1:1234"

	mw.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
}

func BenchmarkHeaderFirstForwardedIP(b *testing.B) {
	xff := "203.0.113.1, 203.0.113.2, 203.0.113.3"
	for i := 0; i < b.N; i++ {
		if _, ok := headerFirstForwardedIP(xff); !ok {
			b.Fatal("expected valid IP")
		}
	}
}

func BenchmarkIPBlocker_Allow(b *testing.B) {
	cfg := &Config{
		Whitelist:          []string{"10.0.0.0/8"},
		Blocklist:          []string{"10.1.2.3", "203.0.113.0/24"},
		TrustForwardHeader: false,
		Log:                false,
		DenyStatus:         403,
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// no-op
	})

	handler, err := New(context.Background(), next, cfg, "bench")
	if err != nil {
		b.Fatalf("New error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com", nil)
	req.RemoteAddr = "10.5.6.7:5555"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handler.ServeHTTP(rec, req)
	}
}
