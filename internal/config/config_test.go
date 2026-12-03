package config

import "testing"

func TestHTTPForwardingRequiresExplicitOptIn(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("VPN_CORE_TOKEN", "fixture-token")
	t.Setenv("PROXY_ENABLED", "true")
	t.Setenv("PROXY_SERVER_ID", "a79fe1b8-5924-41e6-9d4e-1203e576103f")
	for _, tc := range []struct {
		value string
		want  bool
	}{{"", false}, {"false", false}, {"true", true}, {"invalid", false}} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("PROXY_HTTP_FORWARD_ENABLED", tc.value)
			cfg := Load()
			if !cfg.ProxyEnabled || cfg.ProxyHTTPForwardEnabled != tc.want {
				t.Fatalf("proxy enabled = %v, HTTP forwarding = %v; want true, %v", cfg.ProxyEnabled, cfg.ProxyHTTPForwardEnabled, tc.want)
			}
		})
	}
}

func TestAuthentikURLsFromApplicationURL(t *testing.T) {
	cfg := &Config{
		AuthentikIssuer:  "https://accounts.astian.org/application/o/midori-vpn",
		AuthentikJWKSURL: "https://accounts.astian.org/application/o/midori-vpn/jwks/",
	}

	if got := cfg.AuthentikTokenIssuer(); got != "https://accounts.astian.org/" {
		t.Fatalf("AuthentikTokenIssuer() = %q", got)
	}
	if got := cfg.AuthentikAuthorizationURL(); got != "https://accounts.astian.org/application/o/authorize/" {
		t.Fatalf("AuthentikAuthorizationURL() = %q", got)
	}
	if got := cfg.AuthentikTokenURL(); got != "https://accounts.astian.org/application/o/token/" {
		t.Fatalf("AuthentikTokenURL() = %q", got)
	}
	if got := cfg.AuthentikUserInfoURL(); got != "https://accounts.astian.org/application/o/userinfo/" {
		t.Fatalf("AuthentikUserInfoURL() = %q", got)
	}
	if got := cfg.AuthentikIntrospectionURL(); got != "https://accounts.astian.org/application/o/midori-vpn/introspect/" {
		t.Fatalf("AuthentikIntrospectionURL() = %q", got)
	}
	if got := cfg.AuthentikEndSessionURL(); got != "https://accounts.astian.org/application/o/midori-vpn/end-session/" {
		t.Fatalf("AuthentikEndSessionURL() = %q", got)
	}
	if got := cfg.AuthentikJWKSURL; got != "https://accounts.astian.org/application/o/midori-vpn/jwks/" {
		t.Fatalf("AuthentikJWKSURL = %q", got)
	}
	if got := cfg.AuthentikOrigin(); got != "https://accounts.astian.org" {
		t.Fatalf("AuthentikOrigin() = %q", got)
	}
}

func TestAuthentikIntrospectionURLOverride(t *testing.T) {
	cfg := &Config{
		AuthentikIssuer:                   "https://accounts.astian.org/application/o/midori-vpn",
		AuthentikIntrospectionURLOverride: "https://accounts.astian.org/application/o/introspect/",
	}

	if got := cfg.AuthentikIntrospectionURL(); got != "https://accounts.astian.org/application/o/introspect/" {
		t.Fatalf("AuthentikIntrospectionURL() override = %q", got)
	}
}

func TestDatabaseURLFromEnvPrefersExplicitURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://custom:secret@db.example.com:5433/customdb?sslmode=require")
	t.Setenv("POSTGRES_USER", "ignored")
	t.Setenv("POSTGRES_PASSWORD", "ignored")
	t.Setenv("POSTGRES_HOST", "ignored")
	t.Setenv("POSTGRES_PORT", "15432")
	t.Setenv("POSTGRES_DB", "ignored")
	t.Setenv("POSTGRES_SSLMODE", "disable")

	got := databaseURLFromEnv()
	want := "postgres://custom:secret@db.example.com:5433/customdb?sslmode=require"
	if got != want {
		t.Fatalf("databaseURLFromEnv() = %q, want %q", got, want)
	}
}

func TestDatabaseURLFromPostgresEnv(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("POSTGRES_USER", "vpn_user")
	t.Setenv("POSTGRES_PASSWORD", "vpn_secret")
	t.Setenv("POSTGRES_HOST", "postgres.internal")
	t.Setenv("POSTGRES_PORT", "15432")
	t.Setenv("POSTGRES_DB", "vpn_db")
	t.Setenv("POSTGRES_SSLMODE", "require")

	got := databaseURLFromEnv()
	want := "postgres://vpn_user:vpn_secret@postgres.internal:15432/vpn_db?sslmode=require"
	if got != want {
		t.Fatalf("databaseURLFromEnv() = %q, want %q", got, want)
	}
}

func TestRedisURLFromEnvPrefersExplicitURL(t *testing.T) {
	t.Setenv("REDIS_URL", "redis://:custom-secret@cache.example.com:6380/2")
	t.Setenv("REDIS_PASSWORD", "ignored")
	t.Setenv("REDIS_HOST", "ignored")
	t.Setenv("REDIS_PORT", "6379")
	t.Setenv("REDIS_DB", "0")

	got := redisURLFromEnv()
	want := "redis://:custom-secret@cache.example.com:6380/2"
	if got != want {
		t.Fatalf("redisURLFromEnv() = %q, want %q", got, want)
	}
}

func TestRedisURLFromRedisEnv(t *testing.T) {
	t.Setenv("REDIS_URL", "")
	t.Setenv("REDIS_PASSWORD", "redis_secret")
	t.Setenv("REDIS_HOST", "redis.internal")
	t.Setenv("REDIS_PORT", "6380")
	t.Setenv("REDIS_DB", "2")

	got := redisURLFromEnv()
	want := "redis://:redis_secret@redis.internal:6380/2"
	if got != want {
		t.Fatalf("redisURLFromEnv() = %q, want %q", got, want)
	}
}

func TestOriginFromURL(t *testing.T) {
	got, ok := OriginFromURL("https://vpn.astian.org/extension/callback")
	if !ok {
		t.Fatal("OriginFromURL() ok = false, want true")
	}
	if got != "https://vpn.astian.org" {
		t.Fatalf("OriginFromURL() = %q, want %q", got, "https://vpn.astian.org")
	}

	if _, ok := OriginFromURL("vpn.astian.org"); ok {
		t.Fatal("OriginFromURL() ok = true for URL without scheme")
	}
}

func TestOriginAllowed(t *testing.T) {
	tests := []struct {
		name    string
		origin  string
		allowed string
		want    bool
	}{
		{name: "exact", origin: "https://vpn.astian.org", allowed: "https://vpn.astian.org", want: true},
		{name: "legacy desktop", origin: "https://app.astian.org", allowed: "https://vpn.astian.org,https://app.astian.org", want: true},
		{name: "wildcard", origin: "https://vpn.astian.org", allowed: "https://*.astian.org", want: true},
		{name: "wrong scheme", origin: "http://vpn.astian.org", allowed: "https://*.astian.org", want: false},
		{name: "rejected", origin: "https://evil.example", allowed: "https://vpn.astian.org,https://app.astian.org", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := OriginAllowed(tt.origin, tt.allowed); got != tt.want {
				t.Fatalf("OriginAllowed() = %v, want %v", got, tt.want)
			}
		})
	}
}
