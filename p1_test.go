package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestRewrite(t *testing.T) {
	target, _ := url.Parse("http://127.0.0.1:3000/app")
	for in, want := range map[string]string{
		"http://127.0.0.1:3000/app/x?a=1": "https://pub.example/x?a=1",
		"//localhost:3000/app":            "https://pub.example/",
		"/app/y":                          "/y",
		"https://other.example/app":       "https://other.example/app",
	} {
		req := httptest.NewRequest("GET", "http://pub.example/", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		res := &http.Response{Request: req, Header: http.Header{"Location": {in},
			"Set-Cookie": {"a=1; Domain=127.0.0.1; Path=/app; HttpOnly"}}}
		rewriteResponse(target)(res)
		if got := res.Header.Get("Location"); got != want {
			t.Fatal(in, got)
		}
		if got := res.Header.Get("Set-Cookie"); got != "a=1; Path=/; HttpOnly" {
			t.Fatal(got)
		}
	}
}

func TestBoundaryRulesAdmin(t *testing.T) {
	if under("/administrator", "/admin") || !under("/admin/x", "/admin/") || !under("/admin", "/admin") {
		t.Fatal("境界判定")
	}
	for _, bad := range []Rule{{Action: "ALLOW"}, {Action: "ALLOW", UA: "Googlebot"}, {Action: "DENY", Path: "a"}, {Action: "DENY", Path: "/a/../b"}} {
		if compileRules([]Rule{bad}) == nil {
			t.Fatal("不正なルールを受理", bad)
		}
	}
	if checkAdmin("0.0.0.0:9090", "") == nil || checkAdmin(":9090", "") == nil || checkAdmin("[::1]:9090", "") != nil {
		t.Fatal("管理ポートの制限")
	}
	h := requireToken("0123456789abcdef", http.NotFoundHandler())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 401 {
		t.Fatal("認証なしで通過")
	}
}

func TestIPv6ProxyAndCompact(t *testing.T) {
	c := defaultConfig()
	c.Trusted, _ = parseNets([]string{"::1/128", "127.0.0.1/32"})
	c.KeyFile = filepath.Join(t.TempDir(), "k")
	k := New(c, nil)
	for remote, xff := range map[string]string{"[::1]:1": "2001:db8::5", "127.0.0.1:1": "203.0.113.5"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-For", xff)
		k.realIP(r)
		if clientIP(r) != xff {
			t.Fatal(clientIP(r))
		}
	}
	k.revoked["old"], k.revoked["new"] = 1, 1<<40
	if err := k.compact(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(c.KeyFile + ".revoked"); string(b) != "new 1099511627776\n" {
		t.Fatal(string(b))
	}
}
