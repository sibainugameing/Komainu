package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"sync"
	"testing"
	"time"
)

func TestNoLeakAfterDirect(t *testing.T) {
	k, all := setup(1)
	s := all[0]
	k.mu.Lock()
	s.result = multiply(s.x, s.y, s.n)
	k.judgeDirect(s)
	k.mu.Unlock()
	time.Sleep(200 * time.Millisecond)
	k.tick(time.Now().Add(time.Hour))
	if len(k.sessions) != 0 {
		t.Fatal("セッションが残っている")
	}
}

func TestLeaderLeaves(t *testing.T) {
	k, all := setup(3)
	var l *Session
	for g := range k.groups {
		l = g.leader
	}
	r := httptest.NewRequest("POST", "/_komainu/leave?id="+l.id, nil)
	r.RemoteAddr = l.ip + ":1"
	k.ServeHTTP(httptest.NewRecorder(), r)
	for _, s := range all {
		if s != l && (s.group != nil || s.state != Working) {
			t.Fatal("直接検証に移っていない")
		}
	}
}

func TestConcurrentJoinAndProxyIP(t *testing.T) {
	c := defaultConfig()
	c.Trusted, _ = parseNets([]string{"10.0.0.0/8"})
	k := New(c, http.NotFoundHandler())
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/_komainu/join", nil))
			k.tick(time.Now())
		}()
	}
	wg.Wait()
	for _, from := range []struct{ remote, want string }{{"10.0.0.1:1", "203.0.113.9"}, {"198.51.100.1:1", "198.51.100.1"}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = from.remote
		r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
		k.realIP(r)
		if clientIP(r) != from.want {
			t.Fatal("IP判定", clientIP(r))
		}
	}
}

func TestPolicyTokenAndConfig(t *testing.T) {
	c := defaultConfig()
	c.Rules = []Rule{{Action: "DIRECT", Path: "/admin"}, {Action: "DENY", UA: "badbot"}}
	if err := compileRules(c.Rules); err != nil {
		t.Fatal(err)
	}
	k := New(c, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	k.issue(rec, r, &Session{ip: clientIP(r)})
	ck := rec.Result().Cookies()[0]
	get := func(p, ua string) int {
		q := httptest.NewRequest("GET", p, nil)
		q.Header.Set("User-Agent", ua)
		q.AddCookie(ck)
		w := httptest.NewRecorder()
		k.ServeHTTP(w, q)
		return w.Code
	}
	if get("/", "") != 200 || get("//admin", "") != 403 || get("/", "badbot") != 403 {
		t.Fatal("ポリシー")
	}
	r.AddCookie(ck)
	if err := k.revoke(k.token(r)[2]); err != nil || get("/", "") != 403 {
		t.Fatal("失効できない")
	}
	for _, bad := range []float64{-1, 2} {
		c.Audit = bad
		if c.validate() == nil {
			t.Fatal("不正な監査率を受理")
		}
	}
}

func TestJSMatchesGo(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node がない")
	}
	out, err := exec.Command("node", "-e", `const c=require('./static/client.js');process.stdout.write(Buffer.from(c.multiply([1,2,3,4],[4294967295,7,8,9],40).buffer))`).Output()
	if err != nil || !bytes.Equal(out, multiply(Seed{1, 2, 3, 4}, Seed{4294967295, 7, 8, 9}, 40)) {
		t.Fatal("JSとGoが不一致", err)
	}
}
