package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProxyMethodsLargeAndWebSocket(t *testing.T) {
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			c, rw, _ := w.(http.Hijacker).Hijack()
			defer c.Close()
			rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			rw.Flush()
			line, _ := rw.ReadString('\n')
			rw.WriteString(line)
			rw.Flush()
			return
		}
		b, _ := io.ReadAll(r.Body)
		io.WriteString(w, r.Method+string(b))
	}))
	defer back.Close()
	u, _ := url.Parse(back.URL)
	cfg := defaultConfig()
	cfg.Rules = []Rule{{Action: "ALLOW", Path: "/x"}}
	compileRules(cfg.Rules)
	front := httptest.NewServer(New(cfg, newProxy(u)))
	defer front.Close()
	big := strings.Repeat("a", 8<<20)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		req, _ := http.NewRequest(m, front.URL+"/x", strings.NewReader(big))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != m+big {
			t.Fatal(m, len(b))
		}
	}
	c, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET /x HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatal("upgrade 失敗", err)
	}
	io.WriteString(c, "ping\n")
	if s, _ := br.ReadString('\n'); s != "ping\n" {
		t.Fatal(s)
	}
}

func TestParallelResultAcceptedOnce(t *testing.T) {
	k, all := setup(1)
	s := all[0]
	body := string(multiply(s.x, s.y, s.n))
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/_komainu/result?id="+s.id, strings.NewReader(body))
			r.RemoteAddr = s.ip + ":1"
			w := httptest.NewRecorder()
			k.ServeHTTP(w, r)
			k.tick(time.Now())
			mu.Lock()
			defer mu.Unlock()
			if w.Code == 200 {
				ok++
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Fatal("受理回数", ok)
	}
}

func TestLogoutPersistsAndSlowAI(t *testing.T) {
	cfg := defaultConfig()
	cfg.KeyFile = t.TempDir() + "/k"
	k := New(cfg, http.NotFoundHandler())
	if err := k.loadKey(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/_komainu/logout", nil)
	w := httptest.NewRecorder()
	k.issue(w, r, &Session{ip: clientIP(r)})
	r.AddCookie(w.Result().Cookies()[0])
	k.ServeHTTP(httptest.NewRecorder(), r)
	again := New(cfg, nil)
	if err := again.loadKey(); err != nil || again.token(r) != nil {
		t.Fatal("再起動後に失効が消えた", err)
	}
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(300 * time.Millisecond) }))
	defer slow.Close()
	a := newAI(AIConfig{URL: slow.URL, Strength: "high", TimeoutMS: 50})
	req := traffic(a)
	a.flush()
	if a.Errors != 1 || a.clients[a.id(req)].score != 0 {
		t.Fatal("遅延時に判定が残った")
	}
	if a.level(100, 100) == "BLOCK" {
		t.Fatal("合成モデルで拒否した")
	}
	if bump(map[string]int{}, "a") != 1 {
		t.Fatal("bump")
	}
}

func TestSilentMemberDoesNotStall(t *testing.T) {
	k, _ := setup(3)
	for g := range k.groups {
		later := time.Now().Add(silence + time.Second)
		g.leader.result, g.leader.seen = multiply(g.leader.x, g.leader.y, g.leader.n), later
		g.members[0].result = multiply(g.members[0].x, g.members[0].y, g.members[0].n)
		k.tick(later)
		if g.entries == nil {
			t.Fatal("無応答のメンバーを待ち続けている")
		}
	}
}
