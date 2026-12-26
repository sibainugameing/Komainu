package main

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static/page.html
var pageHTML []byte

//go:embed static/client.js
var clientJS []byte

const cookie = "komainu"

type Config struct {
	N                     int
	Sizes                 map[int]int // グループ人数 -> 行列サイズ
	Wait, Task, Idle, TTL time.Duration
	TokenTTL              time.Duration
	Audit                 float64
	PairGroup, DistinctIP bool
	NoGroup               bool
	MaxPerIP, MaxSessions int
	Secret                []byte
}

func defaultConfig() Config {
	return Config{N: 128, Sizes: map[int]int{2: 128, 3: 128, 4: 128, 5: 128},
		Wait: 3 * time.Second, Task: 30 * time.Second, Idle: 5 * time.Second, TTL: 5 * time.Minute,
		TokenTTL: time.Hour, Audit: 0.25, DistinctIP: true, MaxPerIP: 20, MaxSessions: 5000, Secret: randBytes(32)}
}

type Metrics struct {
	Verifications, Delegated, Direct, Groups, Dissolved, LeaderFaults, Tokens int64
	VerifyNanos                                                               int64
}

type strikeInfo struct {
	n     int
	until time.Time
}

type Komainu struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[string]*Session
	queue    []*Session
	groups   map[*Group]bool
	strikes  map[string]strikeInfo
	m        Metrics
	next     http.Handler
}

func New(cfg Config, next http.Handler) *Komainu {
	return &Komainu{cfg: cfg, next: next, sessions: map[string]*Session{},
		groups: map[*Group]bool{}, strikes: map[string]strikeInfo{}}
}

// verify はロックを持たずに呼ぶ。
func (k *Komainu) verify(x, y Seed, n int, c []byte) bool {
	t := time.Now()
	ok := freivalds(x, y, n, c)
	d := time.Since(t)
	k.mu.Lock()
	k.m.Verifications++
	k.m.VerifyNanos += int64(d)
	k.mu.Unlock()
	return ok
}

func (k *Komainu) strike(ip string) {
	s := k.strikes[ip]
	k.strikes[ip] = strikeInfo{s.n + 1, time.Now().Add(10 * time.Minute)}
}

func (k *Komainu) sign(exp, ip, ua string) string {
	h := hmac.New(sha256.New, k.cfg.Secret)
	h.Write([]byte(exp + "\n" + ip + "\n" + ua))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func (k *Komainu) authorized(r *http.Request) bool {
	c, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	exp, mac, ok := strings.Cut(c.Value, ".")
	t, err := strconv.ParseInt(exp, 10, 64)
	return ok && err == nil && time.Now().Unix() < t &&
		hmac.Equal([]byte(mac), []byte(k.sign(exp, clientIP(r), r.UserAgent())))
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

type obj = map[string]any

func (k *Komainu) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, api := strings.CutPrefix(r.URL.Path, "/_komainu/")
	if !api {
		if r.URL.Path == "/robots.txt" || strings.HasPrefix(r.URL.Path, "/.well-known/") || k.authorized(r) {
			k.next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusForbidden)
		w.Write(pageHTML)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch path {
	case "client.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Write(clientJS)
	case "join":
		k.join(w, r)
	case "poll":
		k.poll(w, r)
	case "result":
		k.result(w, r)
	case "entry":
		k.entry(w, r)
	case "verdict":
		k.verdict(w, r)
	case "leave":
		k.leave(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (k *Komainu) join(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", 405)
		return
	}
	ip, now := clientIP(r), time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	same := 0
	for _, s := range k.sessions {
		if s.ip == ip && (s.state == Queued || s.state == Working) {
			same++
		}
	}
	if same >= k.cfg.MaxPerIP || len(k.sessions) >= k.cfg.MaxSessions || k.strikes[ip].n >= 5 {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	s := &Session{id: hex.EncodeToString(randBytes(16)), ip: ip, seen: now, expires: now.Add(k.cfg.TTL)}
	k.sessions[s.id] = s
	k.queue = append(k.queue, s)
	k.match(now)
	reply(w, obj{"id": s.id})
}

// session はロックを持った状態で呼ぶ。IDとIPの両方が一致する必要がある。
func (k *Komainu) session(r *http.Request) *Session {
	s := k.sessions[r.URL.Query().Get("id")]
	if s == nil || s.ip != clientIP(r) {
		return nil
	}
	s.seen = time.Now()
	return s
}

func (k *Komainu) poll(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.session(r)
	if s == nil {
		reply(w, obj{"state": "retry"})
		return
	}
	g := s.group
	switch {
	case s.state == Passed:
		delete(k.sessions, s.id) // トークンは1回だけ発行
		exp := strconv.FormatInt(time.Now().Add(k.cfg.TokenTTL).Unix(), 10)
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: exp + "." + k.sign(exp, s.ip, r.UserAgent()),
			Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil,
			MaxAge: int(k.cfg.TokenTTL.Seconds())})
		k.m.Tokens++
		reply(w, obj{"state": "ok"})
	case s.state == Failed:
		delete(k.sessions, s.id)
		reply(w, obj{"state": "fail"})
	case s.state == Queued:
		reply(w, obj{"state": "wait"})
	case s.result == nil:
		reply(w, obj{"state": "compute", "n": s.n, "x": s.x, "y": s.y, "leader": g != nil && g.leader == s})
	case g != nil && g.leader == s && g.entries != nil && !s.judging:
		list := []obj{}
		for i, e := range g.entries {
			list = append(list, obj{"slot": i, "x": e.x, "y": e.y})
		}
		reply(w, obj{"state": "verify", "n": s.n, "entries": list})
	default:
		reply(w, obj{"state": "pending"})
	}
}

func (k *Komainu) result(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST", 405)
		return
	}
	k.mu.Lock()
	s := k.session(r)
	ok := s != nil && s.state == Working && s.result == nil
	n := 0
	if ok {
		n = s.n
	}
	k.mu.Unlock()
	if !ok {
		http.Error(w, "no task", 409)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(2*n*n)))
	if err != nil || !inRange(body, n) {
		http.Error(w, "bad result", 400)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	// 読み込み中に状態が変わっていないか再確認
	if k.sessions[s.id] != s || s.state != Working || s.result != nil || s.n != n {
		http.Error(w, "no task", 409)
		return
	}
	s.result = body
	if s.group == nil {
		k.judgeDirect(s)
	}
	reply(w, obj{})
}

func (k *Komainu) entry(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	var c []byte
	s := k.session(r)
	i, err := strconv.Atoi(r.URL.Query().Get("slot"))
	if s != nil && s.group != nil && s.group.leader == s && err == nil && i >= 0 && i < len(s.group.entries) {
		c = s.group.entries[i].c
	}
	k.mu.Unlock()
	if c == nil {
		http.Error(w, "forbidden", 403)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(c)
}

func (k *Komainu) verdict(w http.ResponseWriter, r *http.Request) {
	var v []bool
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&v) != nil {
		http.Error(w, "bad verdict", 400)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.session(r)
	if s == nil || s.group == nil || s.group.leader != s || s.judging || s.group.entries == nil || len(v) != len(s.group.entries) {
		http.Error(w, "not leader", 409)
		return
	}
	s.judging = true
	go k.audit(s.group, v)
	reply(w, obj{})
}

// leave はページを閉じた利用者を即座に取り除く。
func (k *Komainu) leave(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := k.session(r)
	if s == nil || s.judging || s.state == Passed {
		return
	}
	delete(k.sessions, s.id)
	g := s.group
	s.state, s.group = Failed, nil
	if g == nil || g.done || g.leader.judging {
		return
	}
	if g.leader == s {
		k.dissolve(g, time.Now())
	} else if g.entries == nil {
		for i, m := range g.members {
			if m == s {
				g.members = append(g.members[:i], g.members[i+1:]...)
				break
			}
		}
		if len(g.members) == 0 {
			k.dissolve(g, time.Now())
		}
	}
}

// Stats は内部向け。公開ポートには出さない。
func (k *Komainu) Stats(w http.ResponseWriter, _ *http.Request) {
	k.mu.Lock()
	m := k.m
	k.mu.Unlock()
	var avg float64
	if m.Verifications > 0 {
		avg = float64(m.VerifyNanos) / float64(m.Verifications) / 1e6
	}
	reply(w, obj{"counters": m, "avg_verify_ms": avg, "verify_total_ms": float64(m.VerifyNanos) / 1e6,
		"estimated_saved_ms": avg * float64(m.Delegated)})
}

func main() {
	c := defaultConfig()
	listen := flag.String("listen", ":8080", "公開アドレス")
	admin := flag.String("metrics", "127.0.0.1:9090", "メトリクス(内部向け)")
	target := flag.String("target", "http://127.0.0.1:3000", "保護対象")
	secret := flag.String("secret", "", "トークン署名鍵(空なら起動ごとに生成)")
	group := flag.Bool("group", true, "false で全員を直接検証(比較用)")
	n := flag.Int("n", c.N, "直接検証時の行列サイズ")
	n3 := flag.Int("n3", 128, "3人時のサイズ")
	n4 := flag.Int("n4", 128, "4人時のサイズ")
	n5 := flag.Int("n5", 128, "5人時のサイズ")
	flag.DurationVar(&c.Wait, "wait", c.Wait, "グループ成立を待つ時間")
	flag.DurationVar(&c.Task, "task", c.Task, "計算の期限")
	flag.Float64Var(&c.Audit, "audit", c.Audit, "承認された結果の監査率 0〜1")
	flag.BoolVar(&c.PairGroup, "pair", false, "2人でもグループ化する")
	flag.BoolVar(&c.DistinctIP, "distinct-ip", true, "同一IPを同じグループにしない")
	flag.Parse()
	for _, v := range []int{*n, *n3, *n4, *n5} {
		if v < 8 || v > 512 {
			log.Fatal("行列サイズは 8〜512")
		}
	}
	if *secret != "" {
		c.Secret = []byte(*secret)
	}
	c.N, c.Sizes = *n, map[int]int{2: *n3, 3: *n3, 4: *n4, 5: *n5}
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" {
		log.Fatal("-target が不正です")
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(u)
		p.SetXForwarded()
		p.Out.Host = p.In.Host
		cs := p.Out.Cookies() // 認証Cookieは後段に渡さない
		p.Out.Header.Del("Cookie")
		for _, ck := range cs {
			if ck.Name != cookie {
				p.Out.AddCookie(ck)
			}
		}
	}}
	k := New(c, proxy)
	if !*group {
		k.cfg.NoGroup, k.cfg.Wait = true, 0
	}
	go func() {
		for t := range time.Tick(100 * time.Millisecond) {
			k.tick(t)
		}
	}()
	go func() { log.Fatal(http.ListenAndServe(*admin, http.HandlerFunc(k.Stats))) }()
	log.Printf("Komainu %s -> %s (metrics %s)", *listen, u, *admin)
	srv := &http.Server{Addr: *listen, Handler: k, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	log.Fatal(srv.ListenAndServe())
}
