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
	"os"
	"runtime"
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
	MaxQueue, Rate        int
	Trusted               []*net.IPNet
	Rules                 []Rule
	KeyFile               string
	Limits                []Limit
	AI                    AIConfig
}

func defaultConfig() Config {
	return Config{N: 256, Sizes: map[int]int{2: 256, 3: 256, 4: 256, 5: 256},
		Wait: 3 * time.Second, Task: 90 * time.Second, Idle: 5 * time.Second, TTL: 5 * time.Minute,
		TokenTTL: time.Hour, Audit: 0.5, DistinctIP: true, MaxPerIP: 20, MaxSessions: 5000, Secret: randBytes(32), MaxQueue: 1000, Rate: 50}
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
	sem      chan struct{}
	hits     map[string]int
	window   int64
	revoked  map[string]int64
	alert    time.Time
	ai       *AI
	minute   int64
	counts   map[string]int
}

func New(cfg Config, next http.Handler) *Komainu {
	return &Komainu{cfg: cfg, next: next, sessions: map[string]*Session{},
		groups: map[*Group]bool{}, strikes: map[string]strikeInfo{},
		sem: make(chan struct{}, runtime.NumCPU()), hits: map[string]int{}, revoked: map[string]int64{}}
}

// verify はロックを持たずに呼ぶ。
func (k *Komainu) verify(x, y Seed, n int, c []byte) bool {
	k.sem <- struct{}{}
	defer func() { <-k.sem }()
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
	k.realIP(r)
	path, api := strings.CutPrefix(r.URL.Path, "/_komainu/")
	if !api {
		if len(k.cfg.Limits) > 0 && k.overLimit(r) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", 429)
			return
		}
		if k.ai != nil {
			k.ai.observe(r)
		}
		action := k.decide(r, r.URL.Path)
		if k.ai != nil && action != "ALLOW" && action != "DENY" && k.defend(w, r) {
			return
		}
		t := k.token(r)
		switch {
		case action == "DENY":
			http.Error(w, "forbidden", 403)
		case action == "ALLOW" || (t != nil && (action != "DIRECT" || t[1] == "d")):
			k.next.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			w.Write(pageHTML)
		}
		return
	}
	// 本体の読み取り期限はKomainuのAPIにだけ設ける
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
	if k.limited(clientIP(r)) {
		http.Error(w, "rate limited", 429)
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
	case "logout":
		if t := k.token(r); t != nil && r.Method == http.MethodPost && r.Header.Get("Sec-Fetch-Site") != "cross-site" {
			if err := k.revoke(t[2]); err != nil {
				log.Print(err)
			}
		}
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
	action := k.decide(r, r.URL.Query().Get("path"))
	if action == "DENY" || (k.ai != nil && action != "ALLOW" && k.ai.blocked(r, false)) {
		http.Error(w, "forbidden", 403)
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	same := 0
	for _, s := range k.sessions {
		if s.ip == ip && (s.state == Queued || s.state == Working) {
			same++
		}
	}
	if same >= k.cfg.MaxPerIP || len(k.sessions) >= k.cfg.MaxSessions || k.strikes[ip].n >= 5 || len(k.queue) >= k.cfg.MaxQueue {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	s := &Session{id: hex.EncodeToString(randBytes(16)), ip: ip, seen: now, expires: now.Add(k.cfg.TTL)}
	k.sessions[s.id] = s
	if s.strict = action == "DIRECT" || k.strikes[ip].n > 0; s.strict {
		k.direct(s, now)
		if k.ai != nil && k.ai.assess(r) == "ISOLATE" {
			s.n = min(512, s.n*3/2) // 隔離: 組に入れず、重い課題を全件検証
		}
	} else {
		k.queue = append(k.queue, s)
		k.match(now)
	}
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
		k.issue(w, r, s)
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
	flag.StringVar(&c.KeyFile, "key-file", "komainu.key", "署名鍵ファイル(無ければ作成)")
	trusted := flag.String("trusted", "", "信頼する前段プロキシのCIDR(カンマ区切り)")
	policy := flag.String("policy", "", "ルールのJSONファイル")
	flag.IntVar(&c.MaxPerIP, "max-per-ip", c.MaxPerIP, "IPごとの同時認証数")
	flag.IntVar(&c.Rate, "rate", c.Rate, "IPごとの毎秒API回数")
	flag.IntVar(&c.MaxQueue, "max-queue", c.MaxQueue, "待機列の上限")
	maxMem := flag.Int("max-mem", 512, "計算結果に使うメモリ上限の目安(MB)")
	group := flag.Bool("group", true, "false で全員を直接検証(比較用)")
	n := flag.Int("n", c.N, "直接検証時の行列サイズ")
	n3 := flag.Int("n3", c.N, "3人時のサイズ")
	n4 := flag.Int("n4", c.N, "4人時のサイズ")
	n5 := flag.Int("n5", c.N, "5人時のサイズ")
	flag.DurationVar(&c.Wait, "wait", c.Wait, "グループ成立を待つ時間")
	flag.DurationVar(&c.Task, "task", c.Task, "計算の期限")
	flag.Float64Var(&c.Audit, "audit", c.Audit, "承認された結果の監査率 0〜1")
	flag.BoolVar(&c.PairGroup, "pair", false, "2人でもグループ化する")
	flag.BoolVar(&c.DistinctIP, "distinct-ip", true, "同一IPを同じグループにしない")
	configFile := flag.String("config", "", "設定ファイル(JSON)")
	check := flag.Bool("check-config", false, "設定を検証して終了")
	initConfig := flag.String("init-config", "", "設定ファイルの雛形を書き出して終了")
	flag.Parse()
	if *initConfig != "" {
		if err := writeExample(*initConfig); err != nil {
			log.Fatal(err)
		}
		return
	}
	c.N, c.Sizes = *n, map[int]int{2: *n3, 3: *n3, 4: *n4, 5: *n5}
	biggest := max(*n, *n3, *n4, *n5, 8)
	c.MaxSessions = min(c.MaxSessions, (*maxMem<<20)/(4*biggest*biggest))
	if err := c.validate(); err != nil {
		log.Fatal(err)
	}
	var err error
	if c.Trusted, err = parseNets(strings.Split(*trusted, ",")); err != nil {
		log.Fatal(err)
	}
	if *policy != "" {
		if c.Rules, err = loadRules(*policy); err != nil {
			log.Fatal(err)
		}
	}
	if *configFile != "" {
		if err := c.loadFile(*configFile); err != nil {
			log.Fatal("config: ", err)
		}
	}
	if *check {
		log.Print("設定は正常です")
		return
	}
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" {
		log.Fatal("-target が不正です")
	}
	proxy := newProxy(u)
	token := os.Getenv("KOMAINU_ADMIN_TOKEN")
	if err := checkAdmin(*admin, token); err != nil {
		log.Fatal(err)
	}
	k := New(c, proxy)
	if err := k.loadKey(); err != nil {
		log.Fatal(err)
	}
	if err := k.compact(); err != nil {
		log.Fatal(err)
	}
	go func() {
		for range time.Tick(time.Hour) {
			if err := k.compact(); err != nil {
				log.Print(err)
			}
		}
	}()
	if c.AI.Enabled {
		k.ai = newAI(c.AI)
		go func() {
			for range time.Tick(2 * time.Second) {
				k.ai.flush()
			}
		}()
	}
	if !*group {
		k.cfg.NoGroup, k.cfg.Wait = true, 0
	}
	go func() {
		for t := range time.Tick(100 * time.Millisecond) {
			k.tick(t)
		}
	}()
	go func() { log.Fatal(adminServer(*admin, requireToken(token, k.Admin(hostPort(u)))).ListenAndServe()) }()
	log.Printf("Komainu %s -> %s (metrics %s)", *listen, u, *admin)
	srv := &http.Server{Addr: *listen, Handler: k, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 32 << 10, IdleTimeout: time.Minute}
	log.Fatal(srv.ListenAndServe())
}

// hostPort は readyz の接続先。ポート省略時はスキームの既定値を使う。
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func newProxy(u *url.URL) *httputil.ReverseProxy {
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(u)
		p.SetXForwarded()
		if p.In.Header.Get("X-Komainu-Https") == "1" {
			p.Out.Header.Set("X-Forwarded-Proto", "https")
		}
		p.Out.Header.Del("X-Komainu-Https")
		p.Out.Host = p.In.Host
		cs := p.Out.Cookies() // 認証Cookieは後段に渡さない
		p.Out.Header.Del("Cookie")
		for _, ck := range cs {
			if ck.Name != cookie {
				p.Out.AddCookie(ck)
			}
		}
	}}
	proxy.ModifyResponse, proxy.ErrorHandler = rewriteResponse(u), proxyError
	return proxy
}
