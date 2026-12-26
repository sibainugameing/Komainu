package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Rule struct {
	Action  string            `json:"action"` // ALLOW / GROUP / DIRECT / DENY
	Path    string            `json:"path"`   // 前方一致
	UA      string            `json:"ua"`     // 正規表現
	CIDR    []string          `json:"cidr"`
	Headers map[string]string `json:"headers"` // 名前: 正規表現
	ua      *regexp.Regexp
	nets    []*net.IPNet
	hdr     map[string]*regexp.Regexp
}

func parseNets(list []string) (out []*net.IPNet, err error) {
	for _, s := range list {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return
}

func contains(nets []*net.IPNet, ip string) bool {
	p := net.ParseIP(ip)
	for _, n := range nets {
		if p != nil && n.Contains(p) {
			return true
		}
	}
	return false
}

func compileRules(rules []Rule) (err error) {
	for i := range rules {
		r := &rules[i]
		switch r.Action {
		case "ALLOW", "GROUP", "DIRECT", "DENY":
		default:
			return fmt.Errorf("rule %d: 不明な action %q", i, r.Action)
		}
		if r.Path != "" && (!strings.HasPrefix(r.Path, "/") || path.Clean(r.Path) != strings.TrimSuffix(r.Path, "/") && r.Path != "/") {
			return fmt.Errorf("rule %d: path は / で始まる正規化済みの値にする", i)
		}
		if r.Action == "ALLOW" && len(r.CIDR) == 0 && (r.UA != "" || len(r.Headers) > 0 || r.Path == "" || r.Path == "/") {
			return fmt.Errorf("rule %d: この ALLOW には cidr が必要(自己申告は信用しない)", i)
		}
		if r.ua, err = regexp.Compile(r.UA); err != nil {
			return
		}
		if r.nets, err = parseNets(r.CIDR); err != nil {
			return
		}
		r.hdr = map[string]*regexp.Regexp{}
		for k, v := range r.Headers {
			if r.hdr[k], err = regexp.Compile(v); err != nil {
				return
			}
		}
	}
	return
}

// under はパス区切り単位で一致を判定する(/admin は /administrator に一致しない)。
func under(p, rule string) bool {
	rule = strings.TrimSuffix(rule, "/")
	return rule == "" || p == rule || strings.HasPrefix(p, rule+"/")
}

// policy は最初に一致したルールを返す。指定した条件はすべて満たす必要がある。
func (k *Komainu) policy(r *http.Request, p string) string {
	clean := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
next:
	for _, x := range k.cfg.Rules {
		if !under(clean, x.Path) || !x.ua.MatchString(r.UserAgent()) || (len(x.nets) > 0 && !contains(x.nets, clientIP(r))) {
			continue
		}
		for name, re := range x.hdr {
			if !re.MatchString(r.Header.Get(name)) {
				continue next
			}
		}
		return x.Action
	}
	if p == "/robots.txt" || strings.HasPrefix(clean, "/.well-known/") {
		return "ALLOW"
	}
	return "GROUP"
}

// realIP は信頼するプロキシからの接続に限り X-Forwarded-* を採用する。
func (k *Komainu) realIP(r *http.Request) {
	https := r.TLS != nil
	ip := clientIP(r)
	if contains(k.cfg.Trusted, ip) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0 && contains(k.cfg.Trusted, ip); i-- {
			h := net.ParseIP(strings.TrimSpace(hops[i]))
			if h == nil {
				break
			}
			ip = h.String()
		}
		https = https || r.Header.Get("X-Forwarded-Proto") == "https"
		r.RemoteAddr = net.JoinHostPort(ip, "0")
	}
	r.Header.Del("X-Komainu-Https")
	if https {
		r.Header.Set("X-Komainu-Https", "1")
	}
}

const tableMax = 20000

// bump は表が満杯なら新しいキーを超過扱いにする(メモリ上限を優先)。
func bump(m map[string]int, key string) int {
	if _, ok := m[key]; !ok && len(m) >= tableMax {
		return int(^uint(0) >> 1)
	}
	m[key]++
	return m[key]
}

// limitKey は IPv6 を /64 にまとめる(アドレス使い捨て対策)。
func limitKey(ip string) string {
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		return subnet(ip)
	}
	return ip
}

// limited はIPごとの1秒あたりの回数制限。
func (k *Komainu) limited(ip string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := time.Now().Unix(); now != k.window {
		k.window, k.hits = now, map[string]int{}
	}
	return bump(k.hits, limitKey(ip)) > k.cfg.Rate
}

func (k *Komainu) issue(w http.ResponseWriter, r *http.Request, s *Session) {
	level := "g"
	if s.group == nil && s.strict {
		level = "d"
	}
	body := fmt.Sprintf("%d.%s.%s", time.Now().Add(k.cfg.TokenTTL).Unix(), level, hex.EncodeToString(randBytes(12)))
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: body + "." + k.sign(body, s.ip, r.UserAgent()),
		Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: r.Header.Get("X-Komainu-Https") == "1",
		MaxAge: int(k.cfg.TokenTTL.Seconds())})
	k.m.Tokens++
}

// token は有効なトークンの [期限, レベル, ID] を返す。
func (k *Komainu) token(r *http.Request) []string {
	c, err := r.Cookie(cookie)
	if err != nil {
		return nil
	}
	f := strings.Split(c.Value, ".")
	if len(f) != 4 || !hmac.Equal([]byte(f[3]), []byte(k.sign(strings.Join(f[:3], "."), clientIP(r), r.UserAgent()))) {
		return nil
	}
	exp, err := strconv.ParseInt(f[0], 10, 64)
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, gone := k.revoked[f[2]]; gone || err != nil || time.Now().Unix() >= exp {
		return nil
	}
	return f[:3]
}

func (k *Komainu) revoke(id string) error {
	exp := time.Now().Add(k.cfg.TokenTTL).Unix()
	k.mu.Lock()
	defer k.mu.Unlock()
	k.revoked[id] = exp
	if k.cfg.KeyFile == "" {
		return nil
	}
	f, err := os.OpenFile(k.cfg.KeyFile+".revoked", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, id, exp)
	return err
}

// loadKey は署名鍵を読み込み、無ければ作成する。失効リストも復元する。
func (k *Komainu) loadKey() error {
	b, err := os.ReadFile(k.cfg.KeyFile)
	if errors.Is(err, os.ErrNotExist) {
		b = randBytes(32)
		err = os.WriteFile(k.cfg.KeyFile, b, 0600)
	}
	if err != nil {
		return err
	}
	if len(b) < 32 {
		return errors.New("署名鍵は32バイト以上必要")
	}
	k.cfg.Secret = b
	f, err := os.Open(k.cfg.KeyFile + ".revoked")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		var id string
		var exp int64
		if _, err := fmt.Sscan(s.Text(), &id, &exp); err == nil && exp > time.Now().Unix() {
			k.revoked[id] = exp
		}
	}
	return nil
}

func loadRules(file string) (rules []Rule, err error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // 綴り間違いで条件が消えるのを防ぐ
	if err = dec.Decode(&rules); err != nil {
		return nil, err
	}
	return rules, compileRules(rules)
}

func (c Config) validate() error {
	if !(c.Audit >= 0 && c.Audit <= 1) {
		return errors.New("audit は 0〜1")
	}
	if c.Wait < 0 || c.Task < time.Second || c.TokenTTL < time.Second || c.Rate < 5 || c.MaxQueue < 5 || c.MaxSessions < 5 || c.MaxPerIP < 1 {
		return errors.New("時間または上限値が不正(max-mem が小さすぎないかも確認)")
	}
	for _, n := range []int{c.N, c.Sizes[2], c.Sizes[3], c.Sizes[4], c.Sizes[5]} {
		if n < 8 || n > 512 {
			return errors.New("行列サイズは 8〜512")
		}
	}
	return nil
}

// Admin は内部向け。公開ポートには出さない。
func (k *Komainu) Admin(backend string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", k.Stats)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		c, err := net.DialTimeout("tcp", backend, time.Second)
		if err != nil {
			http.Error(w, "backend unavailable", 503)
			return
		}
		c.Close()
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		k.mu.Lock()
		defer k.mu.Unlock()
		m := k.m
		if k.ai != nil {
			k.ai.mu.Lock()
			fmt.Fprintf(w, "komainu_ai_errors_total %d\nkomainu_ai_last_batch_ms %d\n", k.ai.Errors, k.ai.LastMS)
			k.ai.mu.Unlock()
		}
		for _, x := range []struct {
			n string
			v float64
		}{{"verifications_total", float64(m.Verifications)}, {"delegated_total", float64(m.Delegated)},
			{"direct_total", float64(m.Direct)}, {"groups_total", float64(m.Groups)}, {"leader_faults_total", float64(m.LeaderFaults)},
			{"tokens_total", float64(m.Tokens)}, {"verify_seconds_total", float64(m.VerifyNanos) / 1e9},
			{"sessions", float64(len(k.sessions))}, {"queue", float64(len(k.queue))}} {
			fmt.Fprintf(w, "komainu_%s %g\n", x.n, x.v)
		}
	})
	mux.HandleFunc("/blocks", func(w http.ResponseWriter, _ *http.Request) {
		list := obj{}
		if k.ai != nil {
			k.ai.mu.Lock()
			for key, b := range k.ai.blocks {
				if time.Now().Before(b[0]) {
					list[key] = b[0].Unix()
				}
			}
			k.ai.mu.Unlock()
		}
		reply(w, list)
	})
	mux.HandleFunc("/unblock", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Komainu-Admin") == "" || k.ai == nil || !k.ai.unblock(r.URL.Query().Get("id")) {
			http.Error(w, "not found", 404)
		}
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		// 独自ヘッダー必須: ブラウザ経由のCSRFを防ぐ
		if r.Method != http.MethodPost || r.Header.Get("X-Komainu-Admin") == "" || r.URL.Query().Get("id") == "" || strings.ContainsAny(r.URL.Query().Get("id"), " \n") {
			http.Error(w, "bad request", 400)
			return
		}
		if err := k.revoke(r.URL.Query().Get("id")); err != nil {
			http.Error(w, err.Error(), 500)
		}
	})
	return mux
}
