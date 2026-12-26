package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	aiWindow  = time.Minute
	aiClients = 10000
	aiSamples = 100
)

type AIConfig struct {
	Enabled   bool   `json:"enabled"`
	URL       string `json:"url"`
	Strength  string `json:"strength"` // monitor / low / medium / high
	TimeoutMS int    `json:"timeout_ms"`
	LogDir    string `json:"log_dir"`
	KeepDays  int    `json:"keep_days"`
}

type hit struct {
	t         time.Time
	path      uint64 // 長いパスでメモリが膨らまないようハッシュで保持
	get, lang bool
}

type client struct {
	ip     string
	finger uint64
	hits   []hit
	dirty  bool
	score  float64
	until  time.Time // この時刻まで score が有効
}

func hash(s string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(s))
	return h.Sum64()
}

// AI は行動を記録し、Python へ非同期に問い合わせる。リクエストは待たせない。
type AI struct {
	cfg            AIConfig
	secret         []byte
	mu             sync.Mutex
	clients        map[string]*client
	http           http.Client
	Errors, LastMS int64
	trained        bool // 実データで学習したモデルか
}

func newAI(c AIConfig) *AI {
	return &AI{cfg: c, secret: randBytes(32), clients: map[string]*client{},
		http: http.Client{Timeout: time.Duration(c.TimeoutMS) * time.Millisecond}}
}

// id はログ用の匿名ID。生のIPは記録しない(再起動で変わる)。
func (a *AI) id(r *http.Request) string {
	h := hmac.New(sha256.New, a.secret)
	h.Write([]byte(clientIP(r) + "\n" + r.UserAgent()))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func (a *AI) observe(r *http.Request) {
	id, now := a.id(r), time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.clients[id]
	if c == nil {
		if len(a.clients) >= aiClients {
			return
		}
		c = &client{ip: clientIP(r), finger: hash(r.UserAgent() + "\n" + r.Header.Get("Accept-Language"))}
		a.clients[id] = c
	}
	c.hits = append(c.hits, hit{now, hash(r.URL.Path), r.Method == "GET", r.Header.Get("Accept-Language") != ""})
	if len(c.hits) > aiSamples {
		c.hits = c.hits[1:]
	}
	c.dirty = true
}

// features: 回数, パス多様性, 非GET率, 言語ヘッダー欠落率, 間隔の揺らぎ, 同じ指紋のIP数
func features(h []hit, peers int) []float64 {
	paths := map[uint64]bool{}
	var post, nolang, sum, sq float64
	for i, x := range h {
		paths[x.path] = true
		if !x.get {
			post++
		}
		if !x.lang {
			nolang++
		}
		if i > 0 {
			d := x.t.Sub(h[i-1].t).Seconds()
			sum += d
			sq += d * d
		}
	}
	n, m, cv := float64(len(h)), sum/float64(len(h)-1), 0.0
	if m > 0 {
		cv = math.Sqrt(math.Max(0, sq/(n-1)-m*m)) / m
	}
	return []float64{math.Log1p(n), float64(len(paths)) / n, post / n, nolang / n, math.Min(cv, 5), math.Log1p(float64(peers))}
}

// flush は更新のあった利用者をまとめて採点する。失敗しても何も拒否しない。
func (a *AI) flush() {
	now := time.Now()
	var ids []string
	var rows [][]float64
	a.mu.Lock()
	peers := map[uint64]map[string]bool{}
	for id, c := range a.clients {
		for len(c.hits) > 0 && now.Sub(c.hits[0].t) > aiWindow {
			c.hits = c.hits[1:]
		}
		if len(c.hits) == 0 {
			if now.After(c.until) {
				delete(a.clients, id)
			}
			continue
		}
		if peers[c.finger] == nil {
			peers[c.finger] = map[string]bool{}
		}
		peers[c.finger][c.ip] = true
	}
	for id, c := range a.clients {
		if c.dirty && len(c.hits) >= 5 && len(ids) < 500 {
			c.dirty = false
			ids, rows = append(ids, id), append(rows, features(c.hits, len(peers[c.finger])))
		}
	}
	a.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	scores, err := a.ask(rows)
	a.mu.Lock()
	a.LastMS = time.Since(now).Milliseconds()
	if err != nil {
		a.Errors++
		a.mu.Unlock()
		log.Printf("ai: %v (Go単独で継続)", err)
		return
	}
	var out bytes.Buffer
	for i, id := range ids {
		if c := a.clients[id]; c != nil {
			c.score, c.until = scores[i], now.Add(aiWindow)
		}
		json.NewEncoder(&out).Encode(obj{"ts": now.Unix(), "id": id, "features": rows[i], "score": scores[i], "action": a.level(scores[i])})
	}
	a.mu.Unlock() // ファイル書き込みはロックの外
	a.write(now, out.Bytes())
}

func (a *AI) ask(rows [][]float64) ([]float64, error) {
	b, _ := json.Marshal(obj{"rows": rows})
	res, err := a.http.Post(a.cfg.URL+"/score", "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var v struct {
		Scores  []float64
		Trained bool
	}
	if err = json.NewDecoder(res.Body).Decode(&v); err != nil {
		return nil, err
	}
	if res.StatusCode != 200 || len(v.Scores) != len(rows) {
		return nil, fmt.Errorf("不正な応答 %d", res.StatusCode)
	}
	a.mu.Lock()
	a.trained = v.Trained
	a.mu.Unlock()
	return v.Scores, nil
}

// level はスコアを強度に応じた措置にする。monitor は記録のみ。
func (a *AI) level(score float64) string {
	th := map[string][2]float64{"low": {0.66, 2}, "medium": {0.63, 2}, "high": {0.58, 0.72}}
	t, ok := th[a.cfg.Strength]
	switch {
	case !ok || score < t[0]:
		return ""
	case score >= t[1] && a.trained: // 合成モデルでは拒否しない
		return "DENY"
	}
	return "DIRECT"
}

func (a *AI) action(r *http.Request) string {
	id := a.id(r)
	a.mu.Lock()
	defer a.mu.Unlock()
	if c := a.clients[id]; c != nil && time.Now().Before(c.until) {
		return a.level(c.score)
	}
	return ""
}

func (a *AI) write(now time.Time, b []byte) {
	if a.cfg.LogDir == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(a.cfg.LogDir, "ai-"+now.Format("2006-01-02")+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		log.Print(err)
		return
	}
	defer f.Close()
	f.Write(b)
	old, _ := filepath.Glob(filepath.Join(a.cfg.LogDir, "ai-*.jsonl"))
	limit := "ai-" + now.AddDate(0, 0, -a.cfg.KeepDays).Format("2006-01-02") + ".jsonl"
	for _, p := range old {
		if filepath.Base(p) < limit {
			os.Remove(p)
		}
	}
}
