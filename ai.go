package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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
	Override  int    `json:"override_score"` // AIがこれ以上ならGoの判定より優先
	BlockSec  int    `json:"block_seconds"`  // 一時拒否の長さ(最大3600)
	Scope     string `json:"block_scope"`    // session / ip
	Mode      string `json:"block_mode"`     // deny / decoy
	DelayMS   int    `json:"delay_ms"`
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
	score  float64 // AIのBot度 0〜100
	why    []string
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
	trained        bool                    // 実データの評価に合格したモデルか
	blocks         map[string][2]time.Time // 拒否の終了時刻, 再拒否禁止の終了時刻
}

func newAI(c AIConfig) *AI {
	return &AI{cfg: c, secret: randBytes(32), clients: map[string]*client{}, blocks: map[string][2]time.Time{},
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
	var gos []int
	var gwhy [][]string
	a.mu.Lock()
	for key, b := range a.blocks {
		if now.After(b[1]) {
			delete(a.blocks, key)
		}
	}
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
			f := features(c.hits, len(peers[c.finger]))
			g, w := goScore(f, "-", true)
			ids, rows, gos, gwhy = append(ids, id), append(rows, f), append(gos, g), append(gwhy, w)
		}
	}
	a.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	scores, why, err := a.ask(rows)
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
		ai := botness(scores[i])
		if c := a.clients[id]; c != nil {
			c.score, c.why, c.until = float64(ai), why[i], now.Add(aiWindow)
		}
		total := a.combine(gos[i], ai, true)
		json.NewEncoder(&out).Encode(obj{"ts": now.Unix(), "id": id, "features": rows[i], "ai": ai, "go": gos[i],
			"total": total, "action": a.level(total, ai), "ai_reasons": why[i], "go_reasons": gwhy[i]})
	}
	a.mu.Unlock() // ファイル書き込みはロックの外
	a.write("ai", now, out.Bytes())
}

func (a *AI) ask(rows [][]float64) ([]float64, [][]string, error) {
	b, _ := json.Marshal(obj{"rows": rows})
	res, err := a.http.Post(a.cfg.URL+"/score", "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	var v struct {
		Scores  []float64
		Reasons [][]string
		Trained bool
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&v); err != nil {
		return nil, nil, err
	}
	if res.StatusCode != 200 || len(v.Scores) != len(rows) || len(v.Reasons) != len(rows) {
		return nil, nil, fmt.Errorf("不正な応答 %d", res.StatusCode)
	}
	same := len(rows) >= 20
	for _, s := range v.Scores {
		if !(s >= 0 && s <= 1) {
			return nil, nil, fmt.Errorf("異常なスコア %v", s)
		}
		same = same && s == v.Scores[0]
	}
	if same {
		return nil, nil, fmt.Errorf("全件が同じスコア(モデル異常の疑い)")
	}
	a.mu.Lock()
	a.trained = v.Trained
	a.mu.Unlock()
	return v.Scores, v.Reasons, nil
}

// botness は Isolation Forest の値(0.45〜0.70)を 0〜100 に換算する。
func botness(raw float64) int { return int(math.Round(math.Max(0, math.Min(100, (raw-0.45)*400)))) }

// goScore は固定ルールによる Bot度と理由。ua="-" はヘッダー由来の項目を省く。
func goScore(f []float64, ua string, lang bool) (score int, why []string) {
	add := func(ok bool, n int, reason string) {
		if ok {
			score += n
			why = append(why, reason)
		}
	}
	add(ua == "", 30, "User-Agentなし")
	add(toolUA.MatchString(ua), 40, "自動化ツールのUser-Agent")
	add(!lang || (f != nil && f[3] > 0.9), 30, "Accept-Languageなし")
	add(f != nil && f[0] > math.Log1p(60), 20, "高頻度")
	add(f != nil && f[0] > math.Log1p(10) && f[4] < 0.2, 20, "間隔が機械的")
	return min(score, 100), why
}

var toolUA = regexp.MustCompile(`(?i)curl|wget|python|scrapy|go-http|headless`)

func (a *AI) combine(g, ai int, known bool) int {
	switch {
	case !known:
		return g
	case ai >= a.cfg.Override && a.trained:
		return ai
	}
	return (6*g + 4*ai) / 10
}

// level: monitor は記録のみ。BLOCK は high かつ評価合格モデルかつAIが非常に高い場合だけ。
func (a *AI) level(total, ai int) string {
	s := a.cfg.Strength
	switch {
	case s == "monitor":
		return ""
	case s == "high" && a.trained && ai >= a.cfg.Override && total >= a.cfg.Override:
		return "BLOCK"
	case s == "high" && total >= 80:
		return "ISOLATE"
	case s != "low" && total >= 70:
		return "DELAY"
	case total >= 70 || (s != "low" && total >= 50):
		return "DIRECT"
	}
	return ""
}

func (a *AI) assess(r *http.Request) string {
	id := a.id(r)
	a.mu.Lock()
	defer a.mu.Unlock()
	var f []float64
	ai, known := 0, false
	if c := a.clients[id]; c != nil {
		if len(c.hits) >= 5 {
			f = features(c.hits, 1)
		}
		ai, known = int(c.score), time.Now().Before(c.until)
	}
	g, _ := goScore(f, r.UserAgent(), r.Header.Get("Accept-Language") != "")
	return a.level(a.combine(g, ai, known), ai)
}

func (a *AI) blockKey(r *http.Request) string {
	if a.cfg.Scope == "ip" {
		return "ip:" + limitKey(clientIP(r))
	}
	return a.id(r)
}

// blocked は拒否中かを返し、必要なら拒否を開始する。期間は延長せず、解除後は同じ長さの猶予を置く。
func (a *AI) blocked(r *http.Request, start bool) bool {
	key, now := a.blockKey(r), time.Now()
	a.mu.Lock()
	b, seen := a.blocks[key]
	if now.Before(b[0]) || !start || now.Before(b[1]) || (!seen && len(a.blocks) >= 1000) {
		a.mu.Unlock()
		return now.Before(b[0])
	}
	d := time.Duration(a.cfg.BlockSec) * time.Second
	a.blocks[key] = [2]time.Time{now.Add(d), now.Add(2 * d)}
	a.mu.Unlock()
	a.event("block", key)
	return true
}

func (a *AI) unblock(key string) bool {
	a.mu.Lock()
	b, ok := a.blocks[key]
	if ok {
		a.blocks[key] = [2]time.Time{{}, b[1]}
	}
	a.mu.Unlock()
	if ok {
		a.event("unblock", key)
	}
	return ok
}

func (a *AI) event(what, key string) {
	now := time.Now()
	b, _ := json.Marshal(obj{"ts": now.Unix(), "event": what, "id": key, "seconds": a.cfg.BlockSec})
	a.write("block", now, append(b, '\n'))
}

func (a *AI) write(kind string, now time.Time, b []byte) {
	if a.cfg.LogDir == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(a.cfg.LogDir, kind+"-"+now.Format("2006-01-02")+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		log.Print(err)
		return
	}
	defer f.Close()
	f.Write(b)
	old, _ := filepath.Glob(filepath.Join(a.cfg.LogDir, kind+"-*.jsonl"))
	limit := kind + "-" + now.AddDate(0, 0, -a.cfg.KeepDays).Format("2006-01-02") + ".jsonl"
	for _, p := range old {
		if filepath.Base(p) < limit {
			os.Remove(p)
		}
	}
}
