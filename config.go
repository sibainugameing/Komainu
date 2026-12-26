package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

type Limit struct {
	Path      string `json:"path"`
	PerMinute int    `json:"per_minute"`
}

type File struct {
	TrustedProxies []string `json:"trusted_proxies"`
	Priority       []string `json:"priority"` // "crawlers", "rules" の評価順
	Rules          []Rule   `json:"rules"`
	RateLimits     []Limit  `json:"rate_limits"`
	Crawlers       struct {
		Deny  []string `json:"deny"` // User-Agent に含まれる名前
		Allow []struct {
			UA   string   `json:"ua"`
			CIDR []string `json:"cidr"`
		} `json:"allow"`
	} `json:"crawlers"`
	AI AIConfig `json:"ai"`
}

//go:embed komainu.example.json
var exampleConfig []byte

// writeExample は既存ファイルを上書きしない。
func writeExample(name string) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(exampleConfig)
	return err
}

func (c *Config) loadFile(name string) error {
	b, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	f := File{Priority: []string{"crawlers", "rules"}, AI: AIConfig{URL: "http://127.0.0.1:9100", Strength: "monitor", TimeoutMS: 500, KeepDays: 14}}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return err
	}
	var crawlers []Rule
	for _, n := range f.Crawlers.Deny {
		if n == "" {
			return fmt.Errorf("crawlers.deny に空文字は指定できない")
		}
		crawlers = append(crawlers, Rule{Action: "DENY", UA: "(?i)" + regexp.QuoteMeta(n)})
	}
	for _, a := range f.Crawlers.Allow {
		if a.UA == "" || len(a.CIDR) == 0 {
			return fmt.Errorf("crawlers.allow には ua と cidr の両方が必要")
		}
		crawlers = append(crawlers, Rule{Action: "ALLOW", UA: "(?i)" + regexp.QuoteMeta(a.UA), CIDR: a.CIDR})
	}
	groups := map[string][]Rule{"crawlers": crawlers, "rules": f.Rules}
	if len(f.Priority) != 2 || f.Priority[0] == f.Priority[1] || (f.Priority[0] != "rules" && f.Priority[0] != "crawlers") || (f.Priority[1] != "rules" && f.Priority[1] != "crawlers") {
		return fmt.Errorf("priority は crawlers と rules を1回ずつ指定")
	}
	rules := append(append([]Rule{}, groups[f.Priority[0]]...), groups[f.Priority[1]]...)
	if err := compileRules(rules); err != nil {
		return err
	}
	for _, l := range f.RateLimits {
		if !strings.HasPrefix(l.Path, "/") || l.PerMinute < 1 {
			return fmt.Errorf("rate_limits: path は / 始まり、per_minute は1以上")
		}
	}
	nets, err := parseNets(f.TrustedProxies)
	if err != nil {
		return err
	}
	u, err := url.Parse(f.AI.URL)
	if err != nil || u.Scheme != "http" || !loopback(u.Hostname()) {
		return fmt.Errorf("ai.url はローカルの http のみ")
	}
	switch f.AI.Strength {
	case "monitor", "low", "medium", "high":
	default:
		return fmt.Errorf("ai.strength は monitor / low / medium / high")
	}
	if f.AI.TimeoutMS < 10 || f.AI.TimeoutMS > 10000 || f.AI.KeepDays < 1 {
		return fmt.Errorf("ai.timeout_ms は 10〜10000、keep_days は1以上")
	}
	if f.AI.LogDir != "" {
		if err := os.MkdirAll(f.AI.LogDir, 0700); err != nil {
			return err
		}
	}
	c.Rules, c.Limits, c.AI = append(rules, c.Rules...), f.RateLimits, f.AI
	c.Trusted = append(c.Trusted, nets...)
	return nil
}

// decide の優先順位: ルールの DENY/ALLOW > AI > ルールの GROUP/DIRECT。AI は厳しくする方向のみ。
func (k *Komainu) decide(r *http.Request, p string) string {
	a := k.policy(r, p)
	if k.ai == nil || a == "ALLOW" || a == "DENY" {
		return a
	}
	if x := k.ai.action(r); x != "" {
		return x
	}
	return a
}

// overLimit はパスごとのIP単位の1分間制限。
func (k *Komainu) overLimit(r *http.Request) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if m := time.Now().Unix() / 60; m != k.minute {
		k.minute, k.counts = m, map[string]int{}
	}
	over := false
	p := path.Clean("/" + r.URL.Path) // //login や /a/../login で回避させない
	for i, l := range k.cfg.Limits {
		if under(p, l.Path) {
			over = bump(k.counts, fmt.Sprint(i, " ", limitKey(clientIP(r)))) > l.PerMinute || over
		}
	}
	return over
}
