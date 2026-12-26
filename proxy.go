package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func loopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}

// internal は u が保護対象(内部アドレス)を指すかを判定する。
func internal(u, target *url.URL) bool {
	same := strings.EqualFold(u.Hostname(), target.Hostname()) || (loopback(u.Hostname()) && loopback(target.Hostname()))
	q := *u
	if q.Scheme == "" {
		q.Scheme = target.Scheme
	}
	_, a, _ := net.SplitHostPort(hostPort(&q))
	_, b, _ := net.SplitHostPort(hostPort(target))
	return same && a == b
}

func stripBase(p, base string) string {
	base = strings.TrimSuffix(base, "/")
	if base != "" && (p == base || strings.HasPrefix(p, base+"/")) {
		if p = p[len(base):]; p == "" {
			return "/"
		}
	}
	return p
}

// dropDomain は、後段自身かその親ドメインの指定で、公開ホストには使えないものを判定する。
// 削除するとCookieは公開ホスト限定になる。無関係なドメインは触らない(ブラウザが拒否する)。
func dropDomain(domain, backend, public string) bool {
	norm := func(s string) string { return strings.ToLower(strings.Trim(s, ".")) }
	d, b := norm(domain), norm(backend)
	if h, _, err := net.SplitHostPort(public); err == nil {
		public = h
	}
	pub := norm(public)
	if pub == d || (net.ParseIP(pub) == nil && strings.HasSuffix(pub, "."+d)) {
		return false
	}
	return b == d || (net.ParseIP(b) == nil && strings.HasSuffix(b, "."+d)) || (loopback(d) && loopback(b))
}

// adminServer は低速なリクエストに占有されないよう期限を設定する。
func adminServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
}

// rewriteResponse はヘッダー内の内部アドレスを公開側に置き換える(本文は対象外)。
func rewriteResponse(target *url.URL) func(*http.Response) error {
	return func(res *http.Response) error {
		for _, name := range []string{"Location", "Content-Location"} {
			u, err := url.Parse(res.Header.Get(name))
			if res.Header.Get(name) == "" || err != nil {
				continue
			}
			if u.Host != "" {
				if !internal(u, target) {
					continue
				}
				u.Scheme, u.Host, u.User = res.Request.Header.Get("X-Forwarded-Proto"), res.Request.Host, nil
			}
			// %2F などを保つため、エンコードされたままのパスを扱う。
			old := u.EscapedPath()
			if esc := stripBase(old, target.EscapedPath()); esc != old && strings.HasPrefix(old, "/") {
				if u.Host == "" { // //host と解釈される外部リダイレクトを防ぐ
					esc = "/" + strings.TrimLeft(esc, "/")
				}
				if dec, err := url.PathUnescape(esc); err == nil {
					u.Path, u.RawPath = dec, esc
				}
			} else if u.Host == "" {
				continue // 変更不要なら元の値のまま
			}
			res.Header.Set(name, u.String())
		}
		cookies := res.Header.Values("Set-Cookie")
		res.Header.Del("Set-Cookie")
		for _, c := range cookies {
			var keep []string
			for i, part := range strings.Split(c, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
				if i > 0 && strings.EqualFold(k, "Domain") {
					if dropDomain(v, target.Hostname(), res.Request.Host) {
						continue // 公開ホスト限定のCookieにする
					}
				}
				if i > 0 && strings.EqualFold(k, "Path") {
					part = " Path=" + stripBase(v, target.Path)
				}
				keep = append(keep, part)
			}
			res.Header.Add("Set-Cookie", strings.Join(keep, ";"))
		}
		for _, h := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Backend-Server", "Via"} {
			res.Header.Del(h)
		}
		return nil
	}
}

func proxyError(w http.ResponseWriter, _ *http.Request, err error) {
	log.Printf("proxy: %v", err) // 詳細はログにだけ残す
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

// checkAdmin はループバック以外で公開する場合にトークンを必須にする。
func checkAdmin(addr, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if token != "" && len(token) < 16 {
		return errors.New("KOMAINU_ADMIN_TOKEN は16文字以上")
	}
	if token == "" && !loopback(host) {
		return errors.New("管理ポートを外部公開するには KOMAINU_ADMIN_TOKEN が必要")
	}
	return nil
}

func requireToken(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token != "" && r.URL.Path != "/healthz" &&
			subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// compact は期限切れを除いて失効リストを書き直す。
func (k *Komainu) compact() error {
	if k.cfg.KeyFile == "" {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	var b strings.Builder
	for id, exp := range k.revoked {
		if exp <= time.Now().Unix() {
			delete(k.revoked, id)
			continue
		}
		fmt.Fprintln(&b, id, exp)
	}
	file := k.cfg.KeyFile + ".revoked"
	if err := os.WriteFile(file+".tmp", []byte(b.String()), 0600); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}
