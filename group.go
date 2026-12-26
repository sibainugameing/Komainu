package main

import (
	"math/rand/v2"
	"net"
	"time"
)

const silence = 15 * time.Second

type State int

const (
	Queued State = iota
	Working
	Passed
	Failed
)

type Session struct {
	id, ip        string
	state         State
	n             int
	x, y          Seed
	result        []byte
	group         *Group // nil なら Komainu が直接検証
	seen, expires time.Time
	judging       bool
	strict        bool
}

type Entry struct {
	s    *Session // nil はおとり
	x, y Seed
	c    []byte
}

type Group struct {
	leader             *Session
	members            []*Session // リーダーを除く
	entries            []Entry    // 非 nil ならリーダー検証中
	memberDL, leaderDL time.Time
	done               bool
}

func (k *Komainu) assign(s *Session, n int, now time.Time) {
	s.state, s.n, s.x, s.y = Working, n, randSeed(), randSeed()
	s.expires = now.Add(2 * k.cfg.Task)
}

func (k *Komainu) direct(s *Session, now time.Time) {
	k.assign(s, k.cfg.N, now)
	k.m.Direct++
}

// match は待機列からグループを作る。呼び出し側がロックを持つ。
func (k *Komainu) match(now time.Time) {
	q := k.queue[:0]
	for _, s := range k.queue {
		if s.state == Queued && now.Sub(s.seen) < k.cfg.Idle && k.sessions[s.id] == s {
			q = append(q, s)
		} else if s.state == Queued {
			delete(k.sessions, s.id)
		}
	}
	k.queue = q
	for len(k.queue) > 0 {
		waited := now.Sub(k.queue[0].expires.Add(-k.cfg.TTL)) >= k.cfg.Wait
		if len(k.queue) < 5 && !waited {
			return
		}
		// 最古の利用者を起点に、残りはランダムに選ぶ(同一IPは除外可能)。
		pick := []*Session{k.queue[0]}
		for _, i := range rand.Perm(len(k.queue) - 1) {
			s := k.queue[i+1]
			ok := true
			for _, o := range pick {
				if k.cfg.DistinctIP && subnet(o.ip) == subnet(s.ip) {
					ok = false
				}
			}
			if ok && len(pick) < 5 {
				pick = append(pick, s)
			}
		}
		if len(pick) < 5 && !waited {
			return
		}
		min := 3
		if k.cfg.PairGroup {
			min = 2
		}
		if k.cfg.NoGroup {
			min = 6
		}
		if len(pick) < min {
			pick = pick[:1]
			k.direct(pick[0], now)
		} else {
			if len(pick) > 3 { // 3〜集まった人数の間でランダム
				pick = pick[:3+rand.IntN(len(pick)-2)]
			}
			k.form(pick, now)
		}
		used := map[*Session]bool{}
		for _, s := range pick {
			used[s] = true
		}
		rest := k.queue[:0]
		for _, s := range k.queue {
			if !used[s] {
				rest = append(rest, s)
			}
		}
		k.queue = rest
	}
}

func (k *Komainu) form(pick []*Session, now time.Time) {
	li := rand.IntN(len(pick))
	g := &Group{leader: pick[li], memberDL: now.Add(k.cfg.Task), leaderDL: now.Add(2 * k.cfg.Task)}
	n := k.cfg.Sizes[len(pick)]
	for i, s := range pick {
		k.assign(s, n, now)
		s.group = g
		s.expires = now.Add(3 * k.cfg.Task)
		if i != li {
			g.members = append(g.members, s)
		}
	}
	k.groups[g] = true
	k.m.Groups++
}

// dissolve は全員を直接検証に切り替える。提出済みの計算は無駄にしない。
func (k *Komainu) dissolve(g *Group, now time.Time) {
	g.done = true
	delete(k.groups, g)
	k.m.Dissolved++
	for _, s := range append(g.members, g.leader) {
		if s.group != g || s.state != Working {
			continue
		}
		s.group = nil
		s.expires = now.Add(2 * k.cfg.Task)
		if s.result != nil {
			k.judgeDirect(s)
		}
	}
}

func (k *Komainu) judgeDirect(s *Session) {
	if s.judging {
		return
	}
	s.judging = true
	x, y, n, c := s.x, s.y, s.n, s.result
	go func() {
		ok := k.verify(x, y, n, c)
		k.mu.Lock()
		defer k.mu.Unlock()
		k.finish(s, ok)
		if !ok {
			k.strike(s.ip)
		}
	}()
}

func (k *Komainu) finish(s *Session, ok bool) {
	s.judging = false // 解除しないと期限切れでも削除されない
	s.expires = time.Now().Add(time.Minute)
	s.result, s.group = nil, nil
	s.state = Failed
	if ok {
		s.state = Passed
	}
}

// tick はタイムアウト処理と検証フェーズへの移行を行う。
func (k *Komainu) tick(now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.match(now)
	for g := range k.groups {
		if g.done || g.leader.judging {
			continue
		}
		// 閉じられた画面を期限まで待たない(計算中も2秒ごとに通知が来る)
		silent := func(s *Session) bool { return now.Sub(s.seen) > silence }
		if now.After(g.leaderDL) || silent(g.leader) || (g.leader.result == nil && now.After(g.memberDL)) {
			k.dissolve(g, now)
			continue
		}
		if g.entries != nil || g.leader.result == nil {
			continue
		}
		var ready []*Session
		missing := false
		for _, s := range g.members {
			if s.result != nil {
				ready = append(ready, s)
			} else if !silent(s) {
				missing = true
			}
		}
		if missing && !now.After(g.memberDL) {
			continue
		}
		for _, s := range g.members {
			if s.result == nil { // 期限切れ・離脱
				k.finish(s, false)
			}
		}
		g.members = ready
		if len(ready) == 0 {
			k.dissolve(g, now)
			continue
		}
		for _, s := range ready {
			g.entries = append(g.entries, Entry{s, s.x, s.y, s.result})
		}
		n := g.leader.n
		g.entries = append(g.entries, Entry{nil, randSeed(), randSeed(), decoy(n)})
		rand.Shuffle(len(g.entries), func(i, j int) { g.entries[i], g.entries[j] = g.entries[j], g.entries[i] })
	}
	for id, s := range k.sessions {
		if now.After(s.expires) && !s.judging {
			delete(k.sessions, id)
		}
	}
	for id, exp := range k.revoked {
		if now.Unix() > exp {
			delete(k.revoked, id)
		}
	}
	for ip, st := range k.strikes {
		if now.After(st.until) {
			delete(k.strikes, ip)
		}
	}
}

// audit はリーダーの判定を監査して最終判定する。ロックは持たずに呼ぶ。
func (k *Komainu) audit(g *Group, verdict []bool) {
	l := g.leader
	leaderOK := k.verify(l.x, l.y, l.n, l.result) // リーダー自身は必ず検証
	if !leaderOK {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.finish(l, false)
		k.strike(l.ip)
		l.judging = false
		k.dissolve(g, time.Now())
		return
	}
	k.mu.Lock()
	rate := k.cfg.Audit
	if time.Now().Before(k.alert) {
		rate = 1
	}
	for _, e := range g.entries {
		if e.s != nil && (k.strikes[e.s.ip].n > 0 || k.strikes[l.ip].n > 0) {
			rate = 1
		}
	}
	k.mu.Unlock()
	lie := false
	var real, approved []int
	for i, e := range g.entries {
		if e.s == nil {
			lie = lie || verdict[i] // おとりを承認した
			continue
		}
		real = append(real, i)
		if verdict[i] {
			approved = append(approved, i)
		}
	}
	checked := map[int]bool{}
	check := func(i int) {
		if _, done := checked[i]; done {
			return
		}
		e := g.entries[i]
		checked[i] = k.verify(e.x, e.y, l.n, e.c)
		if checked[i] != verdict[i] {
			lie = true
		}
	}
	forced := -1 // 承認のうち最低1件は必ず監査
	if len(approved) > 0 {
		forced = approved[rand.IntN(len(approved))]
	}
	for _, i := range real {
		if !verdict[i] || i == forced || rand.Float64() < rate {
			check(i)
		}
	}
	if lie {
		for _, i := range real {
			check(i)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, i := range real {
		e := g.entries[i]
		ok, done := checked[i]
		if !done {
			ok = verdict[i]
			k.m.Delegated++
		}
		k.finish(e.s, ok)
		if done && !ok {
			k.strike(e.s.ip)
		}
	}
	if lie {
		k.m.LeaderFaults++
		k.alert = time.Now().Add(10 * time.Minute)
		k.strike(l.ip)
	}
	k.finish(l, !lie)
	l.judging = false
	g.done = true
	delete(k.groups, g)
}

// subnet は IPv4 /24、IPv6 /64 にまとめる。
func subnet(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ip
	}
	if p.To4() != nil {
		return p.Mask(net.CIDRMask(24, 32)).String()
	}
	return p.Mask(net.CIDRMask(64, 128)).String()
}
