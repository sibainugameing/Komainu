package main

import (
	"net/http"
	"testing"
	"time"
)

func TestFreivalds(t *testing.T) {
	x, y := randSeed(), randSeed()
	c := multiply(x, y, 64)
	if !freivalds(x, y, 64, c) {
		t.Fatal("正しい結果を拒否")
	}
	c[100] ^= 1
	if freivalds(x, y, 64, c) || freivalds(x, y, 64, decoy(64)) || freivalds(x, y, 64, c[:10]) {
		t.Fatal("不正な結果を受理")
	}
}

func setup(users int) (*Komainu, []*Session) {
	c := defaultConfig()
	c.N, c.Sizes, c.Wait, c.Audit = 16, map[int]int{2: 16, 3: 16, 4: 16, 5: 16}, 0, 0
	k := New(c, http.NotFoundHandler())
	now := time.Now()
	var all []*Session
	for i := 0; i < users; i++ {
		id := string(rune('a' + i))
		s := &Session{id: id, ip: id, seen: now, expires: now.Add(c.TTL)}
		k.sessions[id], all = s, append(all, s)
		k.queue = append(k.queue, s)
	}
	k.tick(now)
	return k, all
}

// run はグループの計算を行い、lead の判定で監査する。
func run(k *Komainu, bad func(*Session, *Group) bool, lead func(Entry, bool) bool) *Group {
	var g *Group
	for x := range k.groups {
		g = x
	}
	for _, s := range append([]*Session{g.leader}, g.members...) {
		s.result = multiply(s.x, s.y, s.n)
		if bad != nil && bad(s, g) {
			s.result = decoy(s.n)
		}
	}
	k.tick(time.Now())
	v := make([]bool, len(g.entries))
	for i, e := range g.entries {
		v[i] = lead(e, freivalds(e.x, e.y, g.leader.n, e.c))
	}
	g.leader.judging = true
	k.audit(g, v)
	return g
}

func honest(_ Entry, ok bool) bool { return ok }

func TestGroups(t *testing.T) {
	for _, n := range []int{3, 4, 5} {
		k, all := setup(n)
		if k.m.Groups != 1 {
			t.Fatal("グループ未成立", n)
		}
		g := run(k, nil, honest)
		for _, s := range append(g.members, g.leader) {
			if s.state != Passed {
				t.Fatal("正常な利用者が不合格", n, len(all))
			}
		}
	}
}

func TestCheaters(t *testing.T) {
	// 不正メンバーは不合格、他は合格
	k, _ := setup(3)
	var cheat *Session
	run(k, func(s *Session, g *Group) bool {
		if s == g.members[0] {
			cheat = s
			return true
		}
		return false
	}, honest)
	if cheat.state != Failed || k.m.LeaderFaults != 0 {
		t.Fatal("不正メンバーを検出できない")
	}
	// 全承認・全否認するリーダーは不合格、正常なメンバーは合格
	for _, answer := range []bool{true, false} {
		k, _ = setup(5)
		g := run(k, nil, func(Entry, bool) bool { return answer })
		if g.leader.state != Failed || k.m.LeaderFaults != 1 {
			t.Fatal("不正リーダーを検出できない", answer)
		}
		for _, s := range g.members {
			if s.state != Passed {
				t.Fatal("被害メンバーが不合格")
			}
		}
	}
}

func TestSmallAndTimeout(t *testing.T) {
	for _, n := range []int{1, 2} {
		k, _ := setup(n)
		for i := 0; i < 2; i++ {
			k.tick(time.Now())
		}
		if k.m.Groups != 0 || int(k.m.Direct) != n {
			t.Fatal("少人数は直接検証のはず", n, k.m.Direct)
		}
	}
	k, all := setup(3)
	k.tick(time.Now().Add(k.cfg.Task + time.Second)) // 誰も提出しない
	for _, s := range all {
		if s.group != nil || s.state != Working {
			t.Fatal("解散して直接検証へ移るはず")
		}
	}
}

func TestNoGroup(t *testing.T) {
	k, _ := setup(0)
	k.cfg.NoGroup = true
	now := time.Now()
	for _, id := range []string{"a", "b", "c"} {
		s := &Session{id: id, ip: id, seen: now, expires: now.Add(k.cfg.TTL)}
		k.sessions[id] = s
		k.queue = append(k.queue, s)
	}
	for i := 0; i < 3; i++ {
		k.tick(now)
	}
	if k.m.Groups != 0 || k.m.Direct != 3 {
		t.Fatal("比較モードでグループが作られた", k.m.Groups, k.m.Direct)
	}
}

func BenchmarkFreivalds128(b *testing.B) {
	x, y := randSeed(), randSeed()
	c := multiply(x, y, 128)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		freivalds(x, y, 128, c)
	}
}

func BenchmarkRecompute128(b *testing.B) {
	x, y := randSeed(), randSeed()
	for i := 0; i < b.N; i++ {
		multiply(x, y, 128)
	}
}
