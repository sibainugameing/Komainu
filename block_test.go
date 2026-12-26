package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTemporaryBlock(t *testing.T) {
	a := newAI(AIConfig{Strength: "high", Override: 90, BlockSec: 60, Scope: "session", LogDir: t.TempDir(), KeepDays: 1})
	r := httptest.NewRequest("GET", "/", nil)
	if a.level(100, 100) == "BLOCK" {
		t.Fatal("未評価モデルで拒否した")
	}
	a.trained = true
	if a.level(a.combine(0, 95, true), 95) != "BLOCK" {
		t.Fatal("AIの高判定が優先されない")
	}
	if !a.blocked(r, true) {
		t.Fatal("拒否されない")
	}
	key := a.blockKey(r)
	end := a.blocks[key][0]
	a.blocked(r, true)
	if a.blocks[key][0] != end {
		t.Fatal("期間が延長された")
	}
	if !a.unblock(key) || a.blocked(r, true) {
		t.Fatal("手動解除後すぐに再拒否された")
	}
	a.blocks[key] = [2]time.Time{}
	k := New(defaultConfig(), http.NotFoundHandler())
	a.cfg.Mode = "decoy"
	k.ai = a
	a.blocked(r, true)
	w := httptest.NewRecorder()
	if !k.defend(w, r) || w.Code != 200 {
		t.Fatal("偽データが返らない")
	}
}
