package main

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"
)

func traffic(a *AI) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for i := 0; i < 200; i++ {
		r.URL.Path = "/p" + time.Duration(i).String()
		a.observe(r)
	}
	return r
}

func TestAIDownKeepsProxy(t *testing.T) {
	k := New(defaultConfig(), http.NotFoundHandler())
	k.ai = newAI(AIConfig{URL: "http://127.0.0.1:1", Strength: "high", TimeoutMS: 100})
	r := traffic(k.ai)
	k.ai.flush()
	if k.ai.Errors != 1 || k.decide(r, "/") != "DIRECT" {
		t.Fatal("AI停止時にGo単独で動かない")
	}
}

func TestAIEngine(t *testing.T) {
	if exec.Command("python3", "-c", "import sklearn").Run() != nil {
		t.Skip("scikit-learn がない")
	}
	cmd := exec.Command("python3", "ai/engine.py", "serve", "--port", "9188")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	a := newAI(AIConfig{URL: "http://127.0.0.1:9188", Strength: "medium", TimeoutMS: 2000, LogDir: t.TempDir(), KeepDays: 1})
	var r *http.Request
	for i := 0; i < 100; i++ {
		time.Sleep(200 * time.Millisecond)
		r = traffic(a)
		a.flush()
		if a.assess(r) != "" {
			return
		}
	}
	t.Fatal("機械的なアクセスを検出できない", a.Errors)
}

func TestConfigFileAndLimit(t *testing.T) {
	c := defaultConfig()
	if err := c.loadFile("komainu.example.json"); err != nil {
		t.Fatal(err)
	}
	c.AI.LogDir = ""
	k := New(c, http.NotFoundHandler())
	r := httptest.NewRequest("GET", "/login", nil)
	for i := 0; i < 10; i++ {
		if k.overLimit(r) {
			t.Fatal("早すぎる制限")
		}
	}
	r.Header.Set("User-Agent", "gptbot/1.0")
	if !k.overLimit(r) || k.decide(r, "/") != "DENY" {
		t.Fatal("制限またはクローラー拒否が効かない")
	}
}
