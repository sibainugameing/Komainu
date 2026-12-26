"""Komainu の AI 判定エンジン(分析のみ。判断は Go が行う)。
serve / train / label / evaluate / report / bench"""
import argparse, glob, hashlib, html, json, os, random, resource, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

N = 6  # ai.go の features と同じ順序


def synthetic(n=4000):
    """初期モデル用の仮の「通常アクセス」。実データではないので運用前に再学習する。"""
    r = random.Random(1)
    return [[np.log1p(r.randint(5, 60)), r.uniform(.2, 1), r.uniform(0, .15), r.uniform(0, .02),
             r.uniform(.6, 3), np.log1p(r.randint(1, 20))] for _ in range(n)]


def fit(rows):
    return IsolationForest(n_estimators=100, random_state=1).fit(np.array(rows))


def score(model, rows):
    x = np.array(rows, dtype=float)
    if x.ndim != 2 or x.shape[1] != N or len(x) > 500 or not np.isfinite(x).all():
        raise ValueError("bad rows")
    return (-model.score_samples(x)).tolist()


def valid(r):
    f = r.get("features")
    return (r.get("label") in ("normal", "attack") and isinstance(f, list) and len(f) == N
            and all(type(v) in (int, float) and np.isfinite(v) and v >= 0 for v in f))


def training_rows(recs):
    """学習は normal ラベルだけ。ラベルなし・壊れた行があれば中止する。"""
    recs = list(recs)
    if not all(valid(r) for r in recs):
        raise ValueError("ラベル(normal/attack)か features が不正な行があります")
    rows = [r["features"] for r in recs if r["label"] == "normal"]
    if len(rows) < 200:
        raise ValueError("normal が200件以上必要")
    return rows


def evaluate(model, recs, threshold):
    recs = [r for r in recs if valid(r)]
    flagged = [s >= threshold for s in score(model, [r["features"] for r in recs])] if recs else []
    c = lambda label, f: sum(r["label"] == label and x == f for r, x in zip(recs, flagged))
    tp, fn, fp, tn = c("attack", True), c("attack", False), c("normal", True), c("normal", False)
    return {"precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None}


NAMES = ["回数", "パス多様性", "非GET率", "言語ヘッダー欠落", "間隔の揺らぎ", "同指紋IP数"]


def bundle(rows):
    x = np.array(rows, dtype=float)
    return {"model": fit(rows), "mean": x.mean(0), "std": x.std(0) + .05,
            "meta": {"version": time.strftime("%Y%m%d-%H%M%S"), "trained_at": int(time.time()), "n_train": len(rows),
                     "approved": False}, "seen": {key(r) for r in rows}}


def key(row):
    return hashlib.sha256(json.dumps([round(float(v), 6) for v in row]).encode()).hexdigest()


def reasons(b, row):
    z = (np.array(row) - b["mean"]) / b["std"]
    return [f"{NAMES[i]}が{'高い' if z[i] > 0 else '低い'}" for i in np.argsort(-abs(z))[:2] if abs(z[i]) > 2]


def approve(b, recs, threshold):
    """学習と重ならない評価データで合格したモデルだけに拒否権限を与える。"""
    recs = [r for r in recs if valid(r) and key(r["features"]) not in b["seen"]]
    e = evaluate(b["model"], recs, threshold)
    e.update(normal=sum(r["label"] == "normal" for r in recs), attack=sum(r["label"] == "attack" for r in recs))
    b["meta"]["eval"] = e
    b["meta"]["approved"] = bool(e["normal"] >= 100 and e["attack"] >= 20 and e["false_positive_rate"] <= .01
                                 and e["recall"] >= .5)
    return e


def note(path, b):
    with open(path + ".history.jsonl", "a") as f:
        f.write(json.dumps({"ts": int(time.time()), **b["meta"]}) + "\n")


def save(path, b):
    joblib.dump(b, path + ".tmp")
    os.replace(path + ".tmp", path)
    note(path, b)


def serve(path, port):
    state = {"b": bundle(synthetic()), "mtime": None}

    def current():
        if path and os.path.exists(path) and os.path.getmtime(path) != state["mtime"]:
            state["mtime"] = os.path.getmtime(path)
            try:  # 壊れたモデルは無視して現行を使い続ける
                new = joblib.load(path)
                score(new["model"], synthetic(2))
                state["b"] = new
            except Exception as e:
                print("model load failed:", e, file=sys.stderr)
        return state["b"]

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", 0))
                if self.path != "/score" or not 0 < size <= 1 << 20:
                    raise ValueError("bad request")
                b = current()
                rows = json.loads(self.rfile.read(size))["rows"]
                body = json.dumps({"scores": score(b["model"], rows), "reasons": [reasons(b, r) for r in rows],
                                   "trained": b["meta"]["approved"]}).encode()
                self.send_response(200)
            except Exception:
                body = b"{}"
                self.send_response(400)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def records(files):
    for name in files:
        with open(name) as f:
            for line in f:
                yield json.loads(line)


def histogram(groups):
    """AIの値(0〜1)の分布を棒グラフ(SVG)にする。"""
    out = ""
    for name, values in groups.items():
        counts = np.histogram(values, bins=20, range=(.3, .8))[0]
        top = max(counts.max(), 1)
        bars = "".join(f'<rect x="{i * 16}" y="{80 - 80 * c / top}" width="14" height="{80 * c / top}"/>'
                       for i, c in enumerate(counts))
        out += f"<h3>{name} ({len(values)}件)</h3><svg width='320' height='80'>{bars}</svg>"
    return out


def table(rows):
    return "<table border=1>" + "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows) + "</table>"


def report(b, data, logs, history):
    recs = [r for r in data if valid(r)]
    groups = {k: [r["features"] for r in recs if r["label"] == k] for k in ("normal", "attack")}
    page = "<!doctype html><meta charset=utf-8><title>Komainu AI</title><h1>Komainu AI レポート</h1>"
    page += "<h2>モデル</h2>" + table(b["meta"].items())
    page += "<h2>分布(左0.3〜右0.8)</h2>" + histogram(
        {k: score(b["model"], v[-500:]) if v else [] for k, v in groups.items()})
    rows = (groups["attack"] or synthetic(200))[-500:]
    base = np.array(score(b["model"], rows))
    imp = []
    for i, name in enumerate(NAMES):
        x = np.array(rows, dtype=float)
        x[:, i] = b["mean"][i]
        imp.append((name, round(float(np.mean(base - score(b["model"], x))), 4)))
    page += "<h2>特徴量の重要度(平均値に置換した時のスコア低下)</h2>" + table(sorted(imp, key=lambda t: -t[1]))
    page += "<h2>学習・評価の履歴(誤検知率 / 見逃し率)</h2>" + table(
        [("日時", "版", "学習件数", "誤検知率", "見逃し率", "合格")] +
        [(time.strftime("%F %T", time.localtime(h["ts"])), h["version"], h["n_train"],
          h.get("eval", {}).get("false_positive_rate"),
          None if h.get("eval", {}).get("recall") is None else round(1 - h["eval"]["recall"], 4), h["approved"])
         for h in history])
    cmp = {}
    for r in logs:
        k = (r.get("go", 0) >= 50, r.get("ai", 0) >= 50)
        cmp[k] = cmp.get(k, 0) + 1
    page += "<h2>実通信のGo・AI比較(50以上を不審)</h2>" + table(
        [("Go不審", "AI不審", "件数")] + [(g, a, n) for (g, a), n in sorted(cmp.items())])
    return page


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["serve", "train", "label", "evaluate", "report", "bench"])
    p.add_argument("args", nargs="*")
    p.add_argument("--model")
    p.add_argument("--logs", default="logs/ai-*.jsonl")
    p.add_argument("--port", type=int, default=9100)
    p.add_argument("--threshold", type=float, default=0.65)
    p.add_argument("-o", "--out")
    a = p.parse_args()
    model = a.model or "model.joblib"
    if a.cmd == "serve":
        serve(a.model, a.port)
    elif a.cmd == "train":
        save(a.out or model, bundle(training_rows(records(a.args))))
    elif a.cmd == "label":  # 人が確認した結果を記録する(誤検知は normal)
        log, ident, label = a.args
        if label not in ("normal", "attack"):
            sys.exit("label は normal か attack")
        for r in records([log]):
            if r["id"] == ident:
                print(json.dumps({**r, "label": label, "added_at": int(time.time())}))
    elif a.cmd == "evaluate":
        b = joblib.load(model)
        print(approve(b, records(a.args), a.threshold), "approved:", b["meta"]["approved"])
        save(model, b)
    elif a.cmd == "report":
        history = list(records([model + ".history.jsonl"])) if os.path.exists(model + ".history.jsonl") else []
        b = joblib.load(model) if os.path.exists(model) else bundle(synthetic())
        with open(a.out or "report.html", "w") as f:
            f.write(report(b, list(records(a.args)), list(records(glob.glob(a.logs))), history))
    else:
        model, rows = fit(synthetic()), synthetic(500)
        t = time.perf_counter()
        for _ in range(20):
            score(model, rows)
        print(f"batch500: {(time.perf_counter() - t) * 50:.1f} ms, maxrss: {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB")
        print("bot score:", round(score(model, [[np.log1p(200), 1, 0, 1, .05, np.log1p(1)]])[0], 3),
              "normal:", round(score(model, [[np.log1p(20), .6, .05, 0, 1.5, np.log1p(5)]])[0], 3))


if __name__ == "__main__":
    main()
