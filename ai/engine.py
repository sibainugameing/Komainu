"""Komainu の AI 判定エンジン(分析のみ。判断は Go が行う)。
serve / train data.jsonl... -o m.joblib / label LOG ID normal|attack / evaluate data.jsonl... / bench"""
import argparse, json, os, random, resource, sys, time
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


def serve(path, port):
    state = {"model": fit(synthetic()), "mtime": None, "trained": False}

    def current():
        if path and os.path.exists(path) and os.path.getmtime(path) != state["mtime"]:
            state["mtime"] = os.path.getmtime(path)
            try:  # 壊れたモデルは無視して現行を使い続ける
                state["model"] = joblib.load(path)
                state["trained"] = True
            except Exception as e:
                print("model load failed:", e, file=sys.stderr)
        return state["model"]

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", 0))
                if self.path != "/score" or not 0 < size <= 1 << 20:
                    raise ValueError("bad request")
                model = current()
                rows = json.loads(self.rfile.read(size))["rows"]
                body = json.dumps({"scores": score(model, rows), "trained": state["trained"]}).encode()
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


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["serve", "train", "label", "evaluate", "bench"])
    p.add_argument("args", nargs="*")
    p.add_argument("--model")
    p.add_argument("--port", type=int, default=9100)
    p.add_argument("--threshold", type=float, default=0.63)
    p.add_argument("-o", "--out", default="model.joblib")
    a = p.parse_args()
    if a.cmd == "serve":
        serve(a.model, a.port)
    elif a.cmd == "train":
        joblib.dump(fit(training_rows(records(a.args))), a.out + ".tmp")
        os.replace(a.out + ".tmp", a.out)
    elif a.cmd == "label":  # 人が確認した結果を記録する(誤検知は normal)
        log, ident, label = a.args
        if label not in ("normal", "attack"):
            sys.exit("label は normal か attack")
        for r in records([log]):
            if r["id"] == ident:
                print(json.dumps({**r, "label": label}))
    elif a.cmd == "evaluate":
        model = joblib.load(a.model) if a.model else fit(synthetic())
        print(evaluate(model, records(a.args), a.threshold))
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
