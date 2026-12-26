import unittest

import engine

NORMAL = [3.0, 0.6, 0.05, 0.0, 1.5, 1.8]
BOT = [5.3, 1.0, 0.0, 1.0, 0.05, 0.7]


class EngineTest(unittest.TestCase):
    def test_score_and_evaluate(self):
        m = engine.fit(engine.synthetic())
        normal, bot = engine.score(m, [NORMAL, BOT])
        self.assertGreater(bot, normal)
        recs = [{"features": NORMAL, "label": "normal"}, {"features": BOT, "label": "attack"}]
        self.assertEqual(engine.evaluate(m, recs, 0.63)["recall"], 1.0)

    def test_approval_needs_separate_data(self):
        train = engine.synthetic(500)
        b = engine.bundle(train)
        same = [{"features": r, "label": "normal"} for r in train]
        attack = [{"features": [5.3 + i / 100, 1, 0, 1, .05, .7], "label": "attack"} for i in range(30)]
        engine.approve(b, same + attack, 0.65)
        self.assertFalse(b["meta"]["approved"])  # 学習と同じデータは評価に使えない
        page = engine.report(b, attack, [{"go": 80, "ai": 90}], [{"ts": 0, **b["meta"]}])
        self.assertIn("<svg", page)

    def test_rejects_bad_input(self):
        m = engine.fit(engine.synthetic(300))
        for rows in ([[1, 2]], [[float("nan")] * 6]):
            self.assertRaises(ValueError, engine.score, m, rows)
        for bad in ({"features": NORMAL}, {"features": [1], "label": "normal"}):
            self.assertRaises(ValueError, engine.training_rows, [bad] * 300)
        ok = [{"features": NORMAL, "label": "normal"}] * 200 + [{"features": BOT, "label": "attack"}]
        self.assertEqual(len(engine.training_rows(ok)), 200)


if __name__ == "__main__":
    unittest.main()
