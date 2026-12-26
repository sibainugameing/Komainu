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
