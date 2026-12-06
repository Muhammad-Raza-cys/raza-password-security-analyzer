
import unittest

from password_analyzer import analyze_password


class TestPasswordAnalyzer(unittest.TestCase):

    def test_weak_password(self):
        result = analyze_password("qzxvbn")

        self.assertEqual(result["strength"], "Weak")
        self.assertEqual(result["score"], 1)

    def test_medium_password(self):
        result = analyze_password("Raza2026")

        self.assertEqual(result["strength"], "Medium")
        self.assertEqual(result["score"], 4)

    def test_strong_password(self):
        result = analyze_password("N7#vQ2!mLp9@xK")

        self.assertEqual(result["strength"], "Strong")
        self.assertEqual(result["score"], 5)

    def test_common_password_detection(self):
        result = analyze_password("123456")

        self.assertTrue(result["common_password"])
        self.assertEqual(result["strength"], "Weak")

    def test_predictable_word_detection(self):
        result = analyze_password("WelcomeRaza@2026")

        self.assertTrue(result["predictable_pattern"])
        self.assertEqual(result["strength"], "Weak")

    def test_entropy_exists(self):
        result = analyze_password("N7#vQ2!mLp9@xK")

        self.assertGreater(result["entropy_bits"], 0)
        self.assertEqual(result["entropy_level"], "Higher")


if __name__ == "__main__":
    unittest.main()
