"""Unit tests for password strength and entropy analysis."""

import unittest

from secaudit.password import analyze_password, shannon_entropy


class TestPasswordAnalysis(unittest.TestCase):
    def test_empty_password(self) -> None:
        result = analyze_password("")
        self.assertEqual(result.strength, "Very Weak")
        self.assertEqual(result.score, 0)
        self.assertIn("Password is empty.", result.warnings)

    def test_common_password_flagged(self) -> None:
        result = analyze_password("password123")
        self.assertEqual(result.strength, "Very Weak")
        self.assertTrue(
            any("commonly breached" in w for w in result.warnings),
            f"Expected common password warning, got {result.warnings}",
        )

    def test_sequential_and_keyboard_walk_detected(self) -> None:
        result = analyze_password("qwerty1234abcd")
        self.assertTrue(any("keyboard-walk" in w for w in result.warnings))
        self.assertTrue(any("sequential" in w for w in result.warnings))

    def test_repeated_characters_detected(self) -> None:
        result = analyze_password("MyPasss word!99")
        self.assertTrue(any("repeated" in w for w in result.warnings))

    def test_strong_random_password(self) -> None:
        result = analyze_password("k9$Vm2!pQ8#xL4@zR7&w")
        self.assertIn(result.strength, {"Strong", "Very Strong"})
        self.assertGreaterEqual(result.score, 80)
        self.assertEqual(result.warnings, [])

    def test_shannon_entropy_monotonic(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertLess(shannon_entropy("aaaaaa"), shannon_entropy("a1b2c3"))


if __name__ == "__main__":
    unittest.main()
