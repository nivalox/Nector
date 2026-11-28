import unittest

from nector import encode_checked, Cipher, Layer, decode, encode, generate_key, has_hidden_data, hidden_count, key_strength, peek, visible_length
from nector.carriers import INVISIBLE
from nector.stego import byte_to_vs, extract_bytes, vs_to_byte

KEY = "c0rrect-h0rse-Battery-Staple!"
LONG = "".join(chr(33 + i % 90) for i in range(300)) + " 你好 🚀"
STRINGS = ["Hello, World!", "", "Unicode: 你好，世界", "Emoji: 🚀🔮💎", LONG]
CIPHERS = [Cipher.GCM, Cipher.GCM_SIV]


class VariationSelectors(unittest.TestCase):
    def test_all_bytes_round_trip(self):
        for b in range(256):
            self.assertEqual(vs_to_byte(ord(byte_to_vs(b))), b)

    def test_bad_byte(self):
        for bad in (-1, 256):
            with self.assertRaises(ValueError):
                byte_to_vs(bad)

    def test_counts(self):
        out = encode("ab", "hi")
        self.assertTrue(has_hidden_data(out))
        self.assertEqual(visible_length(out), 2)
        self.assertEqual(hidden_count(out), 3)
        self.assertFalse(has_hidden_data("plain"))
        self.assertIsNone(decode("plain"))


class RoundTrips(unittest.TestCase):
    def test_every_layer_cipher_spread_combo(self):
        for text in STRINGS:
            for layer in Layer:
                for key, cipher in [(None, Cipher.GCM)] + [(KEY, c) for c in CIPHERS]:
                    for spread in (False, True):
                        with self.subTest(layer=layer.name, cipher=cipher.name, key=bool(key), spread=spread):
                            out = encode("hello", text, key, cipher, layer, spread)
                            res = decode(out, key)
                            self.assertEqual(res.text, text)

    def test_carrier_preserved(self):
        self.assertTrue(encode("🐝", "x").startswith("🐝"))

    def test_empty_carrier(self):
        with self.assertRaises(ValueError):
            encode("", "x")

    def test_invisible_carriers(self):
        for ch in INVISIBLE:
            self.assertEqual(decode(encode(ch, "secret", KEY), KEY).text, "secret")


class Security(unittest.TestCase):
    def test_wrong_key(self):
        for c in CIPHERS:
            with self.assertRaises(ValueError):
                decode(encode("x", "hi", KEY, c), "nope")

    def test_missing_key(self):
        with self.assertRaises(ValueError):
            decode(encode("x", "hi", KEY))

    def test_random_nonce(self):
        self.assertNotEqual(encode("x", "hi", KEY), encode("x", "hi", KEY))

    def test_headers(self):
        self.assertEqual(peek(encode("x", "hi")), (0, 0))
        self.assertEqual(peek(encode("x", "hi", KEY, Cipher.GCM)), (0, 1))
        self.assertEqual(peek(encode("x", "hi", KEY, Cipher.GCM_SIV, Layer.HEX)), (3, 5))

    def test_retired_cipher(self):
        raw = "x" + "".join(byte_to_vs(b) for b in [0x02, 1, 2, 3])
        with self.assertRaises(ValueError):
            decode(raw, KEY)

    def test_legacy_base64_gcm(self):
        import base64
        from nector.ciphers import encrypt
        body = encrypt(base64.b64encode(b"legacy hi"), KEY, Cipher.GCM)
        old = "x" + "".join(byte_to_vs(b) for b in bytes([4]) + body)
        self.assertEqual(decode(old, KEY).text, "legacy hi")

    def test_force_cipher(self):
        out = encode("x", "hi", KEY, Cipher.GCM)
        with self.assertRaises(ValueError):
            decode(out, KEY, Cipher.GCM_SIV)


class Spread(unittest.TestCase):
    def test_keeps_byte_order(self):
        for carrier in ["ab", "hello", "abcdefghij"]:
            self.assertEqual(decode(encode(carrier, LONG, spread=True)).text, LONG)

    def test_matches_unspread_bytes(self):
        a = encode("abcde", LONG)
        b = encode("abcde", LONG, spread=True)
        self.assertEqual(extract_bytes(a), extract_bytes(b))

    def test_visible_length_unchanged(self):
        self.assertEqual(visible_length(encode("abcde", "hi", spread=True)), 5)

    def test_zwj_emoji_stays_whole(self):
        family = "👨\u200d👩\u200d👧"
        out = encode(family + "x", "secret", spread=True)
        self.assertTrue(out.startswith(family))
        self.assertEqual(decode(out).text, "secret")


class Compression(unittest.TestCase):
    def test_shrinks_long_text(self):
        text = "the same words again and again " * 20
        self.assertLess(hidden_count(encode("x", text, layer=Layer.DEFLATE)), hidden_count(encode("x", text)))

    def test_falls_back_when_not_smaller(self):
        out = encode("x", "hi", layer=Layer.DEFLATE)
        self.assertEqual(peek(out), (0, 0))
        self.assertEqual(decode(out).text, "hi")


class Checked(unittest.TestCase):
    NASTY = ["line1\nline2\n\nline4", "a\r\nb\rc", "wait \u2014 what \u2013 ok \u2026 \u201cq\u201d", "tab\there\x00nul",
             "\ufeffstarts with a bom", "heart \u2764\ufe0f", "x\u2028y\u2029z"]

    def test_newlines_dashes_and_friends(self):
        for text in self.NASTY:
            for layer in Layer:
                for key in (None, KEY):
                    with self.subTest(text=repr(text[:12]), layer=layer.name, key=bool(key)):
                        res = encode_checked("\U0001F41D", text, key, layer=layer, spread=True)
                        self.assertEqual(res.fixes, [])
                        self.assertEqual(decode(res.text, key).text, text)

    def test_broken_surrogate_is_repaired(self):
        res = encode_checked("x", "bad \ud800 char")
        self.assertEqual(len(res.fixes), 1)
        self.assertEqual(decode(res.text).text, "bad \ufffd char")


class Keys(unittest.TestCase):
    def test_generate(self):
        self.assertEqual(len(generate_key()), 32)
        self.assertEqual(len(generate_key(48)), 48)
        self.assertNotEqual(generate_key(), generate_key())

    def test_strength(self):
        self.assertLessEqual(key_strength("aaaa")[0], 10)
        self.assertGreater(key_strength(generate_key(32))[0], 80)


if __name__ == "__main__":
    unittest.main()
