"""Built-in carriers for the picker. You can always type your own."""

EMOJI = [
    "🐝", "🍯", "🌻", "🐞", "🦋", "🌼", "🌷", "🌸", "🍀", "🌿",
    "😀", "😂", "🥰", "😎", "🤔", "😅", "😏", "🥹", "😤", "🤯",
    "👍", "👎", "👏", "🤝", "🙌", "🫶", "🎉", "🎂", "🔥", "💯",
    "🚀", "👀", "💀", "🎯", "🏆", "💎", "🍕", "🍔", "🌮", "🍜",
    "🍣", "🍩", "🍺", "☕", "🌈", "🌞", "🌙", "⭐", "🌊", "🐶",
    "🐱", "🦊", "🐼", "🦁", "🐧", "🐢", "🔮", "💡", "🎸", "📱",
    "📦", "🔑", "💌", "🛸",
]
LOWER = list("abcdefghijklmnopqrstuvwxyz")
UPPER = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
DIGITS = list("0123456789")

# Same list as the web picker. Some apps strip a few of these, so test first.
INVISIBLE = {
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ", "\u2060": "Word joiner",
    "\ufeff": "BOM", "\u00ad": "Soft hyphen", "\u2800": "Braille blank",
    "\u3164": "Hangul filler", "\u115f": "Hangul lead filler", "\u034f": "CGJ",
    "\u2062": "Invisible times", "\u2063": "Invisible sep", "\u200e": "LRM", "\u200f": "RLM",
}
