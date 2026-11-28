"""Command line interface. Run with `python -m nector`."""
from __future__ import annotations

import argparse
import sys
import textwrap

from . import carriers
from .ciphers import LABELS, Cipher
from .keys import generate_key, key_strength
from .layers import Layer
from .stego import decode, encode_checked, hidden_count, peek, visible_length

CIPHER_NAMES = {"gcm": Cipher.GCM, "gcm-siv": Cipher.GCM_SIV}
LAYER_NAMES = {l.name.lower(): l for l in Layer}


def ask(prompt: str) -> str:
    return input(f"  {prompt}").strip()


def pick(items: list[str], columns: int = 10) -> str | None:
    for i, item in enumerate(items, 1):
        print(f"{i:>3} {item}", end="\n" if i % columns == 0 else "  ")
    print()
    choice = ask("Number (Enter to skip): ")
    return items[int(choice) - 1] if choice.isdigit() and 0 < int(choice) <= len(items) else None


def choose_carrier() -> str:
    menu = {"1": ("Emoji", carriers.EMOJI), "2": ("a-z", carriers.LOWER), "3": ("A-Z", carriers.UPPER),
            "4": ("0-9", carriers.DIGITS), "5": ("Invisible", list(carriers.INVISIBLE))}
    while True:
        print("\n  Carrier: " + ", ".join(f"{k}={v[0]}" for k, v in menu.items()) + ", or type your own")
        choice = ask("> ")
        if choice in menu:
            name, items = menu[choice]
            if name == "Invisible":
                for i, (ch, label) in enumerate(carriers.INVISIBLE.items(), 1):
                    print(f"{i:>3} {label} (U+{ord(ch):04X})")
                n = ask("Number: ")
                if n.isdigit() and 0 < int(n) <= len(items):
                    return items[int(n) - 1]
            elif (picked := pick(items, 8)):
                return picked
        elif choice:
            return choice


def choose(title: str, options: dict, default: str) -> str:
    print(f"\n  {title}: " + ", ".join(options))
    value = ask(f"[{default}] ").lower() or default
    return value if value in options else default


def show_encoded(enc) -> None:
    result = enc.text
    print(f"\n  {result}\n")
    check = "fixed: " + ", ".join(enc.fixes) if enc.fixes else "passed"
    print(f"  {visible_length(result)} visible, {hidden_count(result)} hidden characters, check {check}\n")


def interactive_encode() -> None:
    carrier = choose_carrier()
    message = ask("Secret message: ")
    layer = LAYER_NAMES[choose("Encoding layer", LAYER_NAMES, "text")]
    spread = ask("Spread across carrier characters? [y/N] ").lower() == "y"
    key, cipher = None, Cipher.GCM
    if ask("Encrypt? [Y/n] ").lower() != "n":
        if ask("Generate a key? [Y/n] ").lower() != "n":
            key = generate_key()
            print(f"\n  Key: {key}")
        else:
            key = ask("Key: ")
        score, label = key_strength(key)
        print(f"  Strength: {label} ({score}/100)")
        cipher = CIPHER_NAMES[choose("Cipher", CIPHER_NAMES, "gcm")]
    try:
        show_encoded(encode_checked(carrier, message, key, cipher, layer, spread))
    except Exception as e:
        print(f"\n  Error: {e}")


def show_decoded(text: str, key: str | None = None, force: Cipher | None = None, raw: bool = False) -> None:
    result = decode(text, key, force)
    if result is None:
        print("No hidden data found.", file=sys.stderr)
        return
    if raw:
        print(result.text)
    else:
        print(f"\n  {result.text}\n\n  {LABELS[result.cipher]}, layer: {result.layer.name.lower()}\n")


def interactive_decode() -> None:
    text = ask("Paste the text: ")
    header = peek(text)
    if header and header[1] != 0:
        print("  This one is encrypted, you will need the key.")
    try:
        show_decoded(text, ask("Key (Enter to skip): ") or None)
    except Exception as e:
        print(f"\n  Error: {e}")


def interactive() -> None:
    print("\n  Nector. Hide messages in plain sight.")
    while True:
        choice = ask("\n1) Encode  2) Decode  3) Key  4) Quit\n  > ")
        if choice == "1":
            interactive_encode()
        elif choice == "2":
            interactive_decode()
        elif choice == "3":
            key = generate_key()
            print(f"\n  {key}  ({key_strength(key)[1]})")
        elif choice in ("4", "q"):
            return


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nector", description="Hide messages inside any Unicode character.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
          examples:
            python -m nector encode -c "🐝" -m "hello" -k "mykey"
            python -m nector encode -c "hello world" -m "a long message" -k pw --spread --layer deflate
            python -m nector decode "🐝..." -k mykey
            python -m nector keygen -l 48
          run with no arguments for the interactive menu."""))
    sub = p.add_subparsers(dest="command")
    e = sub.add_parser("encode", help="hide a message")
    e.add_argument("-c", "--carrier", required=True)
    e.add_argument("-m", "--message", required=True)
    e.add_argument("-k", "--key")
    e.add_argument("--cipher", choices=CIPHER_NAMES, default="gcm")
    e.add_argument("--layer", choices=LAYER_NAMES, default="text")
    e.add_argument("--spread", action="store_true")
    e.add_argument("--raw", action="store_true", help="print only the encoded text")
    d = sub.add_parser("decode", help="read a hidden message")
    d.add_argument("text", nargs="?")
    d.add_argument("-k", "--key")
    d.add_argument("--cipher", choices=CIPHER_NAMES, help="force a cipher")
    d.add_argument("--raw", action="store_true")
    k = sub.add_parser("keygen", help="make a random key")
    k.add_argument("-l", "--length", type=int, default=32)
    return p


def main() -> None:
    args = build_parser().parse_args()
    try:
        if args.command == "encode":
            out = encode_checked(args.carrier, args.message, args.key, CIPHER_NAMES[args.cipher],
                                 LAYER_NAMES[args.layer], args.spread)
            print(out.text) if args.raw else show_encoded(out)
        elif args.command == "decode":
            text = args.text if args.text is not None else sys.stdin.read()
            show_decoded(text, args.key, CIPHER_NAMES.get(args.cipher), args.raw)
        elif args.command == "keygen":
            key = generate_key(args.length)
            print(key, f"({key_strength(key)[1]})")
        else:
            interactive()
    except (ValueError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print()
