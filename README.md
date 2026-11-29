# Nector 🐝

Current version: v0.1.4 (shown on the site too, so you can tell when Vercel has picked up a new deploy).

Hide a message inside a single emoji (or any text) so it looks like nothing happened. Paste it somewhere, someone with the decoder pulls the message back out.

Live at https://nectorium.vercel.app/

It used to be called Emoji Encoder. The idea comes from [paulgb/emoji-encoder](https://github.com/paulgb/emoji-encoder), I just kept building on it.

## How it works

Unicode has a bunch of "variation selector" characters that don't draw anything. There are 256 of them, which happens to be exactly the number of values in a byte. So every byte of your message turns into one invisible character stuck on the end of your carrier. The carrier looks the same, but it's secretly carrying the message.

You can also turn on **spread**, which splits the hidden characters up and drops a chunk after each character of the carrier instead of one big blob at the end.

The first hidden byte is a small header that says which encoding layer and which cipher were used, so the decoder figures it out on its own.

## What's in it

- **Encryption:** AES-256-GCM, or AES-256-GCM-SIV if you want something that holds up better if a nonce ever gets reused. Both are authenticated, so a wrong key or edited text fails instead of giving you garbage. I removed CBC and CTR on purpose, no unauthenticated modes.
- **Encoding layers:** Base64, Base32, Hex, Binary, ROT13, Reverse, and Compress. Compress runs deflate on the message first and only keeps it if the result is actually shorter. Everything else makes the hidden part longer, so use those for obfuscation, not for anything serious.
- **Carriers:** a picker with emoji, letters, digits and a bunch of invisible characters (ZWSP, Braille blank, Hangul filler and friends). If you pick an invisible carrier the whole thing looks empty.
- **Self check:** every encode gets decoded straight back and compared to what you typed. If they don't match it tries to repair the input (broken surrogate characters become the replacement character) and if that still doesn't match it refuses to give you output instead of handing you something that won't decode.
- **Key generator** and a strength meter.
- **Save to file:** download the encoded or decoded result as a .txt file next to the Copy button.
- Loading animation, animated background and smoother transitions (all respect reduced motion settings).
- A web app and a command line tool that read each other's messages.

## Keeping it short

Each byte is one hidden character, so shorter message means fewer characters. A few things to know:

- Encrypting adds 29 bytes no matter what (1 header, 12 nonce, 16 tag). That's the cost of authentication.
- Compress helps with longer text and does nothing for tiny messages, which is why it quietly falls back to plain.
- Don't pick Binary or Hex unless you want the output to get big.

## Run it

Web app, no build step:

```
python -m http.server -d web 8000
```

Then open http://localhost:8000. The GCM-SIV option loads a small library from esm.sh the first time you use it, so it needs internet.

Command line (needs Python 3.10+):

```
pip install -r requirements.txt

python -m nector                      # interactive menu
python -m nector encode -c "🐝" -m "hello" -k "mykey"
python -m nector encode -c "hello world" -m "a longer message" -k pw --spread --layer deflate
python -m nector decode "🐝..." -k mykey
python -m nector keygen -l 48
```

Or from Python:

```python
from nector import encode, decode, Cipher, Layer

text = encode("🐝", "meet at noon", key="pw", cipher=Cipher.GCM_SIV, layer=Layer.DEFLATE)
print(decode(text, key="pw").text)
```

## Layout

```
nector/        python package (stego, ciphers, layers, carriers, keys, cli)
tests/         python tests and a node check for the web code
web/           the site: index.html, css/, js/core.js, js/ui.js
vercel.json    serves the web folder as a static site
```

`web/js/core.js` has no DOM code in it, which is how the node test loads it.

## Tests

```
python -m unittest discover -s tests
node tests/web.test.js
```

The node test skips GCM-SIV since it needs the network.

## Things to be honest about

- The key is just SHA-256 of whatever you type, no salt and no slow hashing. A short password can be brute forced. Use the key generator or a long random passphrase.
- Hiding is not the same as being safe. Plenty of apps strip invisible characters when you paste, and anyone who knows to look can see them. Encrypt anything that matters, and test your carrier in the app you plan to use.
- ROT13, Reverse and friends are not encryption.
- Spread on the Python side splits clusters with a rough approximation, the web side uses the browser's own segmenter. Both keep normal emoji together.

## Deploying

Push to GitHub and import the repo in Vercel. `vercel.json` points the output at `web/`, no build command needed.

## License

MIT, see [LICENSE](LICENSE).
