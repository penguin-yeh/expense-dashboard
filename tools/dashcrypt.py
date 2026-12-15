#!/usr/bin/env python3
"""Keep the dashboard's source data encrypted in this public repo.

The ledger, bills and notes are pushed as ONE sealed file, data/bundle.enc. Anyone can seal a new
bundle with the public key in data/key.json; only a holder of DASHBOARD_PASSWORD can open it, because
the matching private key is stored in data/key.json wrapped with PBKDF2-SHA256(password, 600k) +
AES-256-GCM, the same protection the published page already has. So whoever updates the ledger never
needs the password, and the password never leaves the GitHub Actions secret.

  python3 tools/dashcrypt.py seal data/key.json SRC_DIR data/bundle.enc   # anyone: encrypt ledger.csv, bills.json, notes.json
  python3 tools/dashcrypt.py open data/key.json data/bundle.enc OUT_DIR   # needs DASHBOARD_PASSWORD
  python3 tools/dashcrypt.py keygen data/key.json                         # needs DASHBOARD_PASSWORD; first run only
  python3 tools/dashcrypt.py check-site index.html                        # needs DASHBOARD_PASSWORD; is it the page's password?

The password is read only from env DASHBOARD_PASSWORD and is never printed.
"""
import base64, json, os, secrets, sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

FILES = ("ledger.csv", "bills.json", "notes.json")
ITER = 600_000
INFO = b"expense-dashboard bundle v1"
b64 = lambda b: base64.b64encode(b).decode()
unb64 = base64.b64decode
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def password():
    pw = os.environ.get("DASHBOARD_PASSWORD", "")
    if not pw:
        sys.exit("DASHBOARD_PASSWORD is not set")
    return pw


def pbkdf2(pw, salt, it=ITER):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw.encode("utf-8"))


def gcm_open(key, box):
    return AESGCM(key).decrypt(unb64(box["iv"]), unb64(box["ct"]), None)


def gcm_seal(key, data):
    iv = secrets.token_bytes(12)
    return {"iv": b64(iv), "ct": b64(AESGCM(key).encrypt(iv, data, None))}


def bundle_key(shared, epk, pub):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + pub, info=INFO).derive(shared)


def keygen(key_file):
    if os.path.exists(key_file):
        sys.exit(f"{key_file} already exists")
    pw = password()
    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    salt = secrets.token_bytes(16)
    doc = {"v": 1, "pub": b64(priv.public_key().public_bytes(**RAW)),
           "priv": {"it": ITER, "s": b64(salt), **gcm_seal(pbkdf2(pw, salt), raw)}}
    os.makedirs(os.path.dirname(key_file) or ".", exist_ok=True)
    json.dump(doc, open(key_file, "w"), indent=1)
    print("wrote", key_file)


def seal(key_file, src_dir, out_file):
    pub = unb64(json.load(open(key_file))["pub"])
    payload = {}
    for name in FILES:
        path = os.path.join(src_dir, name)
        if os.path.exists(path):
            payload[name] = open(path, encoding="utf-8", newline="").read()
    if "ledger.csv" not in payload:
        sys.exit(f"{src_dir}/ledger.csv not found")
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(**RAW)
    key = bundle_key(eph.exchange(X25519PublicKey.from_public_bytes(pub)), epk, pub)
    doc = {"v": 1, "epk": b64(epk), **gcm_seal(key, json.dumps(payload, ensure_ascii=False).encode("utf-8"))}
    json.dump(doc, open(out_file, "w"))
    print("sealed", ", ".join(payload), "->", out_file)


def open_bundle(key_file, bundle_file, out_dir):
    kd = json.load(open(key_file))
    pk = kd["priv"]
    try:
        raw = gcm_open(pbkdf2(password(), unb64(pk["s"]), pk["it"]), pk)
    except InvalidTag:
        sys.exit("DASHBOARD_PASSWORD does not open data/key.json (password changed? see tools/README.md)")
    priv = X25519PrivateKey.from_private_bytes(raw)
    pub = unb64(kd["pub"])
    bd = json.load(open(bundle_file))
    epk = unb64(bd["epk"])
    key = bundle_key(priv.exchange(X25519PublicKey.from_public_bytes(epk)), epk, pub)
    payload = json.loads(gcm_open(key, bd).decode("utf-8"))
    os.makedirs(out_dir, exist_ok=True)
    for name, text in payload.items():
        if name in FILES:
            open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="").write(text)
    print("opened", ", ".join(payload))


def check_site(site_file):
    """Exit non-zero unless DASHBOARD_PASSWORD unlocks the currently published page."""
    import re
    m = re.search(r'<script id="blob" type="application/json">(.*?)</script>',
                  open(site_file, encoding="utf-8").read(), re.S)
    if not m:
        sys.exit(f"{site_file} has no encrypted blob to check against")
    blob = json.loads(m.group(1))
    try:
        gcm_open(pbkdf2(password(), unb64(blob["s"]), blob["it"]), blob["wp"])
    except InvalidTag:
        sys.exit("DASHBOARD_PASSWORD does not unlock the current page; nothing was changed")
    print("password matches the current page")


if __name__ == "__main__":
    cmd, args = (sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else ("", [])
    fn = {"keygen": (keygen, 1), "seal": (seal, 3), "open": (open_bundle, 3), "check-site": (check_site, 1)}.get(cmd)
    if not fn or len(args) != fn[1]:
        sys.exit(__doc__)
    fn[0](*args)
