import argparse
import json
from pathlib import Path

from .manifest import keygen, make_manifest, pubkey_header, sign
from . import transport


def cmd_keygen(a):
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if (out / "private.pem").exists() and not a.force:
        raise SystemExit("keys already exist, use --force to overwrite")
    priv, pub = keygen()
    (out / "private.pem").write_bytes(priv)
    (out / "public.pem").write_bytes(pub)
    print("wrote", out / "private.pem", "and", out / "public.pem")


def cmd_sign(a):
    payload = Path(a.file).read_bytes()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = make_manifest(payload, a.name, a.version)
    (out / "payload.bin").write_bytes(payload)
    (out / "manifest.json").write_bytes(manifest)
    (out / "manifest.sig").write_bytes(sign(manifest, Path(a.key).read_bytes()))
    print(manifest.decode())


def cmd_header(a):
    Path(a.out).write_text(pubkey_header(Path(a.pub).read_bytes()))
    print("wrote", a.out)


def cmd_send(a):
    d = Path(a.dir)
    manifest = (d / "manifest.json").read_bytes()
    sig = (d / "manifest.sig").read_bytes()
    payload = bytearray((d / "payload.bin").read_bytes())
    if a.corrupt:  # flip one byte, for showing that the board notices
        payload[len(payload) // 2] ^= 0xFF
    print("sending", json.loads(manifest), "corrupted" if a.corrupt else "")
    print("board:", transport.send(a.port, manifest, sig, bytes(payload)))


def cmd_version(a):
    print("board:", transport.version(a.port))


p = argparse.ArgumentParser(prog="signedota")
sub = p.add_subparsers(required=True)

s = sub.add_parser("keygen")
s.add_argument("--out", default="keys")
s.add_argument("--force", action="store_true")
s.set_defaults(fn=cmd_keygen)

s = sub.add_parser("sign")
s.add_argument("file")
s.add_argument("--version", type=int, required=True)
s.add_argument("--name", default="stm32-node")
s.add_argument("--key", default="keys/private.pem")
s.add_argument("--out", default="dist")
s.set_defaults(fn=cmd_sign)

s = sub.add_parser("header")
s.add_argument("--pub", default="keys/public.pem")
s.add_argument("--out", default="firmware/include/pubkey.h")
s.set_defaults(fn=cmd_header)

s = sub.add_parser("send")
s.add_argument("--port", required=True, help="e.g. COM5")
s.add_argument("--dir", default="dist")
s.add_argument("--corrupt", action="store_true")
s.set_defaults(fn=cmd_send)

s = sub.add_parser("version")
s.add_argument("--port", required=True)
s.set_defaults(fn=cmd_version)

a = p.parse_args()
a.fn(a)
