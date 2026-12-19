import hashlib
import json

from .manifest import verify


class UpdateRejected(Exception):
    pass


# same checks as firmware/src/main.cpp, so I can test them without a board.
# fetch(name) just returns the bytes of manifest.json / manifest.sig / payload.bin
class Device:
    def __init__(self, public_pem, version=0, name="stm32-node"):
        self.public_pem = public_pem
        self.version = version
        self.name = name
        self.installed = None

    def update(self, fetch):
        manifest = fetch("manifest.json")
        sig = fetch("manifest.sig")
        # signature first, nothing in the manifest is trusted before that
        if not verify(manifest, sig, self.public_pem):
            raise UpdateRejected("bad signature")
        m = json.loads(manifest)
        if m["name"] != self.name:
            raise UpdateRejected("wrong device type")
        if m["version"] <= self.version:
            raise UpdateRejected("not newer than installed version")  # blocks rollback/replay

        fw = fetch("payload.bin")
        if len(fw) != m["size"]:
            raise UpdateRejected("size mismatch")
        if hashlib.sha256(fw).hexdigest() != m["sha256"]:
            raise UpdateRejected("hash mismatch")

        self.installed = fw
        self.version = m["version"]
        return m["version"]
