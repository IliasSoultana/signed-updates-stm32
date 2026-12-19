import json

import pytest

from signedota.device import Device, UpdateRejected
from signedota.manifest import keygen, make_manifest, pubkey_header, sign
from signedota.transport import frame

FW = bytes(range(256)) * 40  # stands in for a model / config blob


@pytest.fixture(scope="module")
def keys():
    return keygen()


def release(keys, fw=FW, version=2, name="stm32-node"):
    priv, _ = keys
    m = make_manifest(fw, name, version)
    return {"manifest.json": m, "manifest.sig": sign(m, priv), "payload.bin": fw}


def device(keys, version=1):
    return Device(keys[1], version=version)


def test_valid_update_installs(keys):
    d = device(keys)
    assert d.update(release(keys).__getitem__) == 2
    assert d.installed == FW and d.version == 2


def test_tampered_firmware(keys):
    files = release(keys)
    files["payload.bin"] = FW[:-1] + b"\x00"
    with pytest.raises(UpdateRejected, match="hash"):
        device(keys).update(files.__getitem__)


def test_truncated_download(keys):
    files = release(keys)
    files["payload.bin"] = FW[:1000]
    with pytest.raises(UpdateRejected, match="size"):
        device(keys).update(files.__getitem__)


def test_tampered_manifest(keys):
    # attacker bumps the version without re-signing
    files = release(keys)
    m = json.loads(files["manifest.json"])
    m["version"] = 99
    files["manifest.json"] = json.dumps(m, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(UpdateRejected, match="signature"):
        device(keys).update(files.__getitem__)


def test_signed_with_other_key(keys):
    with pytest.raises(UpdateRejected, match="signature"):
        device(keys).update(release(keygen()).__getitem__)


def test_rollback_to_old_signed_version(keys):
    # old release is validly signed, but older than what's installed
    with pytest.raises(UpdateRejected, match="not newer"):
        device(keys, version=5).update(release(keys, version=3).__getitem__)


def test_replay_same_version(keys):
    d = device(keys)
    files = release(keys)
    d.update(files.__getitem__)
    with pytest.raises(UpdateRejected, match="not newer"):
        d.update(files.__getitem__)


def test_firmware_for_other_device(keys):
    with pytest.raises(UpdateRejected, match="device type"):
        device(keys).update(release(keys, name="door-sensor").__getitem__)


def test_rejected_update_changes_nothing(keys):
    d = device(keys)
    files = release(keys)
    files["payload.bin"] = b"\x00" * len(FW)
    with pytest.raises(UpdateRejected):
        d.update(files.__getitem__)
    assert d.version == 1 and d.installed is None


def test_frame_layout():
    m, sig, payload = b'{"a":1}', bytes(64), b"xyz"
    f = frame(m, sig, payload)
    assert f[:4] == b"UPD1" and f[4:6] == (7).to_bytes(2, "little")
    assert f[6:13] == m and f[13:77] == sig and f[77:81] == (3).to_bytes(4, "little") and f[81:] == payload


def test_header_has_64_key_bytes(keys):
    h = pubkey_header(keys[1])
    assert h.count("0x") == 64
