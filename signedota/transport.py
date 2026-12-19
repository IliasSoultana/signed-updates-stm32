import struct

# what goes over the USB serial port, the board parses exactly this:
#   b"UPD1" | u16 manifest len | manifest | 64 byte sig | u32 payload len | payload
# and answers one line: "OK v<version>" or "REJECT <reason>"
# b"VER?" just returns the installed version


def frame(manifest: bytes, sig: bytes, payload: bytes):
    return (b"UPD1" + struct.pack("<H", len(manifest)) + manifest + sig
            + struct.pack("<I", len(payload)) + payload)


def send(port, manifest, sig, payload, timeout=15):
    import serial  # only needed when a board is attached

    with serial.Serial(port, 115200, timeout=timeout) as s:
        s.reset_input_buffer()
        s.write(frame(manifest, sig, payload))
        return s.readline().decode(errors="replace").strip()


def version(port, timeout=3):
    import serial

    with serial.Serial(port, 115200, timeout=timeout) as s:
        s.reset_input_buffer()
        s.write(b"VER?")
        return s.readline().decode(errors="replace").strip()
