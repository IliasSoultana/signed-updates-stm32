# signed-updates-stm32

An STM32F407 Discovery board that only accepts updates signed by the build
machine, and never goes back to an older version. The update here is a data
blob (think model weights or a config), sent from the PC over USB.

I first did update authentication with an HMAC. Problem: every device then has
the same secret key, so one dumped device is enough to sign updates for all of
them. This version uses ECDSA (P-256). The board only holds the public key,
only the build machine can sign.

## how it works

```
PC                                     STM32F407G-DISC1
--                                     ----------------
payload.bin
  -> manifest.json  {name, version, size, sha256}
  -> manifest.sig   ECDSA over manifest.json, raw r||s
                     over USB (CN5)  ->  1. verify sig with the public key
                                         2. right device? newer version?
                                         3. size + sha256 of the payload ok?
                                         4. write it to flash sector 11
                                         green LED = ok, red = rejected
```

The signature only covers the small manifest, the manifest pins the payload by
its sha256. Version, size and hash are written into a header at the start of
sector 11. The header goes in last, so if the power dies in the middle of
writing there's no valid header and the board reports v0 instead of trusting
half written data.

## on the board

Tested on an STM32F407G-DISC1, flashed by copying `firmware.bin` onto the
ST-LINK drive. Full output in [demo/board_log.txt](demo/board_log.txt):

```
> python -m signedota version --port COM6
board: v0
> python -m signedota send --port COM6 --dir dist/v2
board: OK v2
> python -m signedota send --port COM6 --dir dist/v2             (same one again)
board: REJECT not newer than installed version
> python -m signedota send --port COM6 --dir dist/v3 --corrupt   (one byte flipped)
board: REJECT hash mismatch
> python -m signedota send --port COM6 --dir dist/v3_wrongkey    (signed with another key)
board: REJECT bad signature
> python -m signedota send --port COM6 --dir dist/v3
board: OK v3
> python -m signedota send --port COM6 --dir dist/v2             (old but validly signed)
board: REJECT not newer than installed version
> python -m signedota version --port COM6
board: v3
```

After unplugging the board and plugging it in again it still reports v3 and
still refuses v2, so the stored version survives a power cycle.

## what the tests cover

`signedota/device.py` does the same checks as `firmware/src/main.cpp`, so they
can run without a board:

- valid update gets installed
- payload changed by one byte: rejected (hash)
- truncated payload: rejected (size)
- version in the manifest changed without re-signing: rejected (signature)
- signed with a different key: rejected
- old signed release (rollback): rejected
- same release again (replay): rejected
- update for a different device: rejected
- a rejected update leaves version and payload untouched
- the USB frame layout and the generated key header

The SHA-256 on the board is my own (`firmware/src/sha256.cpp`), the Crypto lib
clashed with the STM32 `RNG` register define. I checked it against Python's
hashlib for the usual padding edge cases (55/56, 63/64, 119/120 bytes).

## what it doesn't protect against

- someone with physical access. Without readout protection the flash can just
  be rewritten over SWD, including the stored version.
- a stolen private key. It's a file on the build machine here, in a real setup
  it belongs in an HSM or a separate signing step in CI.
- reading the payload. The signature gives integrity, not confidentiality.
- this only updates a data blob. Updating the firmware itself would need a
  bootloader with two slots that checks the image before jumping to it.

## run it

```
pip install -r requirements.txt
python -m signedota keygen          # keys/private.pem + keys/public.pem
python -m signedota header          # public key -> firmware/include/pubkey.h
pytest
```

Flash the board over the ST-LINK port (mini USB, CN1). `pio run -t upload`
needs the ST-LINK driver, without it you can just copy the built
`firmware.bin` onto the `DIS_F407VG` drive that shows up:

```
cd firmware
pio run -t upload
```

Then plug the micro USB (CN5) in too, it shows up as a COM port:

```
python -m signedota sign some_model.bin --version 2
python -m signedota send --port COM5              # green, "OK v2"
python -m signedota send --port COM5              # red, not newer
python -m signedota sign some_model.bin --version 3
python -m signedota send --port COM5 --corrupt    # red, hash mismatch
python -m signedota version --port COM5
```

`keys/` and `dist/` are in `.gitignore`.
