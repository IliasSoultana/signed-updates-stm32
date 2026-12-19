// STM32F407G-DISC1: takes a signed update over USB (virtual COM port on CN5),
// checks it and only then writes it to flash sector 11.
// green = accepted, red = rejected, orange = busy

#include <Arduino.h>
#include <ArduinoJson.h>
#include <uECC.h>

#include "pubkey.h"  // generated: python -m signedota header
#include "sha256.h"

#define DEVICE_NAME "stm32-node"
#define LED_OK PD12
#define LED_BUSY PD13
#define LED_ERR PD14

// sector 11 is the last 128 KB of the 1 MB flash, the firmware itself is far smaller
#define STORE_ADDR 0x080E0000UL
#define STORE_SECTOR FLASH_SECTOR_11
#define STORE_MAGIC 0x314C444DUL  // "MDL1"
#define MAX_PAYLOAD (64 * 1024)
#define MAX_MANIFEST 512

struct Stored {
  uint32_t magic;
  uint32_t version;
  uint32_t size;
  uint32_t pad;
};

static uint8_t payload[MAX_PAYLOAD];
static char manifest[MAX_MANIFEST + 1];

const Stored* stored() { return (const Stored*)STORE_ADDR; }

uint32_t installed_version() {
  return stored()->magic == STORE_MAGIC ? stored()->version : 0;
}

bool read_exact(uint8_t* buf, size_t n, uint32_t timeout_ms = 5000) {
  size_t got = 0;
  uint32_t last = millis();
  while (got < n) {
    int c = Serial.read();
    if (c >= 0) { buf[got++] = (uint8_t)c; last = millis(); }
    else if (millis() - last > timeout_ms) return false;
  }
  return true;
}

String hex(const uint8_t* b, size_t n) {
  const char* d = "0123456789abcdef";
  String s;
  for (size_t i = 0; i < n; i++) { s += d[b[i] >> 4]; s += d[b[i] & 15]; }
  return s;
}

bool write_flash(uint32_t version, const uint8_t* data, uint32_t size) {
  HAL_FLASH_Unlock();
  FLASH_EraseInitTypeDef e = {};
  e.TypeErase = FLASH_TYPEERASE_SECTORS;
  e.Sector = STORE_SECTOR;
  e.NbSectors = 1;
  e.VoltageRange = FLASH_VOLTAGE_RANGE_3;
  uint32_t err = 0;
  bool ok = HAL_FLASHEx_Erase(&e, &err) == HAL_OK;

  // payload first, header last. if power dies in between there's no valid magic
  // and the board just reports v0 instead of trusting half written data
  uint32_t base = STORE_ADDR + sizeof(Stored);
  for (uint32_t i = 0; ok && i < size; i += 4) {
    uint32_t w = 0xFFFFFFFF;
    memcpy(&w, data + i, min<uint32_t>(4, size - i));
    ok = HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, base + i, w) == HAL_OK;
  }
  Stored h = {STORE_MAGIC, version, size, 0};
  const uint32_t* hw = (const uint32_t*)&h;
  for (uint32_t i = 0; ok && i < 3; i++)
    ok = HAL_FLASH_Program(FLASH_TYPEPROGRAM_WORD, STORE_ADDR + 4 * (2 - i), hw[2 - i]) == HAL_OK;
  HAL_FLASH_Lock();
  return ok;
}

void reject(const char* why) {
  digitalWrite(LED_ERR, HIGH);
  Serial.print("REJECT ");
  Serial.println(why);
}

void handle_update() {
  uint8_t len16[2], sig[64], len32[4];
  if (!read_exact(len16, 2)) return reject("timeout");
  uint16_t mlen = len16[0] | (len16[1] << 8);
  if (mlen == 0 || mlen > MAX_MANIFEST) return reject("manifest too big");
  if (!read_exact((uint8_t*)manifest, mlen) || !read_exact(sig, 64) || !read_exact(len32, 4))
    return reject("timeout");
  manifest[mlen] = 0;
  uint32_t plen = len32[0] | (len32[1] << 8) | (len32[2] << 16) | ((uint32_t)len32[3] << 24);
  if (plen > MAX_PAYLOAD) return reject("payload too big");
  if (!read_exact(payload, plen)) return reject("timeout");

  // signature first, nothing in the manifest is trusted before that
  uint8_t h[32];
  sha256(manifest, mlen, h);
  if (!uECC_verify(SIGNING_PUBKEY, h, 32, sig, uECC_secp256r1())) return reject("bad signature");

  JsonDocument m;
  if (deserializeJson(m, manifest, mlen)) return reject("bad manifest");
  if (String((const char*)m["name"]) != DEVICE_NAME) return reject("wrong device");
  uint32_t v = m["version"];
  if (v <= installed_version()) return reject("not newer than installed version");
  if (plen != (uint32_t)m["size"]) return reject("size mismatch");
  sha256(payload, plen, h);
  if (hex(h, 32) != String((const char*)m["sha256"])) return reject("hash mismatch");

  if (!write_flash(v, payload, plen)) return reject("flash write failed");
  digitalWrite(LED_OK, HIGH);
  Serial.print("OK v");
  Serial.println(v);
}

void setup() {
  pinMode(LED_OK, OUTPUT);
  pinMode(LED_BUSY, OUTPUT);
  pinMode(LED_ERR, OUTPUT);
  Serial.begin(115200);
}

void loop() {
  uint8_t cmd[4];
  if (Serial.available() < 4 || !read_exact(cmd, 4)) return;
  if (!memcmp(cmd, "VER?", 4)) {
    Serial.print("v");
    Serial.println(installed_version());
  } else if (!memcmp(cmd, "UPD1", 4)) {
    digitalWrite(LED_OK, LOW);
    digitalWrite(LED_ERR, LOW);
    digitalWrite(LED_BUSY, HIGH);
    handle_update();
    digitalWrite(LED_BUSY, LOW);
  } else {
    while (Serial.available()) Serial.read();  // garbage, drop it
  }
}
