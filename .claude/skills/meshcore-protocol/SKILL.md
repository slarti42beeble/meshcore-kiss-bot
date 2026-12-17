---
name: meshcore-protocol
description: MeshCore packet, encryption, ACK, telemetry and advert byte layouts used by meshcore_kiss_bot.py. Read before changing or debugging packet code.
---

## Protocol facts the code depends on

- **Hashtag channel**: key = first 16 bytes of SHA256(`"#name"`, lowercased); channel hash =
  first byte of SHA256(key). Group text payload = `chan_hash(1) | MAC(2) | AES-128-ECB(ts(4) |
  flags(1) | "Sender: text")`, zero padded. MAC = HMAC-SHA256 over ciphertext, key = secret
  zero-padded to 32 bytes, truncated to 2 bytes.
- **Packet header**: bits 0-1 route (0 transport-flood, 1 flood, 2 direct, 3 transport-direct),
  bits 2-5 payload type (2 TXT_MSG, 4 ADVERT, 5 GRP_TXT). Transport routes carry 4 extra bytes.
  Path-length byte: low 6 bits = hop count, top 2 bits = (hash size - 1) on newer firmware.
- **Direct text**: `dest hash(1) | src hash(1) | MAC(2) | AES(ts | flags | text)`, shared secret
  from X25519 with the recipient's pubkey (the modem computes it: KeyExchange 0x07; the modem's
  private key is never readable). AES key = first 16 bytes of the secret, HMAC key = all 32.
- **ACKs**: expected ACK = first 4 bytes of SHA256(`ts | flags | text | sender pubkey`); flags low
  2 bits = attempt number. A direct message is answered with an ACK packet (type 3, payload = ack;
  extra copies may come as MULTIPART type 10: `(remaining<<4 | 3) | ack`). A flooded one is
  answered with a PATH packet (type 8): `dest hash | src hash | MAC(2) | AES(plb | path |
  extra_type | extra)` where path = route the flood took to reach them (use as-is for direct)
  and extra = the ACK (extra_type 3).
- **Incoming DM** (TXT_MSG to us): sender candidates = heard chat nodes whose pubkey starts with
  the src hash; the MAC picks the real one. flags >> 2 = text type (only 0, plain, is handled).
  ACK = SHA256(`ts | flags | text | sender pubkey`)[:4]. Flooded DM -> flooded PATH reply
  (route = the DM's path, extra = ACK). Direct DM -> ACK packet, direct if we know a route.
- **Telemetry REQ** (type 0, checked against meshcore-dev/MeshCore companion firmware):
  `dest | src | MAC | AES(tag(4) | 0x03 | inverse perm mask | 3 reserved | 4 random)`. App
  "path discovery" floods one with mask `~0x01` (base only). Answer: tag echoed + CayenneLPP
  (big-endian, all on channel 1 so apps don't show channel headings: voltage type 116 = 0.01 V,
  fixed 4.20 V; GPS type 136 = 3+3+3 bytes signed, lat/lon x10000, alt x100, only when the
  request's mask allows location (0x02) and `--lat/--lon` are set). Flooded REQ -> flooded PATH (route = the REQ's path, extra_type 1 RESPONSE,
  extra = answer); direct REQ -> RESPONSE packet (type 1). The app matches the echoed tag and,
  per the firmware source, currently discards the telemetry itself.
- **Advert**: `pubkey(32) | ts(4) | Ed25519 signature(64) | appdata`, signature over
  `pubkey | ts | appdata`. App flags: low nibble = node type (1 = chat, 2 = repeater), 0x10 lat/lon
  (int32 LE millionths of a degree each, right after the flags; 0,0 = unset; stored in `nodes`), 0x20/0x40
  feature words, 0x80 name present.
- Max KISS data payload is 255 bytes; text replies are capped at 150 bytes (`MAX_TEXT_BYTES`).
