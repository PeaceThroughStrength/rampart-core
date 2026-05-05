# rampart-core firmware substrate

C/C++ cryptographic primitives and transport abstraction for the Rampart attestation protocol on ESP32 targets.

## Contents

- **`include/rampart_crypto.h`** + **`src/rampart_crypto.c`** — ECDSA P-256 key generation, NVS key persistence, canonical JSON construction (7-field base format), and signing via mbedTLS. Pure ESP-IDF C with no Arduino dependency.
- **`include/rampart_transport.h`** — Abstract MQTT transport interface. C++ (Arduino framework). Implementations (WiFi, LTE, Iridium, etc.) are application-specific.

## Usage with PlatformIO

Add as an extra library directory in your `platformio.ini`:

```ini
lib_extra_dirs = ../../packages/rampart-core
```

PlatformIO will discover the `firmware/` subdirectory as a library via `library.json`.

Then include in your application code:

```c
#include "rampart_crypto.h"   // Key management + signing
#include "rampart_transport.h" // Transport abstraction (C++)
```

## Key API

| Function | Description |
|----------|-------------|
| `rampart_crypto_init()` | Initialize crypto module, load or generate ECDSA P-256 keypair from NVS |
| `rampart_crypto_get_public_key_pem()` | Export the device's public key in SPKI PEM format |
| `rampart_event_build_canonical_json()` | Build the 7-field canonical JSON from a `rampart_event_payload_t` struct |
| `rampart_sign_event()` | Build canonical JSON + sign it in one call (7-field events only) |
| `rampart_sign_canonical()` | Sign a pre-built canonical JSON string (for events with optional fields like location) |
| `rampart_crypto_run_self_test()` | Run a signing round-trip self-test with known dummy values |

## Dependencies

- ESP-IDF components: `mbedtls`, `nvs_flash`, `esp_system`
- No Arduino dependency for the crypto module
- `rampart_transport.h` requires the Arduino framework
