#pragma once

/**
 * Rampart Core — Offline Store-and-Forward Event Buffer
 *
 * Substrate-level FIFO buffer for signed events that could not be transmitted
 * due to transport failure. Events are persisted via a caller-provided storage
 * backend (function-pointer vtable), keeping the buffer logic storage-agnostic.
 *
 * Design principles:
 *   - FIFO: oldest event dequeued first (preserves field-event ordering)
 *   - Persistent: events survive power cycles via the storage backend
 *   - Crash-safe: no partial records; enqueue is atomic at the storage level
 *   - Byte-preserving: buffered events retain their original canonical bytes
 *     and signatures; replay must NOT re-canonicalize or re-sign
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- Error codes ---------- */

#define RAMPART_BUFFER_OK           0
#define RAMPART_BUFFER_EMPTY       -1
#define RAMPART_BUFFER_FULL        -2
#define RAMPART_BUFFER_WRITE_ERR   -3
#define RAMPART_BUFFER_READ_ERR    -4
#define RAMPART_BUFFER_ERASE_ERR   -5
#define RAMPART_BUFFER_INVALID_ARG -6

/* ---------- Max sizes ---------- */

/** Max canonical JSON + envelope payload stored per event. */
#define RAMPART_BUFFER_MAX_PAYLOAD_LEN 2048

/** Max event ID length (UUID v4 = 36 chars + NUL). */
#define RAMPART_BUFFER_MAX_EVENT_ID_LEN 48

/** Max DER signature length (P-256 DER is typically 70-72 bytes). */
#define RAMPART_BUFFER_MAX_SIG_LEN 128

/* ---------- Types ---------- */

/**
 * A signed event prepared for buffering / replay.
 *
 * `payload` contains the full MQTT envelope bytes (not just the canonical
 * JSON — the entire message that would have been published). This way
 * replay transmits the exact bytes that were intended, including all
 * unsigned envelope fields.
 */
typedef struct {
    const uint8_t* payload;      /**< Full MQTT envelope bytes (UTF-8 JSON). */
    size_t         payload_len;  /**< Length of payload in bytes. */
    const uint8_t* signature;    /**< DER-encoded ECDSA signature bytes. */
    size_t         signature_len;/**< Length of signature in bytes. */
    const char*    event_id;     /**< Event ID string (for dedup logging). */
} rampart_buffered_event_t;

/**
 * Storage backend vtable. Applications implement these callbacks to bind
 * the buffer to a specific storage mechanism (NVS, SPIFFS, SD card, etc.).
 *
 * slot_index is 0-based. The buffer manages slot allocation internally;
 * the storage backend just reads/writes by slot number.
 */
typedef struct {
    /**
     * Write a record to a slot. Returns 0 on success, negative on error.
     * Must be atomic: if the write fails partway, the slot must remain
     * in its previous state (empty or previous content).
     */
    int (*write_record)(void* ctx, size_t slot_index,
                        const uint8_t* data, size_t data_len);

    /**
     * Read a record from a slot. Returns actual data length on success,
     * 0 if slot is empty, negative on error.
     */
    int (*read_record)(void* ctx, size_t slot_index,
                       uint8_t* out_buf, size_t out_buf_size);

    /**
     * Erase a slot. Returns 0 on success, negative on error.
     */
    int (*erase_record)(void* ctx, size_t slot_index);

    /** Maximum number of slots this backend supports. */
    size_t max_slots;

    /** Opaque context pointer passed to all callbacks. */
    void* ctx;
} rampart_buffer_storage_t;

/** Opaque buffer handle. */
typedef struct rampart_buffer_t rampart_buffer_t;

/* ---------- API ---------- */

/**
 * Create a buffer backed by the given storage.
 * Returns NULL on allocation failure.
 */
rampart_buffer_t* rampart_buffer_create(const rampart_buffer_storage_t* storage);

/**
 * Enqueue a signed event for later replay.
 * The event's payload and signature bytes are copied into the buffer's
 * storage; the caller's memory can be freed after this call returns.
 * Returns RAMPART_BUFFER_OK on success.
 */
int rampart_buffer_enqueue(rampart_buffer_t* buf,
                           const rampart_buffered_event_t* event);

/**
 * Peek at the oldest queued event without removing it.
 * On success, out_event's pointers reference an internal buffer that
 * remains valid until the next enqueue/dequeue/destroy call.
 * Returns RAMPART_BUFFER_OK if an event is available,
 * RAMPART_BUFFER_EMPTY if not.
 */
int rampart_buffer_peek_oldest(rampart_buffer_t* buf,
                               rampart_buffered_event_t* out_event);

/**
 * Remove the oldest event after successful transmission.
 * Caller must call this only after the backend acknowledged the event.
 * Returns RAMPART_BUFFER_OK on success, RAMPART_BUFFER_EMPTY if nothing to dequeue.
 */
int rampart_buffer_dequeue_oldest(rampart_buffer_t* buf);

/** Get the number of events currently buffered. */
size_t rampart_buffer_count(rampart_buffer_t* buf);

/**
 * Destroy the buffer handle and free memory.
 * Does NOT erase persisted events — they remain in storage for next boot.
 */
void rampart_buffer_destroy(rampart_buffer_t* buf);

#ifdef __cplusplus
}
#endif
