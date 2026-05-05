#include "rampart_buffer.h"

#include <stdlib.h>
#include <string.h>

/*
 * Internal record format stored per slot:
 *
 *   [4 bytes] payload_len  (uint32_t, little-endian)
 *   [4 bytes] sig_len      (uint32_t, little-endian)
 *   [4 bytes] event_id_len (uint32_t, little-endian)
 *   [payload_len bytes] payload
 *   [sig_len bytes]     signature
 *   [event_id_len bytes] event_id (NUL-terminated)
 *
 * This is a simple length-prefixed format so the reader can parse
 * without knowing field sizes in advance.
 */

#define HEADER_SIZE (3 * sizeof(uint32_t))

/* ---- Internal state ---- */

struct rampart_buffer_t {
    rampart_buffer_storage_t storage;
    size_t head;     /* slot index of the oldest event */
    size_t tail;     /* slot index of the next free slot */
    size_t count;    /* number of events currently buffered */

    /* Scratch buffers for peek (avoid per-call allocation) */
    uint8_t read_buf[RAMPART_BUFFER_MAX_PAYLOAD_LEN + RAMPART_BUFFER_MAX_SIG_LEN
                     + RAMPART_BUFFER_MAX_EVENT_ID_LEN + HEADER_SIZE];
    /* Parsed fields from last successful peek */
    uint8_t* peek_payload;
    size_t   peek_payload_len;
    uint8_t* peek_sig;
    size_t   peek_sig_len;
    char*    peek_event_id;
};

/* ---- Helpers ---- */

static void write_u32_le(uint8_t* dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t read_u32_le(const uint8_t* src) {
    return (uint32_t)src[0]
         | ((uint32_t)src[1] << 8)
         | ((uint32_t)src[2] << 16)
         | ((uint32_t)src[3] << 24);
}

/* Scan storage on create to rebuild head/tail/count from occupied slots. */
static void rebuild_ring_state(rampart_buffer_t* buf) {
    size_t first_occupied = buf->storage.max_slots;
    size_t last_occupied = 0;
    size_t occupied = 0;

    for (size_t i = 0; i < buf->storage.max_slots; i++) {
        int rc = buf->storage.read_record(buf->storage.ctx, i,
                                          buf->read_buf, sizeof(buf->read_buf));
        if (rc > 0) {
            occupied++;
            if (first_occupied == buf->storage.max_slots) first_occupied = i;
            last_occupied = i;
        }
    }

    if (occupied == 0) {
        buf->head = 0;
        buf->tail = 0;
        buf->count = 0;
    } else {
        buf->head = first_occupied;
        buf->tail = (last_occupied + 1) % buf->storage.max_slots;
        buf->count = occupied;
    }
}

/* ---- Public API ---- */

rampart_buffer_t* rampart_buffer_create(const rampart_buffer_storage_t* storage) {
    if (!storage || storage->max_slots == 0 ||
        !storage->write_record || !storage->read_record || !storage->erase_record) {
        return NULL;
    }

    rampart_buffer_t* buf = (rampart_buffer_t*)calloc(1, sizeof(rampart_buffer_t));
    if (!buf) return NULL;

    memcpy(&buf->storage, storage, sizeof(rampart_buffer_storage_t));
    rebuild_ring_state(buf);
    return buf;
}

int rampart_buffer_enqueue(rampart_buffer_t* buf,
                           const rampart_buffered_event_t* event) {
    if (!buf || !event) return RAMPART_BUFFER_INVALID_ARG;
    if (!event->payload || event->payload_len == 0) return RAMPART_BUFFER_INVALID_ARG;
    if (buf->count >= buf->storage.max_slots) return RAMPART_BUFFER_FULL;

    /* Serialize into the length-prefixed format */
    size_t sig_len = event->signature ? event->signature_len : 0;
    size_t eid_len = event->event_id ? strlen(event->event_id) + 1 : 1;
    size_t total = HEADER_SIZE + event->payload_len + sig_len + eid_len;

    if (total > sizeof(buf->read_buf)) return RAMPART_BUFFER_FULL; /* record too large */

    uint8_t* p = buf->read_buf;
    write_u32_le(p, (uint32_t)event->payload_len); p += 4;
    write_u32_le(p, (uint32_t)sig_len);             p += 4;
    write_u32_le(p, (uint32_t)eid_len);             p += 4;
    memcpy(p, event->payload, event->payload_len);  p += event->payload_len;
    if (sig_len > 0) { memcpy(p, event->signature, sig_len); p += sig_len; }
    if (event->event_id) { memcpy(p, event->event_id, eid_len); }
    else { buf->read_buf[HEADER_SIZE + event->payload_len + sig_len] = '\0'; }

    int rc = buf->storage.write_record(buf->storage.ctx, buf->tail,
                                       buf->read_buf, total);
    if (rc != 0) return RAMPART_BUFFER_WRITE_ERR;

    buf->tail = (buf->tail + 1) % buf->storage.max_slots;
    buf->count++;
    return RAMPART_BUFFER_OK;
}

int rampart_buffer_peek_oldest(rampart_buffer_t* buf,
                               rampart_buffered_event_t* out_event) {
    if (!buf || !out_event) return RAMPART_BUFFER_INVALID_ARG;
    if (buf->count == 0) return RAMPART_BUFFER_EMPTY;

    int data_len = buf->storage.read_record(buf->storage.ctx, buf->head,
                                            buf->read_buf, sizeof(buf->read_buf));
    if (data_len <= 0) return RAMPART_BUFFER_READ_ERR;
    if ((size_t)data_len < HEADER_SIZE) return RAMPART_BUFFER_READ_ERR;

    uint32_t pl = read_u32_le(buf->read_buf);
    uint32_t sl = read_u32_le(buf->read_buf + 4);
    uint32_t el = read_u32_le(buf->read_buf + 8);

    if (HEADER_SIZE + pl + sl + el > (size_t)data_len) return RAMPART_BUFFER_READ_ERR;

    buf->peek_payload = buf->read_buf + HEADER_SIZE;
    buf->peek_payload_len = pl;
    buf->peek_sig = buf->read_buf + HEADER_SIZE + pl;
    buf->peek_sig_len = sl;
    buf->peek_event_id = (char*)(buf->read_buf + HEADER_SIZE + pl + sl);

    out_event->payload = buf->peek_payload;
    out_event->payload_len = buf->peek_payload_len;
    out_event->signature = buf->peek_sig;
    out_event->signature_len = buf->peek_sig_len;
    out_event->event_id = buf->peek_event_id;

    return RAMPART_BUFFER_OK;
}

int rampart_buffer_dequeue_oldest(rampart_buffer_t* buf) {
    if (!buf) return RAMPART_BUFFER_INVALID_ARG;
    if (buf->count == 0) return RAMPART_BUFFER_EMPTY;

    int rc = buf->storage.erase_record(buf->storage.ctx, buf->head);
    if (rc != 0) return RAMPART_BUFFER_ERASE_ERR;

    buf->head = (buf->head + 1) % buf->storage.max_slots;
    buf->count--;
    return RAMPART_BUFFER_OK;
}

size_t rampart_buffer_count(rampart_buffer_t* buf) {
    if (!buf) return 0;
    return buf->count;
}

void rampart_buffer_destroy(rampart_buffer_t* buf) {
    if (buf) free(buf);
}
