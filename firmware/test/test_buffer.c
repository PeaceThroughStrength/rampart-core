/**
 * Host-runnable tests for rampart_buffer.
 *
 * Uses an in-memory mock storage backend — no ESP32 or NVS required.
 * Compile and run on the development machine:
 *
 *   cc -I../include -o test_buffer test_buffer.c ../src/rampart_buffer.c && ./test_buffer
 */

#include "rampart_buffer.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Mock storage backend (in-memory) ---- */

#define MOCK_MAX_SLOTS    16
#define MOCK_SLOT_SIZE  4096

typedef struct {
    uint8_t data[MOCK_MAX_SLOTS][MOCK_SLOT_SIZE];
    size_t  lengths[MOCK_MAX_SLOTS];
    int     fail_write_after;   /* if >= 0, writes fail after this many successes */
    int     write_count;
} mock_storage_ctx_t;

static int mock_write(void* ctx, size_t slot, const uint8_t* data, size_t len) {
    mock_storage_ctx_t* m = (mock_storage_ctx_t*)ctx;
    if (slot >= MOCK_MAX_SLOTS || len > MOCK_SLOT_SIZE) return -1;
    if (m->fail_write_after >= 0 && m->write_count >= m->fail_write_after) return -1;
    memcpy(m->data[slot], data, len);
    m->lengths[slot] = len;
    m->write_count++;
    return 0;
}

static int mock_read(void* ctx, size_t slot, uint8_t* out, size_t out_size) {
    mock_storage_ctx_t* m = (mock_storage_ctx_t*)ctx;
    if (slot >= MOCK_MAX_SLOTS) return -1;
    if (m->lengths[slot] == 0) return 0; /* empty slot */
    if (out_size < m->lengths[slot]) return -1;
    memcpy(out, m->data[slot], m->lengths[slot]);
    return (int)m->lengths[slot];
}

static int mock_erase(void* ctx, size_t slot) {
    mock_storage_ctx_t* m = (mock_storage_ctx_t*)ctx;
    if (slot >= MOCK_MAX_SLOTS) return -1;
    m->lengths[slot] = 0;
    memset(m->data[slot], 0, MOCK_SLOT_SIZE);
    return 0;
}

static void mock_reset(mock_storage_ctx_t* m) {
    memset(m, 0, sizeof(*m));
    m->fail_write_after = -1;
}

static rampart_buffer_storage_t make_mock_storage(mock_storage_ctx_t* m, size_t max_slots) {
    rampart_buffer_storage_t s;
    memset(&s, 0, sizeof(s));
    s.write_record = mock_write;
    s.read_record  = mock_read;
    s.erase_record = mock_erase;
    s.max_slots    = max_slots;
    s.ctx          = m;
    return s;
}

/* ---- Test helpers ---- */

static int tests_run = 0;
static int tests_passed = 0;

#define TEST(name) do { \
    printf("  %-60s ", #name); \
    tests_run++; \
    name(); \
    tests_passed++; \
    printf("PASS\n"); \
} while(0)

/* ---- Tests ---- */

static void test_enqueue_peek_dequeue_roundtrip(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 8);
    rampart_buffer_t* buf = rampart_buffer_create(&st);
    assert(buf != NULL);
    assert(rampart_buffer_count(buf) == 0);

    const char* payload = "{\"eventId\":\"test-1\"}";
    const uint8_t sig[] = {0x30, 0x44, 0x02, 0x20};
    rampart_buffered_event_t ev = {
        .payload = (const uint8_t*)payload,
        .payload_len = strlen(payload),
        .signature = sig,
        .signature_len = sizeof(sig),
        .event_id = "test-1",
    };

    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_count(buf) == 1);

    rampart_buffered_event_t out = {0};
    assert(rampart_buffer_peek_oldest(buf, &out) == RAMPART_BUFFER_OK);
    assert(out.payload_len == strlen(payload));
    assert(memcmp(out.payload, payload, out.payload_len) == 0);
    assert(out.signature_len == sizeof(sig));
    assert(memcmp(out.signature, sig, out.signature_len) == 0);
    assert(strcmp(out.event_id, "test-1") == 0);

    assert(rampart_buffer_dequeue_oldest(buf) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_count(buf) == 0);

    rampart_buffer_destroy(buf);
}

static void test_fifo_ordering_10_events(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 16);
    rampart_buffer_t* buf = rampart_buffer_create(&st);

    char payloads[10][64];
    char ids[10][16];
    for (int i = 0; i < 10; i++) {
        snprintf(payloads[i], sizeof(payloads[i]), "{\"seq\":%d}", i);
        snprintf(ids[i], sizeof(ids[i]), "ev-%d", i);
        rampart_buffered_event_t ev = {
            .payload = (const uint8_t*)payloads[i],
            .payload_len = strlen(payloads[i]),
            .signature = NULL,
            .signature_len = 0,
            .event_id = ids[i],
        };
        assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    }
    assert(rampart_buffer_count(buf) == 10);

    for (int i = 0; i < 10; i++) {
        rampart_buffered_event_t out = {0};
        assert(rampart_buffer_peek_oldest(buf, &out) == RAMPART_BUFFER_OK);
        assert(out.payload_len == strlen(payloads[i]));
        assert(memcmp(out.payload, payloads[i], out.payload_len) == 0);
        assert(strcmp(out.event_id, ids[i]) == 0);
        assert(rampart_buffer_dequeue_oldest(buf) == RAMPART_BUFFER_OK);
    }
    assert(rampart_buffer_count(buf) == 0);

    rampart_buffer_destroy(buf);
}

static void test_peek_empty_returns_empty(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 4);
    rampart_buffer_t* buf = rampart_buffer_create(&st);

    rampart_buffered_event_t out = {0};
    assert(rampart_buffer_peek_oldest(buf, &out) == RAMPART_BUFFER_EMPTY);
    assert(rampart_buffer_dequeue_oldest(buf) == RAMPART_BUFFER_EMPTY);

    rampart_buffer_destroy(buf);
}

static void test_persistence_across_remount(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 8);

    /* Phase 1: enqueue two events */
    rampart_buffer_t* buf1 = rampart_buffer_create(&st);
    const char* p1 = "{\"first\":true}";
    const char* p2 = "{\"second\":true}";
    rampart_buffered_event_t ev1 = { .payload = (const uint8_t*)p1, .payload_len = strlen(p1),
                                     .signature = NULL, .signature_len = 0, .event_id = "ev-1" };
    rampart_buffered_event_t ev2 = { .payload = (const uint8_t*)p2, .payload_len = strlen(p2),
                                     .signature = NULL, .signature_len = 0, .event_id = "ev-2" };
    assert(rampart_buffer_enqueue(buf1, &ev1) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_enqueue(buf1, &ev2) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_count(buf1) == 2);

    /* Destroy handle (simulates power loss) */
    rampart_buffer_destroy(buf1);

    /* Phase 2: recreate against same storage (simulates reboot) */
    rampart_buffer_t* buf2 = rampart_buffer_create(&st);
    assert(rampart_buffer_count(buf2) == 2);

    rampart_buffered_event_t out = {0};
    assert(rampart_buffer_peek_oldest(buf2, &out) == RAMPART_BUFFER_OK);
    assert(memcmp(out.payload, p1, strlen(p1)) == 0);

    rampart_buffer_destroy(buf2);
}

static void test_storage_full(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 3); /* only 3 slots */
    rampart_buffer_t* buf = rampart_buffer_create(&st);

    const char* p = "{\"x\":1}";
    rampart_buffered_event_t ev = { .payload = (const uint8_t*)p, .payload_len = strlen(p),
                                    .signature = NULL, .signature_len = 0, .event_id = "x" };

    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_count(buf) == 3);

    /* Fourth enqueue should fail: full */
    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_FULL);
    assert(rampart_buffer_count(buf) == 3);

    rampart_buffer_destroy(buf);
}

static void test_write_failure_keeps_state_consistent(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    m.fail_write_after = 2; /* allow 2 writes, then fail */
    rampart_buffer_storage_t st = make_mock_storage(&m, 8);
    rampart_buffer_t* buf = rampart_buffer_create(&st);

    const char* p = "{\"ok\":true}";
    rampart_buffered_event_t ev = { .payload = (const uint8_t*)p, .payload_len = strlen(p),
                                    .signature = NULL, .signature_len = 0, .event_id = "w" };

    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);
    /* Third write should fail */
    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_WRITE_ERR);
    /* Count should still be 2 (failed write did not increment) */
    assert(rampart_buffer_count(buf) == 2);

    /* Existing events should still be readable */
    rampart_buffered_event_t out = {0};
    assert(rampart_buffer_peek_oldest(buf, &out) == RAMPART_BUFFER_OK);
    assert(memcmp(out.payload, p, strlen(p)) == 0);

    rampart_buffer_destroy(buf);
}

static void test_byte_identity_on_replay(void) {
    mock_storage_ctx_t m;
    mock_reset(&m);
    rampart_buffer_storage_t st = make_mock_storage(&m, 4);
    rampart_buffer_t* buf = rampart_buffer_create(&st);

    /* Simulate a real-ish MQTT envelope with binary signature */
    const char* original_payload = "{\"v\":2,\"schema_version\":2,\"device_id\":\"ITV-DEV-001\","
        "\"event_id\":\"byte-id-test\",\"event_type\":\"LOCATION_REPORT\"}";
    const uint8_t original_sig[] = {
        0x30, 0x45, 0x02, 0x21, 0x00, 0xAB, 0xCD, 0xEF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x01, 0x23,
        0x02, 0x20, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
        0x32, 0x10, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
        0x32, 0x10, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
        0x32, 0x10, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
        0x32, 0x10,
    };

    rampart_buffered_event_t ev = {
        .payload = (const uint8_t*)original_payload,
        .payload_len = strlen(original_payload),
        .signature = original_sig,
        .signature_len = sizeof(original_sig),
        .event_id = "byte-id-test",
    };

    assert(rampart_buffer_enqueue(buf, &ev) == RAMPART_BUFFER_OK);

    rampart_buffered_event_t out = {0};
    assert(rampart_buffer_peek_oldest(buf, &out) == RAMPART_BUFFER_OK);

    /* CRITICAL: replayed bytes must be byte-identical to original */
    assert(out.payload_len == strlen(original_payload));
    assert(memcmp(out.payload, original_payload, out.payload_len) == 0);
    assert(out.signature_len == sizeof(original_sig));
    assert(memcmp(out.signature, original_sig, out.signature_len) == 0);
    assert(strcmp(out.event_id, "byte-id-test") == 0);

    rampart_buffer_destroy(buf);
}

/* ---- Main ---- */

int main(void) {
    printf("rampart_buffer host tests\n");
    printf("=========================================\n");

    TEST(test_enqueue_peek_dequeue_roundtrip);
    TEST(test_fifo_ordering_10_events);
    TEST(test_peek_empty_returns_empty);
    TEST(test_persistence_across_remount);
    TEST(test_storage_full);
    TEST(test_write_failure_keeps_state_consistent);
    TEST(test_byte_identity_on_replay);

    printf("=========================================\n");
    printf("%d/%d tests passed\n", tests_passed, tests_run);

    return (tests_passed == tests_run) ? 0 : 1;
}
