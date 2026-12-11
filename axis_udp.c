/* AXIS runs end to end over one CustHub stream already authorized by a pass. */
#include "axis_udp.h"
#include "axis/device.h"
#include "mesh.h"
#include <stdlib.h>
#include <string.h>

struct axis_udp_session {
    axis_device device;
    axis_dpeer *peer;
    size_t payload_max;
    int ready;
};

/* The enclosing CustHub link already frames and segments large datagrams. */
#define AXIS_FRAME_MAX (DGMAX + AXIS_OVERHEAD + 1)
_Static_assert(AXIS_FRAME_MAX <= MAXMSG - 5 - 16, "AXIS datagram must fit in a CustHub frame");

/* CustHub owns the path. AXIS packets for this endpoint go on the same stream. */
static const axis_endpoint stream_endpoint = { 1, { 1 } };

static uint64_t now_ns(void)
{
    return (uint64_t)now_ms() * 1000000;
}

static void free_session(axis_udp_session *session)
{
    if (!session) return;
    axis_device_free(&session->device);
    free(session);
}

static axis_udp_session *new_session(uint8_t public_key[AXIS_UDP_PUBLIC_KEY], size_t payload_max)
{
    uint8_t private_key[AXIS_UDP_PUBLIC_KEY];
    if (axis_randombytes(private_key, sizeof private_key)) {
        axis_wipe(private_key, sizeof private_key);
        return NULL;
    }
    axis_udp_session *session = calloc(1, sizeof *session);
    int failed = !session || axis_device_init(&session->device, private_key, 1);
    axis_wipe(private_key, sizeof private_key);
    if (failed) {
        free_session(session);
        return NULL;
    }
    session->payload_max = payload_max;
    memcpy(public_key, session->device.id.pub, AXIS_UDP_PUBLIC_KEY);
    return session;
}

static int bind_peer(axis_udp_session *session, const uint8_t public_key[AXIS_UDP_PUBLIC_KEY])
{
    session->peer = axis_device_add_peer(&session->device, public_key, NULL, &stream_endpoint);
    return session->peer ? 0 : -1;
}

static int ready(const axis_udp_session *session)
{
    return session->ready;
}

static axis_keypair *tx_key(axis_udp_session *session, axis_udp_emit emit, void *ctx)
{
    axis_out out;
    axis_keypair *key = axis_device_tx(&session->device, session->peer, now_ns(), &out);
    if (out.len) emit(ctx, out.msg, out.len);
    return key;
}

static void start(axis_udp_session *session, axis_udp_emit emit, void *ctx)
{
    axis_keypair *key = tx_key(session, emit, ctx);
    if (key) axis_keypair_put(key);
}

struct tick_output { axis_udp_emit emit; void *ctx; };

static void tick_emit(void *ctx, const axis_out *out)
{
    struct tick_output *output = ctx;
    output->emit(output->ctx, out->msg, out->len);
}

static void tick(axis_udp_session *session, axis_udp_emit emit, void *ctx)
{
    struct tick_output output = { emit, ctx };
    axis_device_tick(&session->device, now_ns(), tick_emit, &output);
}

static int send_datagram(axis_udp_session *session, const uint8_t *data, size_t len, axis_udp_emit emit, void *ctx)
{
    if (len > session->payload_max) return -1;
    axis_keypair *key = tx_key(session, emit, ctx);
    if (!key) return -1;

    static uint8_t wire[AXIS_FRAME_MAX];
    wire[AXIS_HDR_LEN] = 1;
    memcpy(wire + AXIS_HDR_LEN + 1, data, len);
    axis_buf packet = { wire, (uint32_t)(len + 1), sizeof wire };
    size_t sealed = axis_seal_batch(key, &packet, 1);
    axis_keypair_put(key);
    return sealed ? emit(ctx, wire, packet.len) : -1;
}

static int receive(axis_udp_session *session, const uint8_t *packet, size_t len,
                   uint8_t *data, axis_udp_emit emit, void *ctx)
{
    if (len > session->payload_max + AXIS_OVERHEAD + 1) return -1;
    uint64_t now = now_ns();
    uint32_t index;
    if (axis_peek_index(packet, len, &index)) {
        axis_out out;
        int rc;
        if (axis_device_control(&session->device, now, 0, packet, len, &stream_endpoint, &out, &rc))
            session->ready = 1;
        if (out.len) emit(ctx, out.msg, out.len);
        return -1;
    }

    axis_dpeer *peer;
    axis_keypair *key = axis_device_rx(&session->device, index, now, &peer);
    if (!key) return -1;
    static uint8_t wire[AXIS_FRAME_MAX];
    uint8_t status;
    memcpy(wire, packet, len);
    axis_buf in = { wire, (uint32_t)len, sizeof wire };
    int payload = -1;
    if (axis_open_batch(key, &in, 1, &status)) {
        axis_device_rx_ok(&session->device, peer, key, &stream_endpoint, now, in.len != 0);
        session->ready = 1;
        if (in.len && wire[AXIS_HDR_LEN] == 1) {
            payload = (int)in.len - 1;
            memcpy(data, wire + AXIS_HDR_LEN + 1, (size_t)payload);
        }
    }
    axis_keypair_put(key);
    return payload;
}

static const axis_udp_api backend = {
    .new_session = new_session,
    .free_session = free_session,
    .bind = bind_peer,
    .ready = ready,
    .start = start,
    .tick = tick,
    .send = send_datagram,
    .receive = receive,
};

int main(int argc, char **argv)
{
    axis_udp = &backend;
    rel_set_args(argv);
    return cmd_mesh(argc, argv);
}
