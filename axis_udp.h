#ifndef CUSTHUB_AXIS_UDP_H
#define CUSTHUB_AXIS_UDP_H

#include <stddef.h>
#include <stdint.h>

#define AXIS_UDP_PUBLIC_KEY 32
#define AXIS_UDP_WIRE_MAX 1232
/* The AXIS header and tag take 32 bytes. One byte distinguishes data from keepalives. */
#define AXIS_UDP_PAYLOAD_MAX (AXIS_UDP_WIRE_MAX - 32 - 1)

typedef struct axis_udp_session axis_udp_session;
typedef int (*axis_udp_emit)(void *ctx, const uint8_t *packet, size_t len);

typedef struct {
    axis_udp_session *(*new_session)(uint8_t public_key[AXIS_UDP_PUBLIC_KEY], size_t payload_max);
    void (*free_session)(axis_udp_session *session);
    int (*bind)(axis_udp_session *session, const uint8_t public_key[AXIS_UDP_PUBLIC_KEY]);
    int (*ready)(const axis_udp_session *session);
    void (*start)(axis_udp_session *session, axis_udp_emit emit, void *ctx);
    void (*tick)(axis_udp_session *session, axis_udp_emit emit, void *ctx);
    int (*send)(axis_udp_session *session, const uint8_t *data, size_t len, axis_udp_emit emit, void *ctx);
    /* Returns the length of one authenticated datagram or -1 for control/invalid packets. */
    int (*receive)(axis_udp_session *session, const uint8_t *packet, size_t len,
                   uint8_t *data, axis_udp_emit emit, void *ctx);
} axis_udp_api;

/* The AXIS-enabled entry point installs the backend before starting CustHub. */
extern const axis_udp_api *axis_udp;

#endif
