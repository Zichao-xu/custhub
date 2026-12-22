/* Identity layer: verify ssh-keygen -Y sign signatures (OpenSSH PROTOCOL.sshsig); accept only ed25519 + sha512 and only the supplied public key
 * (0.2 dropped support for signing with 2-hour certificates issued by the relay CA along with 6-digit verification codes, design-v3 section 0, item 10)
 * All algorithms come from Monocypher (including the ed25519 / sha512 modules, compatible with OpenSSH's ed25519) */
#include "mesh.h"
#include "vendor/monocypher.h"
#include "vendor/monocypher-ed25519.h"
#include <string.h>

typedef struct { const uint8_t *p; size_t n; } rd_t;

static int rd_u32(rd_t *r, uint32_t *v)
{
    if (r->n < 4) return -1;
    *v = ((uint32_t)r->p[0] << 24) | ((uint32_t)r->p[1] << 16) | ((uint32_t)r->p[2] << 8) | r->p[3];
    r->p += 4; r->n -= 4;
    return 0;
}

static int rd_str(rd_t *r, const uint8_t **s, size_t *len)
{
    uint32_t l;
    if (rd_u32(r, &l) || l > r->n) return -1;
    *s = r->p; *len = l;
    r->p += l; r->n -= l;
    return 0;
}

static int is(const uint8_t *s, size_t n, const char *lit) { return n == strlen(lit) && memcmp(s, lit, n) == 0; }

static void put_str(uint8_t *b, size_t *o, const void *s, size_t n)
{
    b[(*o)++] = (uint8_t)(n >> 24); b[(*o)++] = (uint8_t)(n >> 16);
    b[(*o)++] = (uint8_t)(n >> 8);  b[(*o)++] = (uint8_t)n;
    memcpy(b + *o, s, n); *o += n;
}

#define BEGIN "-----BEGIN SSH SIGNATURE-----"
#define END   "-----END SSH SIGNATURE-----"

/* arm is the original signature text (may follow other text); return 1 if the signing key is in keys, the namespace is ns, and the signed message is msg, otherwise 0 */
int sshsig_verify(const char *arm, const uint8_t *msg, size_t mlen, const char *ns, uint8_t (*keys)[32], int nkeys)
{
    const char *b = strstr(arm, BEGIN), *e = strstr(arm, END);
    if (!b || !e || e < b) return 0;
    b += strlen(BEGIN);
    uint8_t blob[2048];
    long bl = b64_decode(b, (size_t)(e - b), blob, sizeof blob);
    if (bl < 10 || memcmp(blob, "SSHSIG", 6) != 0) return 0;
    rd_t r = { blob + 6, (size_t)bl - 6 };
    uint32_t ver;
    const uint8_t *pk, *sns, *res, *halg, *sig;
    size_t pkl, snsl, resl, halgl, sigl;
    if (rd_u32(&r, &ver) || ver != 1) return 0;
    if (rd_str(&r, &pk, &pkl) || rd_str(&r, &sns, &snsl) || rd_str(&r, &res, &resl) ||
        rd_str(&r, &halg, &halgl) || rd_str(&r, &sig, &sigl) || r.n != 0) return 0;
    if (!is(sns, snsl, ns) || !is(halg, halgl, "sha512") || resl > 256 || snsl > 64) return 0;
    rd_t k = { pk, pkl };                                  /* Public key: string "ssh-ed25519" + string(32) */
    const uint8_t *kt, *kd; size_t ktl, kdl;
    if (rd_str(&k, &kt, &ktl) || rd_str(&k, &kd, &kdl) || k.n || !is(kt, ktl, "ssh-ed25519") || kdl != 32) return 0;
    rd_t s = { sig, sigl };                                /* Signature: string "ssh-ed25519" + string(64) */
    const uint8_t *st, *sd; size_t stl, sdl;
    if (rd_str(&s, &st, &stl) || rd_str(&s, &sd, &sdl) || s.n || !is(st, stl, "ssh-ed25519") || sdl != 64) return 0;
    int known = 0;
    for (int i = 0; i < nkeys && !known; i++) known = memcmp(keys[i], kd, 32) == 0;
    if (!known) return 0;
    /* Signed data: "SSHSIG" || string(namespace) || string(reserved) || string("sha512") || string(SHA512(message)) */
    uint8_t h[64], tbs[6 + 4 + 64 + 4 + 256 + 4 + 6 + 4 + 64];
    size_t o = 6;
    crypto_sha512(h, msg, mlen);
    memcpy(tbs, "SSHSIG", 6);
    put_str(tbs, &o, sns, snsl); put_str(tbs, &o, res, resl); put_str(tbs, &o, "sha512", 6); put_str(tbs, &o, h, 64);
    return crypto_ed25519_check(sd, kd, tbs, o) == 0;
}
