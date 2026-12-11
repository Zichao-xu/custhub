/* Let the embedded transport use CustHub's existing operating-system entropy. */
#include "mesh.h"
#include "axis/crypto.h"

int axis_randombytes(uint8_t *out, size_t len)
{
    rnd(out, len);
    return 0;
}
