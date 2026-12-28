/* A token's extent includes its children. Strings are decoded UTF-8. */
#ifndef MCP_JSON_H
#define MCP_JSON_H
#include <stddef.h>
typedef struct { char type; const char *text; size_t end; } mj_token;
typedef struct { char *data; mj_token *v; size_t count, cap; } mj_doc;
int mj_read(mj_doc *d, const char *input, size_t size);
void mj_free(mj_doc *d);
const mj_token *mj_get(const mj_token *object, const char *key);
#endif
