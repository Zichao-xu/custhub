/* C host for an independent foreground node. Only the worker touches the running mesh. */
#ifndef CUSTHUB_IOS_NODE_H
#define CUSTHUB_IOS_NODE_H
#include "mesh.h"

enum { INBOX_READ, INBOX_WRITE, PHOTO_READ, PHOTO_ADD, DEVICE_INFO, CHECKSUM, ACCESS_COUNT };
typedef enum { NO_NETWORK, AWAITING_APPROVAL, CONNECTING, CONNECTED, FAILED } node_state_t;

int node_prepare(const char *dir, const char *inbox, char code[8]);
int node_enroll(const char *file);
void node_foreground(int active);
node_state_t node_state(char name[32]);
int node_sharing(int item);
void node_share(int item, int on);
void node_start(void);
void node_battery(int percent);

/* Implemented by the system adapter. */
int photo_authorized(int add);
int photo_transfer(int add, const char *path, char *why, size_t cap);
#endif
