#ifndef TAP_H
#define TAP_H
int tap_open(const char *name); /* needs CAP_NET_ADMIN unless the device exists and is ours */
#endif
