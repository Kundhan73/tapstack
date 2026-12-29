#ifndef HTTP_H
#define HTTP_H
#include "stack.h"

/* GET /          a short page
 * GET /bytes/N   N bytes of the test pattern
 * PUT or POST    replies with the size and checksum of the body */
bool http_serve(struct stack *s, uint16_t port);
/* Fetch a path, writing the response body to stdout; *done becomes 1 on
 * success and -1 on failure. */
void http_get(struct stack *s, uint32_t ip, uint16_t port, const char *path, int *done);

uint8_t pattern(uint64_t i);
#endif
