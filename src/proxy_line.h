#pragma once

#include <stdbool.h>
#include <stddef.h>

typedef struct {
	const char *ptr; // NULL: absent
	size_t len;
} slice;

typedef struct {
	slice scheme; // lower case, absent when the line has none
	slice host;   // IPv6 without its brackets
	int port;
	slice user;
	slice pass;
	bool ipv6;
	bool encoded; // user and pass came from a URL, so they may be percent-encoded
} proxy_line;

// Reads one proxy line in any common format. False when it isn't a proxy. The slices point into
// `text` (or at constants), so they live as long as it does.
bool proxy_line_parse(const char *text, size_t len, proxy_line *out);

// The known scheme equal to `s` without regard to case, or an absent slice.
slice proxy_scheme(slice s);

// Percent-decodes `s` into `out` (at least s.len bytes) and returns the length. Text that is not a
// valid encoding of UTF-8 is copied unchanged.
size_t proxy_decode(slice s, char *out);

// Writes the line as scheme://user:pass@host:port into `out`, which needs PROXY_URL_MAX(len) bytes
// for a line of `len` bytes. Returns the length.
#define PROXY_URL_MAX(len) (3 * (len) + 32)
size_t proxy_line_url(const proxy_line *p, slice default_scheme, char *out);
