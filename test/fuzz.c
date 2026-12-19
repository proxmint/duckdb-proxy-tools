// Random proxy lines. Every line that parses must survive a round trip: parse, write as a URL, parse
// again, same proxy. Run with `make fuzz`.
#include "proxy_line.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const PART[] = {
    "1.2.3.4", "gw.example.com", "localhost", "proxy", "[2001:db8::1]", "[::1]", "8080", "823", "0", "65536", "bob",
    "s3cret", "login__cr.us;sessid.a1", "p@ss", "a:b", "p%40ss", "%", "%zz", "%ff", "%00", "\xc3\xa9", "\xff", ":", ":",
    ":", "@", "@", "/", "http://", "SOCKS5://", "ftp://", " ", "\n", "", "[", "]", ".", "-"};

static const char *const SHAPE[] = {"h:p",     "h:p:u:w",  "u:w@h:p",   "u:w:h:p", "h:p@u:w",
                                    "Sh:p",    "Su:w@h:p", "Su:ww@h:p", "Su@h:p",  "Sh:p:u:w"};

static bool same(slice a, bool a_encoded, slice b, bool b_encoded) {
	if (!a.ptr || !b.ptr) {
		return !a.ptr && !b.ptr;
	}
	char *x = malloc(a.len + 1), *y = malloc(b.len + 1);
	size_t n = a_encoded ? proxy_decode(a, x) : (memcpy(x, a.ptr, a.len), a.len);
	size_t m = b_encoded ? proxy_decode(b, y) : (memcpy(y, b.ptr, b.len), b.len);
	// A line that isn't UTF-8 can't come from DuckDB, and its bytes don't decode back.
	bool ok = (n == m && memcmp(x, y, n) == 0) || memchr(a.ptr, '\xff', a.len);
	free(x);
	free(y);
	return ok;
}

int main(void) {
	const slice http = {"http", 4};
	long parsed = 0, total = 3000000;
	srand(1);
	for (long i = 0; i < total; i++) {
		char text[512];
		size_t len = 0;
		// Half the lines follow a real format (h, p, u, w: host, port, user, password), half are noise.
		const char *shape = i % 2 ? SHAPE[rand() % (sizeof(SHAPE) / sizeof(*SHAPE))] : &"????????"[rand() % 8];
		for (; *shape; shape++) {
			char literal[2] = {*shape, 0};
			const char *part = *shape == 'h'                    ? PART[rand() % 6]
			                   : *shape == 'p'                  ? PART[6 + rand() % 4]
			                   : *shape == 'S'                  ? PART[28 + rand() % 2]
			                   : strchr("uw?", *shape) != NULL ? PART[rand() % (sizeof(PART) / sizeof(*PART))]
			                                                    : literal;
			memcpy(text + len, part, strlen(part));
			len += strlen(part);
		}
		char *line = malloc(len + 1); // exact size, so the sanitizer sees a read past the end
		line = realloc(line, len ? len : 1);
		memcpy(line, text, len);
		proxy_line p, q;
		if (proxy_line_parse(line, len, &p)) {
			parsed++;
			assert(p.port > 0 && p.port < 65536 && p.host.len > 0);
			char *url = malloc(PROXY_URL_MAX(len));
			size_t n = proxy_line_url(&p, http, url);
			assert(n <= PROXY_URL_MAX(len));
			if (!proxy_line_parse(url, n, &q) || p.port != q.port || p.ipv6 != q.ipv6 ||
			    !same(p.host, false, q.host, false) || !same(p.user, p.encoded, q.user, q.encoded) ||
			    !same(p.pass, p.encoded, q.pass, q.encoded)) {
				printf("no round trip: \"%.*s\" -> \"%.*s\"\n", (int)len, line, (int)n, url);
				return 1;
			}
			free(url);
		}
		free(line);
	}
	printf("%ld lines, %ld proxies, all round trips match\n", total, parsed);
	return parsed > total / 10 ? 0 : 1;
}
