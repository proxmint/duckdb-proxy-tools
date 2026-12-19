#include "proxy_line.h"

#include <stdio.h>
#include <string.h>

static const char *const SCHEMES[] = {"http", "https", "socks4", "socks4a", "socks5", "socks5h"};

static const slice ABSENT = {NULL, 0};

// Not <ctype.h>: those depend on the locale and are undefined for bytes above 127 in a signed char.
static bool is_digit(char c) {
	return c >= '0' && c <= '9';
}
static char lower(char c) {
	return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
}
static bool is_alnum(char c) {
	return is_digit(c) || (lower(c) >= 'a' && lower(c) <= 'z');
}
static int hex(char c) {
	if (is_digit(c)) {
		return c - '0';
	}
	c = lower(c);
	return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static slice cut(slice s, size_t from, size_t to) {
	slice r = {s.ptr + from, to - from};
	return r;
}
// Position of the first or last `c`, or s.len when there is none.
static size_t first_of(slice s, char c) {
	size_t i = 0;
	while (i < s.len && s.ptr[i] != c) {
		i++;
	}
	return i;
}
static size_t last_of(slice s, char c) {
	for (size_t i = s.len; i > 0; i--) {
		if (s.ptr[i - 1] == c) {
			return i - 1;
		}
	}
	return s.len;
}

slice proxy_scheme(slice s) {
	for (size_t k = 0; k < sizeof(SCHEMES) / sizeof(*SCHEMES); k++) {
		size_t n = strlen(SCHEMES[k]), i = 0;
		while (i < n && i < s.len && lower(s.ptr[i]) == SCHEMES[k][i]) {
			i++;
		}
		if (i == n && n == s.len) {
			slice r = {SCHEMES[k], n};
			return r;
		}
	}
	return ABSENT;
}

static int read_port(slice s) { // 0: not a port
	int n = 0;
	if (s.len == 0 || s.len > 5) {
		return 0;
	}
	for (size_t i = 0; i < s.len; i++) {
		if (!is_digit(s.ptr[i])) {
			return 0;
		}
		n = n * 10 + (s.ptr[i] - '0');
	}
	return n <= 65535 ? n : 0;
}

// An IPv4 address, a host name with a dot, localhost, or an IPv6 address in brackets. `bare` also
// takes a name without a dot (http://proxy:3128); elsewhere that would make "user:1234" a proxy.
static bool read_host(slice s, bool bare, proxy_line *out) {
	if (s.len >= 4 && s.ptr[0] == '[' && s.ptr[s.len - 1] == ']') {
		int colons = 0;
		for (size_t i = 1; i + 1 < s.len; i++) {
			if (s.ptr[i] == ':') {
				colons++;
			} else if (hex(s.ptr[i]) < 0 && s.ptr[i] != '.') {
				return false;
			}
		}
		out->host = cut(s, 1, s.len - 1);
		out->ipv6 = true;
		return colons >= 2;
	}
	size_t label = 0;
	int dots = 0;
	for (size_t i = 0; i < s.len; i++) {
		if (s.ptr[i] == '.') {
			if (label == 0) {
				return false;
			}
			dots++;
			label = 0;
		} else if (is_alnum(s.ptr[i]) || s.ptr[i] == '-') {
			label++;
		} else {
			return false;
		}
	}
	out->host = s;
	out->ipv6 = false;
	return label > 0 && (dots > 0 || bare || (s.len == 9 && memcmp(s.ptr, "localhost", 9) == 0));
}

static bool read_host_port(slice s, bool bare, proxy_line *out) {
	size_t colon = last_of(s, ':');
	if (colon == s.len) {
		return false;
	}
	out->port = read_port(cut(s, colon + 1, s.len));
	return out->port > 0 && read_host(cut(s, 0, colon), bare, out);
}

// user:pass, split at the first colon because a password may hold more of them.
static bool read_login(slice s, proxy_line *out) {
	size_t colon = first_of(s, ':');
	if (colon == 0 || colon == s.len) {
		return false;
	}
	out->user = cut(s, 0, colon);
	out->pass = cut(s, colon + 1, s.len);
	return true;
}

// host:port@user:pass. The password may contain "@", so split at the first one.
static bool read_host_at_login(slice s, proxy_line *out) {
	size_t at = first_of(s, '@');
	return at < s.len && read_host_port(cut(s, 0, at), false, out) && read_login(cut(s, at + 1, s.len), out);
}

// user:pass@host:port. Same reason, so split at the last one.
static bool read_login_at_host(slice s, bool url, bool bare, proxy_line *out) {
	size_t at = last_of(s, '@');
	if (at == s.len || at == 0 || !read_host_port(cut(s, at + 1, s.len), bare, out)) {
		return false;
	}
	slice login = cut(s, 0, at);
	if (url && first_of(login, ':') == login.len) {
		out->user = login; // http://API_KEY@host:port
	} else if (!read_login(login, out)) {
		return false;
	}
	out->encoded = url;
	return true;
}

// host:port, host:port:user:pass or user:pass:host:port
static bool read_colons(slice s, bool bare, proxy_line *out) {
	size_t host_end = s.len > 0 && s.ptr[0] == '[' ? first_of(s, ']') : 0;
	host_end += first_of(cut(s, host_end, s.len), ':');
	if (host_end == s.len) {
		return false;
	}
	slice rest = cut(s, host_end + 1, s.len);
	size_t port_end = first_of(rest, ':');
	if (port_end == rest.len) {
		return read_host_port(s, bare, out);
	}
	slice login = cut(rest, port_end + 1, rest.len);
	if (first_of(login, ':') == login.len) {
		return false; // host:port:user, which is a cut-off line
	}
	out->port = read_port(cut(rest, 0, port_end));
	if (out->port > 0 && read_host(cut(s, 0, host_end), false, out)) {
		return login.len == 1 || read_login(login, out); // "host:port::" has an empty login
	}
	size_t port_colon = last_of(s, ':');
	size_t host_colon = last_of(cut(s, 0, port_colon), ':');
	return read_host_port(cut(s, host_colon + 1, s.len), false, out) && read_login(cut(s, 0, host_colon), out);
}

static bool is_space(char c) {
	return c == ' ' || (c >= '\t' && c <= '\r');
}

bool proxy_line_parse(const char *text, size_t len, proxy_line *out) {
	slice s = {text, len};
	memset(out, 0, sizeof(*out));
	while (s.len > 0 && is_space(s.ptr[0])) {
		s = cut(s, 1, s.len);
	}
	while (s.len > 0 && is_space(s.ptr[s.len - 1])) {
		s.len--;
	}
	for (size_t i = 0; i < s.len; i++) {
		if ((unsigned char)s.ptr[i] < 0x20 || s.ptr[i] == 0x7f) {
			return false; // two lines in one value, or binary junk
		}
	}

	size_t name = 0;
	while (name < s.len && is_alnum(s.ptr[name])) {
		name++;
	}
	if (name > 0 && s.len - name >= 3 && memcmp(s.ptr + name, "://", 3) == 0) {
		out->scheme = proxy_scheme(cut(s, 0, name));
		if (!out->scheme.ptr) {
			return false;
		}
		s = cut(s, name + 3, s.len);
		if (s.len > 0 && s.ptr[s.len - 1] == '/') {
			s.len--;
		}
	}

	// In a URL the login always comes first, so that reading wins there. Colons go last: the "@" may
	// just be part of a password.
	if (!out->scheme.ptr) {
		return read_host_at_login(s, out) || read_login_at_host(s, false, false, out) || read_colons(s, false, out);
	}
	// A host without a dot only when nothing stricter fits: "http://gw.example.com:80@bob:123".
	return read_login_at_host(s, true, false, out) || read_host_at_login(s, out) || read_colons(s, false, out) ||
	       read_login_at_host(s, true, true, out) || read_colons(s, true, out);
}

static bool valid_utf8(const char *text, size_t len) {
	const unsigned char *s = (const unsigned char *)text;
	for (size_t i = 0; i < len;) {
		unsigned char c = s[i];
		size_t n = c < 0x80 ? 1 : c >= 0xC2 && c < 0xE0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
		if (n == 0 || n > len - i) {
			return false;
		}
		for (size_t k = 1; k < n; k++) {
			if ((s[i + k] & 0xC0) != 0x80) {
				return false;
			}
		}
		// Too long an encoding, a surrogate, or past U+10FFFF.
		if ((c == 0xE0 && s[i + 1] < 0xA0) || (c == 0xED && s[i + 1] > 0x9F) || (c == 0xF0 && s[i + 1] < 0x90) ||
		    (c == 0xF4 && s[i + 1] > 0x8F)) {
			return false;
		}
		i += n;
	}
	return true;
}

size_t proxy_decode(slice s, char *out) {
	size_t n = 0;
	bool ok = true;
	for (size_t i = 0; i < s.len && ok; i++) {
		if (s.ptr[i] != '%') {
			out[n++] = s.ptr[i];
		} else if (s.len - i > 2 && hex(s.ptr[i + 1]) >= 0 && hex(s.ptr[i + 2]) >= 0) {
			out[n++] = (char)(hex(s.ptr[i + 1]) * 16 + hex(s.ptr[i + 2]));
			i += 2;
		} else {
			ok = false;
		}
	}
	if (ok && valid_utf8(out, n)) {
		return n;
	}
	if (s.len > 0) {
		memcpy(out, s.ptr, s.len);
	}
	return s.len;
}

static size_t append(char *out, size_t n, slice s) {
	memcpy(out + n, s.ptr, s.len);
	return n + s.len;
}

// Percent-encodes everything RFC 3986 doesn't allow as is in the user part of a URL.
static size_t append_encoded(char *out, size_t n, const char *s, size_t len) {
	for (size_t i = 0; i < len; i++) {
		if (is_alnum(s[i]) || (s[i] != '\0' && strchr("-._~!$&'()*+,;=", s[i]))) {
			out[n++] = s[i];
		} else {
			out[n++] = '%';
			out[n++] = "0123456789ABCDEF"[(unsigned char)s[i] >> 4];
			out[n++] = "0123456789ABCDEF"[(unsigned char)s[i] & 15];
		}
	}
	return n;
}

static size_t append_login(char *out, size_t n, slice s, bool encoded) {
	if (!encoded) {
		return append_encoded(out, n, s.ptr, s.len);
	}
	// Decode into the far end of this part's own room (3 bytes a character), then encode forward.
	// Byte k is read at n + 2 * len + k and written at most at n + 3 * k + 2, so it is never overtaken
	// before it is read.
	char *plain = out + n + 2 * s.len;
	return append_encoded(out, n, plain, proxy_decode(s, plain));
}

size_t proxy_line_url(const proxy_line *p, slice default_scheme, char *out) {
	static const slice SEP = {"://", 3}, AT = {"@", 1}, COLON = {":", 1}, OPEN = {"[", 1}, CLOSE = {"]", 1};
	size_t n = append(out, 0, p->scheme.ptr ? p->scheme : default_scheme);
	n = append(out, n, SEP);
	if (p->user.ptr) {
		n = append_login(out, n, p->user, p->encoded);
		if (p->pass.ptr) {
			n = append(out, n, COLON);
			n = append_login(out, n, p->pass, p->encoded);
		}
		n = append(out, n, AT);
	}
	if (p->ipv6) {
		n = append(out, n, OPEN);
	}
	n = append(out, n, p->host);
	if (p->ipv6) {
		n = append(out, n, CLOSE);
	}
	char port[8];
	slice tail = {port, (size_t)snprintf(port, sizeof(port), ":%d", p->port)};
	return append(out, n, tail);
}
