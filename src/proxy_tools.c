#include "duckdb_extension.h"

#include "proxy_line.h"

#include <stdlib.h>

DUCKDB_EXTENSION_EXTERN

static slice read_string(duckdb_vector vector, idx_t row) {
	duckdb_string_t *value = (duckdb_string_t *)duckdb_vector_get_data(vector) + row;
	slice s = {duckdb_string_t_data(value), duckdb_string_t_length(*value)};
	return s;
}

static bool is_null(duckdb_vector vector, idx_t row) {
	uint64_t *validity = duckdb_vector_get_validity(vector);
	return validity && !duckdb_validity_row_is_valid(validity, row);
}

static void set_null(duckdb_vector vector, idx_t row) {
	duckdb_vector_ensure_validity_writable(vector);
	duckdb_validity_set_row_invalid(duckdb_vector_get_validity(vector), row);
}

// A buffer that grows to the longest value of a chunk. False (and an error on the query) when out of memory.
static bool reserve(duckdb_function_info info, char **buffer, size_t *capacity, size_t needed) {
	if (needed <= *capacity) {
		return true;
	}
	char *grown = (char *)realloc(*buffer, needed);
	if (!grown) {
		duckdb_scalar_function_set_error(info, "proxy_tools: out of memory");
		return false;
	}
	*buffer = grown;
	*capacity = needed;
	return true;
}

enum { SCHEME, HOST, PORT, USERNAME, PASSWORD, FIELDS };

static void set_text(duckdb_vector vector, idx_t row, slice s) {
	if (s.ptr) {
		duckdb_vector_assign_string_element_len(vector, row, s.ptr, s.len);
	} else {
		set_null(vector, row);
	}
}

// parse_proxy(line) -> STRUCT(scheme, host, port, username, password), NULL when it isn't a proxy
static void ParseProxy(duckdb_function_info info, duckdb_data_chunk input, duckdb_vector output) {
	duckdb_vector lines = duckdb_data_chunk_get_vector(input, 0);
	duckdb_vector field[FIELDS];
	for (idx_t i = 0; i < FIELDS; i++) {
		field[i] = duckdb_struct_vector_get_child(output, i);
	}
	int32_t *ports = (int32_t *)duckdb_vector_get_data(field[PORT]);
	char *buffer = NULL;
	size_t capacity = 0;
	idx_t rows = duckdb_data_chunk_get_size(input);
	for (idx_t row = 0; row < rows; row++) {
		proxy_line p;
		slice line = {NULL, 0};
		if (!is_null(lines, row)) {
			line = read_string(lines, row);
		}
		if (!line.ptr || !proxy_line_parse(line.ptr, line.len, &p)) {
			set_null(output, row);
			for (idx_t i = 0; i < FIELDS; i++) {
				set_null(field[i], row);
			}
			continue;
		}
		set_text(field[SCHEME], row, p.scheme);
		set_text(field[HOST], row, p.host);
		ports[row] = p.port;
		slice login[2] = {p.user, p.pass};
		for (int i = 0; i < 2; i++) {
			if (login[i].ptr && p.encoded) {
				if (!reserve(info, &buffer, &capacity, login[i].len + 1)) {
					free(buffer);
					return;
				}
				login[i].len = proxy_decode(login[i], buffer);
				login[i].ptr = buffer;
			}
			set_text(field[USERNAME + i], row, login[i]);
		}
	}
	free(buffer);
}

// proxy_url(line [, default_scheme]) -> VARCHAR, NULL when the line isn't a proxy
static void ProxyUrl(duckdb_function_info info, duckdb_data_chunk input, duckdb_vector output) {
	bool has_scheme = duckdb_data_chunk_get_column_count(input) > 1;
	duckdb_vector lines = duckdb_data_chunk_get_vector(input, 0);
	duckdb_vector schemes = has_scheme ? duckdb_data_chunk_get_vector(input, 1) : NULL;
	char *buffer = NULL;
	size_t capacity = 0;
	idx_t rows = duckdb_data_chunk_get_size(input);
	for (idx_t row = 0; row < rows; row++) {
		slice scheme = {"http", 4};
		if (is_null(lines, row) || (has_scheme && is_null(schemes, row))) {
			set_null(output, row);
			continue;
		}
		if (has_scheme) {
			scheme = proxy_scheme(read_string(schemes, row));
			if (!scheme.ptr) {
				duckdb_scalar_function_set_error(
				    info, "proxy_url: the default scheme must be http, https, socks4, socks4a, socks5 or socks5h");
				break;
			}
		}
		slice line = read_string(lines, row);
		proxy_line p;
		if (!proxy_line_parse(line.ptr, line.len, &p)) {
			set_null(output, row);
			continue;
		}
		if (!reserve(info, &buffer, &capacity, PROXY_URL_MAX(line.len))) {
			break;
		}
		duckdb_vector_assign_string_element_len(output, row, buffer, proxy_line_url(&p, scheme, buffer));
	}
	free(buffer);
}

static bool RegisterParseProxy(duckdb_connection connection) {
	duckdb_logical_type text = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
	duckdb_logical_type number = duckdb_create_logical_type(DUCKDB_TYPE_INTEGER);
	duckdb_logical_type types[FIELDS] = {text, text, number, text, text};
	const char *names[FIELDS] = {"scheme", "host", "port", "username", "password"};
	duckdb_logical_type result = duckdb_create_struct_type(types, names, FIELDS);

	duckdb_scalar_function function = duckdb_create_scalar_function();
	duckdb_scalar_function_set_name(function, "parse_proxy");
	duckdb_scalar_function_add_parameter(function, text);
	duckdb_scalar_function_set_return_type(function, result);
	duckdb_scalar_function_set_function(function, ParseProxy);
	bool ok = duckdb_register_scalar_function(connection, function) == DuckDBSuccess;

	duckdb_destroy_scalar_function(&function);
	duckdb_destroy_logical_type(&result);
	duckdb_destroy_logical_type(&number);
	duckdb_destroy_logical_type(&text);
	return ok;
}

static bool RegisterProxyUrl(duckdb_connection connection) {
	duckdb_logical_type text = duckdb_create_logical_type(DUCKDB_TYPE_VARCHAR);
	duckdb_scalar_function_set set = duckdb_create_scalar_function_set("proxy_url");
	bool ok = true;
	for (int parameters = 1; parameters <= 2; parameters++) {
		duckdb_scalar_function function = duckdb_create_scalar_function();
		duckdb_scalar_function_set_name(function, "proxy_url");
		for (int i = 0; i < parameters; i++) {
			duckdb_scalar_function_add_parameter(function, text);
		}
		duckdb_scalar_function_set_return_type(function, text);
		duckdb_scalar_function_set_function(function, ProxyUrl);
		ok = ok && duckdb_add_scalar_function_to_set(set, function) == DuckDBSuccess;
		duckdb_destroy_scalar_function(&function);
	}
	ok = ok && duckdb_register_scalar_function_set(connection, set) == DuckDBSuccess;
	duckdb_destroy_scalar_function_set(&set);
	duckdb_destroy_logical_type(&text);
	return ok;
}

DUCKDB_EXTENSION_ENTRYPOINT(duckdb_connection connection, duckdb_extension_info info,
                            struct duckdb_extension_access *access) {
	if (!RegisterParseProxy(connection) || !RegisterProxyUrl(connection)) {
		access->set_error(info, "proxy_tools: could not register its functions");
		return false;
	}
	return true;
}
