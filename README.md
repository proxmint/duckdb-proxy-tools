# proxy_tools: proxy lists in DuckDB

A [DuckDB](https://duckdb.org) extension that reads proxy lines in any common format and writes clean proxy URLs. It only works
on text: no network access, nothing to configure.

```sql
INSTALL proxy_tools FROM community;
LOAD proxy_tools;
```

## parse_proxy(line)

Returns `STRUCT(scheme VARCHAR, host VARCHAR, port INTEGER, username VARCHAR, password VARCHAR)`, or `NULL` when the line isn't a
proxy.

```sql
SELECT parse_proxy('gw.example.com:8080:bob:s3cret');
-- {'scheme': NULL, 'host': gw.example.com, 'port': 8080, 'username': bob, 'password': s3cret}

SELECT parse_proxy('socks5://bob:p%40ss@[2001:db8::1]:1080').password;
-- p@ss
```

| Format | Example |
|---|---|
| host:port | `1.2.3.4:8080` |
| host:port:user:pass | `1.2.3.4:8080:bob:s3cret` |
| user:pass@host:port | `bob:s3cret@1.2.3.4:8080` |
| user:pass:host:port | `bob:s3cret:1.2.3.4:8080` |
| host:port@user:pass | `1.2.3.4:8080@bob:s3cret` |
| URL | `http://bob:s3cret@1.2.3.4:8080`, also `https`, `socks4`, `socks4a`, `socks5`, `socks5h` |

Passwords may contain `:` and `@`. IPv6 addresses go in brackets and come back without them. Logins in a URL are percent-decoded.

## proxy_url(line [, default_scheme])

Writes any of those formats as one URL, with the login percent-encoded. A line without a scheme gets `default_scheme`, which is
`http` when you leave it out.

```sql
SELECT proxy_url('1.2.3.4:8080:bob:p@ss');
-- http://bob:p%40ss@1.2.3.4:8080

SELECT proxy_url('1.2.3.4:1080', 'socks5');
-- socks5://1.2.3.4:1080
```

## Examples

Clean a mixed list: one format, no duplicates, no junk.

```sql
SELECT DISTINCT proxy_url(line) AS url
FROM (SELECT unnest(string_split(content, chr(10))) AS line FROM read_text('proxies.txt'))
WHERE url IS NOT NULL;
```

See which lines were refused:

```sql
SELECT line
FROM (SELECT unnest(string_split(content, chr(10))) AS line FROM read_text('proxies.txt'))
WHERE trim(line) <> '' AND parse_proxy(line) IS NULL;
```

Load a live list from the [Proxmint free proxy API](https://proxmint.com/free-proxies):

```sql
SELECT proxy_url(p.ip || ':' || p.port, p.protocol) AS url, p.countryCode, p.latencyMs
FROM (SELECT unnest(rows) AS p FROM read_json('https://proxmint.com/api/free-proxies?protocol=socks5'));
```

Read a file through a proxy. DuckDB wants the host and the login in separate settings and refuses a full URL in `http_proxy`:

```sql
SET VARIABLE p = parse_proxy('gw.example.com:8080:bob:s3cret');
SET http_proxy = getvariable('p').host || ':' || getvariable('p').port;
SET http_proxy_username = getvariable('p').username;
SET http_proxy_password = getvariable('p').password;
```

Give every row its own sticky [Proxmint](https://proxmint.com) IP by building the username in SQL
([targeting syntax](https://proxmint.com/docs/targeting)):

```sql
SELECT id, proxy_url('gw.proxmint.com:823:LOGIN__cr.us;sessid.job' || id || ':PASSWORD') AS proxy
FROM range(3) t(id);
```

## Build

Needs Python 3, CMake and a C compiler. DuckDB itself is not built.

```bash
git clone --recurse-submodules https://github.com/proxmint/duckdb-proxy-tools && cd duckdb-proxy-tools
make configure
make release
make test_release   # SQL tests
make fuzz           # 3 million random lines with memory checks
```

The extension uses the stable part of DuckDB's C extension API, so one build works across DuckDB versions from 1.2.

## About

Made by [Proxmint](https://proxmint.com), a paid proxy service. The functions work with any provider's lines. MIT license; the
headers in `duckdb_capi/` are from DuckDB (MIT).
