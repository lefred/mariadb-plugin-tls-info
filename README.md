# mariadb-plugin-tls-info

The `tls_info` plugin shows how the clients connected to a MariaDB server use
TLS, in the table `INFORMATION_SCHEMA.TLS_CONNECTIONS`. Its main purpose is to
follow the adoption of post-quantum cryptography (PQC), in particular of hybrid
key exchange such as `X25519MLKEM768`, from SQL.

```sql
INSTALL SONAME 'tls_info';

SELECT * FROM information_schema.TLS_CONNECTIONS\G
```

```
       CONNECTION_ID: 5
                USER: app
                HOST: 192.0.2.10
         TLS_VERSION: TLSv1.3
          TLS_CIPHER: TLS_AES_256_GCM_SHA384
           TLS_GROUP: X25519MLKEM768
   KEY_EXCHANGE_TYPE: HYBRID_PQC
              IS_PQC: YES
 SIGNATURE_ALGORITHM: NULL
SERVER_CERT_KEY_TYPE: RSA
SERVER_CERT_KEY_BITS: 4096
CLIENT_CERT_KEY_TYPE: NULL
      SESSION_REUSED: NO
         TLS_LIBRARY: OpenSSL 3.5.9 29 Sep 2026
```

> **`IS_PQC` is about the key exchange only.** It tells whether recorded traffic
> is protected against being decrypted later by a quantum computer. It says
> nothing about certificates and signatures: a connection with
> `IS_PQC = 'YES'` is usually still authenticated with RSA or ECDSA.

## Installation

At run time:

```sql
INSTALL SONAME 'tls_info';
UNINSTALL SONAME 'tls_info';
```

or, preferably, in the configuration, so that no connection is missed:

```ini
[mariadbd]
plugin_load_add=tls_info
```

The maturity of the plugin is beta. A server with a stricter `plugin_maturity`
(the default of a stable release is gamma) needs `plugin_maturity=beta`.

The library contains two plugins, to be installed and uninstalled together as
above: `TLS_CONNECTIONS`, the table, and `TLS_INFO`, which collects the
information and provides the status variables.

If you install the released packages, pay attention to install the one built with the
support of the same SSL library (OpenSSL or WolfSS).

See:

```sql
SHOW GLOBAL VARIABLES LIKE 'version_ssl_library';
```

## INFORMATION_SCHEMA.TLS_CONNECTIONS

One row per client connection that uses TLS over TCP. Unencrypted connections,
Unix socket connections (even in the unusual case that they use TLS) and
internal threads are not included.

| Column | Description |
| --- | --- |
| `CONNECTION_ID` | Same as `ID` in `PROCESSLIST` |
| `USER` | User name the client logged in with |
| `HOST` | Client host name or IP address, without the port |
| `TLS_VERSION` | Protocol version, as in `Ssl_version` |
| `TLS_CIPHER` | Cipher suite, as in `Ssl_cipher` |
| `TLS_GROUP` | Key exchange group, by its IANA name. A group the library cannot name is shown as `0x` and its number |
| `KEY_EXCHANGE_TYPE` | `CLASSICAL`, `HYBRID_PQC`, `PURE_PQC` or `UNKNOWN` |
| `IS_PQC` | `YES` or `NO`; NULL if the type is `UNKNOWN` |
| `SIGNATURE_ALGORITHM` | What the **client** signed the handshake with, see below |
| `SERVER_CERT_KEY_TYPE` | Public key algorithm of the server certificate: `RSA`, `EC`, `ED25519`, `ML-DSA-65`... |
| `SERVER_CERT_KEY_BITS` | Its size, for RSA, DSA and EC keys |
| `CLIENT_CERT_KEY_TYPE` | Public key algorithm of the client certificate |
| `SESSION_REUSED` | `YES` if the TLS session was resumed, otherwise `NO` |
| `TLS_LIBRARY` | TLS library of the server, as in `@@version_ssl_library` |

NULL means unavailable, not supported by the TLS library, or not applicable.

**Signatures.** Three kinds of signatures play a role in TLS, and they should
not be confused: those *inside certificates*, made by a CA; the one the *server*
makes during the handshake; and the one the *client* makes during the handshake
if it has a certificate. `SIGNATURE_ALGORITHM` is the last one, from the
point of view of the server the signature of the peer. It is NULL for clients
without a certificate, that is for most clients, and for resumed sessions, in
which nothing is signed. The algorithm of certificate signatures is never shown
in its place.

**Classification.** Hybrid: `X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, `curveSM2MLKEM768`. Pure: `MLKEM512`, `MLKEM768`,
`MLKEM1024`. Classical: X25519, X448, the NIST, Brainpool and SM2 curves,
`secp256k1` and the finite field groups. TLS 1.2 cipher suites that use static
RSA or finite field Diffie-Hellman have no named group, but are known to be
classical. Everything else is `UNKNOWN`; the plugin never assumes that a group is
classical. New groups are added in the table in `tls_groups.cc`.

**Resumed sessions.** In TLS 1.3 a resumed session normally does a new key
exchange, which is the one shown. In TLS 1.2 it does not, and the group is the
one of the original session.

### Privileges

As in `PROCESSLIST`: with the `PROCESS` privilege one sees all connections,
otherwise those of one's own account. There is one intentional difference:
while another connection executes a `SQL SECURITY DEFINER` routine,
`PROCESSLIST` temporarily attributes it to the definer, and this table to the
user who logged in.

## Status variables

For the current session: `Tls_info_group`, `Tls_info_key_exchange_type`,
`Tls_info_pqc` (`YES`, `NO` or `UNKNOWN`), `Tls_info_signature_algorithm` and
`Tls_info_session_reused`. Like `Ssl_version`, they are empty without TLS, or
if there is no value.

```sql
SHOW STATUS LIKE 'Tls_info%';
```

## Examples

Connections using post-quantum key exchange:

```sql
SELECT CONNECTION_ID, USER, HOST, TLS_GROUP
FROM information_schema.TLS_CONNECTIONS
WHERE IS_PQC = 'YES';
```

Connections still relying on classical key exchange:

```sql
SELECT CONNECTION_ID, USER, HOST, TLS_GROUP
FROM information_schema.TLS_CONNECTIONS
WHERE KEY_EXCHANGE_TYPE = 'CLASSICAL';
```

Groups in use:

```sql
SELECT TLS_GROUP, IS_PQC, COUNT(*) AS CONNECTIONS
FROM information_schema.TLS_CONNECTIONS
GROUP BY TLS_GROUP, IS_PQC
ORDER BY CONNECTIONS DESC;
```

PQC adoption, as a percentage of the connections that could be classified:

```sql
SELECT
    COUNT(*) AS TLS_CONNECTIONS,
    COUNT(IS_PQC) AS CLASSIFIED_CONNECTIONS,
    SUM(IS_PQC = 'YES') AS PQC_CONNECTIONS,
    ROUND(
        100.0 * SUM(IS_PQC = 'YES') /
        NULLIF(COUNT(IS_PQC), 0),
        2
    ) AS PQC_PERCENTAGE
FROM information_schema.TLS_CONNECTIONS;
```

TCP connections that are not in the table, because they are not encrypted or
are older than the plugin:

```sql
SELECT p.ID, p.USER, p.HOST
FROM information_schema.PROCESSLIST p
LEFT JOIN information_schema.TLS_CONNECTIONS t ON t.CONNECTION_ID = p.ID
WHERE t.CONNECTION_ID IS NULL AND p.HOST LIKE '%:%';
```

## Limitations

* **Connections made before the plugin was installed are missing**, until they
  query `TLS_CONNECTIONS` themselves or change user. Use `plugin_load_add`.

* **`UNINSTALL` may have to wait for idle connections.** A connection seen by an
  audit plugin keeps a reference to it until the next statement. `UNINSTALL`
  then gives the warning "Plugin is busy and will be uninstalled on shutdown";
  in fact the plugin goes away as soon as these connections execute something or
  disconnect. If `INSTALL SONAME` is executed before that, the server
  reports success but installs only the table, and nothing is collected.
  Querying the table then gives the warning "Plugin 'TLS_INFO' is not active".
  Check that `TLS_INFO` is gone from `INFORMATION_SCHEMA.PLUGINS` before
  installing it again.

* **The plugin has to match the server**: the exact version (which MariaDB
  requires for all `INFORMATION_SCHEMA` plugins) and the kind of TLS library.
  The packages of MariaDB use the OpenSSL of the distribution, while the
  generic Linux tarballs contain wolfSSL. A plugin compiled for the wrong
  library refuses to load, with an explanation in the error log.

* What is available depends on the TLS library:

  | | Group in TLS 1.3 | Group in TLS 1.2 | ML-KEM |
  | --- | --- | --- | --- |
  | OpenSSL 3.5 and later | yes | yes | yes |
  | OpenSSL 3.0 - 3.4 | yes | yes | no |
  | OpenSSL 1.1.1 | yes | no: ECDHE is `UNKNOWN` | no |
  | wolfSSL, as built by MariaDB | yes | yes | no |

## How it works

An OpenSSL connection object must not be used by two threads at the same time,
and the thread of a connection uses it, without any lock, whenever it reads or
writes. Holding `LOCK_thd_data` of a connection keeps its `THD` and `Vio`
from being freed but doesn't prevent that. There is thus no safe way to
read the TLS state of *another* connection, and the plugin does not do it:

1. `TLS_INFO` is an audit plugin for connection events. After a login, the
   thread of the connection itself reads its TLS state, once, and puts
   a copy into a cache. It is updated by `COM_CHANGE_USER` and removed when the
   connection ends.
2. A query on `TLS_CONNECTIONS` takes references to the cached entries the user
   may see, under a mutex that is held only for this. It then walks the
   server's list of threads, comparing nothing but connection ids, to
   drop entries whose connection is gone. The rows are produced without
   holding any lock.
3. The status variables use the cache too. Only for the current session, if it
   isn't in the cache, is the TLS state read directly.

The costs are one short look at the TLS state per login, and well under 1 KB of
memory per TLS connection. Executing statements costs nothing extra.

The plugin is not linked with a TLS library but uses the one that is already
in the server process, and verifies at startup that it is the same. It exposes
neither keys nor session secrets or tickets.

It relies on server internals that are not a stable plugin API: `THD`
(`net.vio`, `main_security_ctx`, `peer_port`), `Vio::ssl_arg` and
`server_threads`. No change of the server is needed. If the server ever passes
the TLS group in the audit connection event, as 12.3 does with the TLS version,
most of this could be dropped.

## Building

In the server source tree, for 11.4 and later:

```sh
ln -s /path/to/mariadb-plugin-tls-info mariadb-server/plugin/tls_info
cmake -S mariadb-server -B build && cmake --build build --target tls_info
```

This also supports `-DWITH_SSL=bundled` (wolfSSL). Or, for 12.3 and later,
standalone, with the development packages of MariaDB and OpenSSL:

```sh
cmake -S mariadb-plugin-tls-info -B build && cmake --build build
```

## Testing

```sh
perl mariadb-test-run.pl --suite=tls_info
```

Tests that need particular groups or tools are skipped if these are not
available. `tls_probe_test` tests the code that depends on the TLS library,
without a server, by handshakes in memory:

```sh
cmake --build build --target tls_probe_test && build/tls_probe_test
```

| | Test |
| --- | --- |
| Classical TLS 1.3 | `classical`, `tls_probe_test` |
| Hybrid PQC | `hybrid_pqc`, `pqc_groups`, `tls_probe_test` |
| Pure PQC | `pqc_groups`, `tls_probe_test` |
| TLS 1.2 | `tls12`, `tls_probe_test` |
| Unencrypted TCP, Unix socket | `basic` |
| Session resumption | `session_reused`, `tls_probe_test` |
| Multiple connections | `basic`, `concurrency` |
| Connections ending while the table is read | `concurrency` |
| With and without `PROCESS` | `privileges` |
| `INSTALL` and `UNINSTALL` | `install` |
| Client certificate, or none | `classical`, `tls_probe_test` |
| Unknown groups | `tls_probe_test` |
| Status of other threads | `perfschema` |

Results for version 1.0.0 (December 2026, x86_64). No failures; the tests that
need OpenSSL, or PQC, are skipped where it is missing:

| Server | TLS library | Result |
| --- | --- | --- |
| 12.3.4 debug, built from source | OpenSSL 3.5.9 | 10 passed; also `basic`, `privileges`, `install` and `concurrency` with `thread_handling=pool-of-threads` |
| 12.3.4, Ubuntu 24.04 package, plugin built standalone | OpenSSL 3.0.13 | 8 passed, 2 skipped (PQC) |
| 11.4.13, 11.8.6, 12.3.1, 13.1.1, generic tarballs | wolfSSL | 5 passed, 5 skipped (OpenSSL) on each |
| `tls_probe_test` only | OpenSSL 1.1.1k, 3.0.2, 3.5.9 | passed, unsupported groups skipped |

Not tested: Windows, macOS, other architectures, sanitizer builds, and a whole
server with OpenSSL 1.1.1.

## License

GPLv2, see [LICENSE](LICENSE).
