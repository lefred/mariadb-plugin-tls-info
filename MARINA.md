# INSTALL

```sql
MariaDB > INSTALL SONAME 'tls_info';

MariaDB [(none)]> SELECT plugin_name, plugin_type, plugin_library, plugin_description, plugin_author 
                  FROM information_schema.PLUGINS WHERE plugin_library LIKE 'tls_info.so'\G
*************************** 1. row ***************************
       plugin_name: TLS_CONNECTIONS
       plugin_type: INFORMATION SCHEMA
    plugin_library: tls_info.so
plugin_description: TLS details of the active client connections
     plugin_author: lefred
*************************** 2. row ***************************
       plugin_name: TLS_INFO
       plugin_type: AUDIT
    plugin_library: tls_info.so
plugin_description: Collects the TLS details for INFORMATION_SCHEMA.TLS_CONNECTIONS
     plugin_author: lefred
```

# USAGE

```sql
MariaDB [(none)]> select * from information_schema.tls_connections\G
*************************** 1. row ***************************
       CONNECTION_ID: 7
                USER: fred
                HOST: localhost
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
1 row in set (0.001 sec)

MariaDB [(none)]> show status like 'tls%';
+------------------------------+----------------+
| Variable_name                | Value          |
+------------------------------+----------------+
| Tls_info_group               | X25519MLKEM768 |
| Tls_info_key_exchange_type   | HYBRID_PQC     |
| Tls_info_pqc                 | YES            |
| Tls_info_session_reused      | NO             |
| Tls_info_signature_algorithm |                |
+------------------------------+----------------+
5 rows in set (0.002 sec)
```
