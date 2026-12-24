/* Copyright (c) 2026 lefred.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; version 2 of the License.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1335 USA */

/*
  Standalone tests of tls_groups.cc and tls_probe.cc.

  Performs real TLS handshakes in memory. What depends on the version of
  OpenSSL is skipped, and reported as such, if it is not supported.
*/

#include "tls_probe.h"

#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

static int failures= 0;

static void check(bool ok, const char *test, const char *what,
                  const char *got)
{
  if (!ok)
    failures++;
  printf("%s %s: %s (%s)\n", ok ? "ok    " : "FAILED", test, what,
         got && *got ? got : "none");
}

static void check_str(const char *test, const char *what, const char *got,
                      const char *expected)
{
  check(!strcmp(got ? got : "", expected), test, what, got);
}


static void test_group(const char *name, const char *canonical,
                       const char *type, const char *is_pqc)
{
  const Tls_group *group= tls_group_find(name);
  tls_kex_type kex= group ? group->type : TLS_KEX_UNKNOWN;
  const char *pqc= tls_kex_is_pqc(kex);
  bool ok= !strcmp(group ? group->name : "", canonical) &&
           !strcmp(tls_kex_type_name(kex), type) &&
           !strcmp(pqc ? pqc : "NULL", is_pqc);
  check(ok, "classification", name ? name : "NULL", tls_kex_type_name(kex));
}


static void test_classification()
{
  test_group("X25519MLKEM768", "X25519MLKEM768", "HYBRID_PQC", "YES");
  test_group("x25519mlkem768", "X25519MLKEM768", "HYBRID_PQC", "YES");
  test_group("SecP256r1MLKEM768", "SecP256r1MLKEM768", "HYBRID_PQC", "YES");
  test_group("SECP384R1MLKEM1024", "SecP384r1MLKEM1024", "HYBRID_PQC", "YES");
  test_group("MLKEM512", "MLKEM512", "PURE_PQC", "YES");
  test_group("ML_KEM_768", "MLKEM768", "PURE_PQC", "YES");
  test_group("ML-KEM-1024", "MLKEM1024", "PURE_PQC", "YES");
  test_group("x25519", "X25519", "CLASSICAL", "NO");
  test_group("X448", "X448", "CLASSICAL", "NO");
  test_group("prime256v1", "secp256r1", "CLASSICAL", "NO");
  test_group("P-256", "secp256r1", "CLASSICAL", "NO");
  test_group("SECP384R1", "secp384r1", "CLASSICAL", "NO");
  test_group("P-521", "secp521r1", "CLASSICAL", "NO");
  test_group("FFDHE_2048", "ffdhe2048", "CLASSICAL", "NO");
  /* Never guess */
  test_group("X25519MLKEM7680", "", "UNKNOWN", "NULL");
  test_group("X2551", "", "UNKNOWN", "NULL");
  test_group("FutureKEM", "", "UNKNOWN", "NULL");
  test_group("0x11EC", "", "UNKNOWN", "NULL");
  test_group("--", "", "UNKNOWN", "NULL");
  test_group("", "", "UNKNOWN", "NULL");
  test_group(NULL, "", "UNKNOWN", "NULL");
}


static EVP_PKEY *new_key(int type, int param)
{
  EVP_PKEY *key= NULL;
  EVP_PKEY_CTX *ctx= EVP_PKEY_CTX_new_id(type, NULL);
  EVP_PKEY_keygen_init(ctx);
  if (type == EVP_PKEY_RSA)
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, param);
  else
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, param);
  EVP_PKEY_keygen(ctx, &key);
  EVP_PKEY_CTX_free(ctx);
  return key;
}


static X509 *new_cert(EVP_PKEY *key)
{
  X509 *cert= X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
  X509_set_pubkey(cert, key);
  X509_NAME *name= X509_get_subject_name(cert);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *) "test", -1, -1, 0);
  X509_set_issuer_name(cert, name);
  X509_sign(cert, key, EVP_sha256());
  return cert;
}


static int accept_any(int, X509_STORE_CTX *) { return 1; }

static SSL_SESSION *saved_session;

static int save_session(SSL *, SSL_SESSION *session)
{
  /* Freeing the context makes its own sessions not resumable: copy it */
  SSL_SESSION_free(saved_session);
  saved_session= SSL_SESSION_dup(session);
  return 0;
}


struct Scenario
{
  const char *name;
  int version;
  const char *groups;                   /* NULL: default */
  const char *cipher;                   /* for TLS 1.2, NULL: default */
  bool client_cert;
  bool resume;                          /* resume saved_session */
};


/** @return false if the handshake is not possible with this library */
static bool handshake(const Scenario *s, EVP_PKEY *key, X509 *cert,
                      EVP_PKEY *client_key, X509 *client_cert,
                      Tls_details *details)
{
  bool done= false;
  SSL *server= NULL, *client= NULL;
  static SSL_CTX *sctx;                 /* shared, for resumption */
  SSL_CTX *cctx= SSL_CTX_new(TLS_client_method());
  if (!sctx)
  {
    sctx= SSL_CTX_new(TLS_server_method());
    SSL_CTX_use_certificate(sctx, cert);
    SSL_CTX_use_PrivateKey(sctx, key);
    SSL_CTX_set_session_id_context(sctx, (const unsigned char *) "t", 1);
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, accept_any);
  }
  SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(cctx, save_session);
  SSL_CTX_set_min_proto_version(cctx, s->version);
  SSL_CTX_set_max_proto_version(cctx, s->version);

  server= SSL_new(sctx);
  client= SSL_new(cctx);
  if ((s->groups && (!SSL_set1_groups_list(client, s->groups) ||
                     !SSL_set1_groups_list(server, s->groups))) ||
      (s->cipher && (!SSL_set_cipher_list(client, s->cipher) ||
                     !SSL_set_cipher_list(server, s->cipher))))
    goto end;
  if (s->client_cert)
  {
    SSL_use_certificate(client, client_cert);
    SSL_use_PrivateKey(client, client_key);
  }
  if (s->resume)
    SSL_set_session(client, saved_session);

  {
    BIO *to_server= BIO_new(BIO_s_mem()), *to_client= BIO_new(BIO_s_mem());
    BIO_up_ref(to_server);
    BIO_up_ref(to_client);
    SSL_set_bio(server, to_server, to_client);
    SSL_set_bio(client, to_client, to_server);
    SSL_set_accept_state(server);
    SSL_set_connect_state(client);
    for (int i= 0; i < 10 && !done; i++)
    {
      int c= SSL_do_handshake(client), a= SSL_do_handshake(server);
      done= c == 1 && a == 1;
    }
    if (done)
    {
      char buf[1];
      SSL_read(client, buf, 1);         /* process session tickets */
      ERR_clear_error();
      tls_probe(server, details);
      check(ERR_peek_error() == 0, s->name, "error queue untouched", "");
      SSL_shutdown(client);             /* or the session is not resumable */
      SSL_shutdown(server);
    }
  }

end:
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  return done;
}


int main()
{
  const char *problem= tls_probe_check();
  check(!problem, "library", tls_probe_library(), problem);
  if (problem)
    return 1;

  test_classification();

  EVP_PKEY *rsa= new_key(EVP_PKEY_RSA, 2048);
  EVP_PKEY *ec= new_key(EVP_PKEY_EC, NID_X9_62_prime256v1);
  X509 *rsa_cert= new_cert(rsa), *ec_cert= new_cert(ec);
  Tls_details d;

#define RUN(...) \
  Scenario s= { __VA_ARGS__ }; \
  if (!handshake(&s, rsa, rsa_cert, ec, ec_cert, &d)) \
    printf("skip   %s: not supported by this library\n", s.name); \
  else

  /*
    OpenSSL 1.1.1 knows the group in TLS 1.3 only, and 1.1.0 not at all
  */
#if defined(TLS_INFO_HAVE_SSL_GET_NEGOTIATED_GROUP)
  const bool groups_in_tls12= true;
#else
  const bool groups_in_tls12= false;
#endif

  {
    RUN("TLSv1.3 X25519", TLS1_3_VERSION, "X25519", NULL, false, false)
    {
      check_str(s.name, "version", d.version, "TLSv1.3");
      check(!strncmp(d.cipher, "TLS_", 4), s.name, "cipher", d.cipher);
      check_str(s.name, "group", d.group, "X25519");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "CLASSICAL");
      check_str(s.name, "server key", d.server_key_type, "RSA");
      check(d.server_key_bits == 2048, s.name, "server key bits", "");
      check_str(s.name, "client key", d.client_key_type, "");
      check_str(s.name, "signature", d.signature_algorithm, "");
      check(!d.session_reused, s.name, "not reused", "");
    }
  }
  {
    RUN("TLSv1.3 resumed", TLS1_3_VERSION, "X25519", NULL, false, true)
    {
      check(d.session_reused, s.name, "reused", "");
      check_str(s.name, "group", d.group, "X25519");
      check_str(s.name, "signature", d.signature_algorithm, "");
    }
  }
  {
    RUN("TLSv1.3 P-256", TLS1_3_VERSION, "P-256", NULL, false, false)
    {
      check_str(s.name, "group", d.group, "secp256r1");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "CLASSICAL");
    }
  }
  {
    RUN("TLSv1.3 ffdhe2048", TLS1_3_VERSION, "ffdhe2048", NULL, false, false)
    {
      check_str(s.name, "group", d.group, "ffdhe2048");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "CLASSICAL");
    }
  }
  {
    RUN("TLSv1.3 X25519MLKEM768", TLS1_3_VERSION, "X25519MLKEM768", NULL,
        false, false)
    {
      check_str(s.name, "group", d.group, "X25519MLKEM768");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "HYBRID_PQC");
    }
  }
  {
    RUN("TLSv1.3 SecP256r1MLKEM768", TLS1_3_VERSION, "SecP256r1MLKEM768",
        NULL, false, false)
    {
      check_str(s.name, "group", d.group, "SecP256r1MLKEM768");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "HYBRID_PQC");
    }
  }
  {
    RUN("TLSv1.3 SecP384r1MLKEM1024", TLS1_3_VERSION, "SecP384r1MLKEM1024",
        NULL, false, false)
    {
      check_str(s.name, "group", d.group, "SecP384r1MLKEM1024");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "HYBRID_PQC");
    }
  }
  {
    RUN("TLSv1.3 MLKEM768", TLS1_3_VERSION, "MLKEM768", NULL, false, false)
    {
      check_str(s.name, "group", d.group, "MLKEM768");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "PURE_PQC");
    }
  }
  {
    RUN("TLSv1.3 client certificate", TLS1_3_VERSION, "X25519", NULL, true,
        false)
    {
      check_str(s.name, "client key", d.client_key_type, "EC");
      check_str(s.name, "signature", d.signature_algorithm,
                "ecdsa_secp256r1_sha256");
    }
  }
  {
    RUN("TLSv1.2 ECDHE", TLS1_2_VERSION, "P-256",
        "ECDHE-RSA-AES128-GCM-SHA256", false, false)
    {
      check_str(s.name, "version", d.version, "TLSv1.2");
      check_str(s.name, "cipher", d.cipher, "ECDHE-RSA-AES128-GCM-SHA256");
      check_str(s.name, "group", d.group, groups_in_tls12 ? "secp256r1" : "");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type),
                groups_in_tls12 ? "CLASSICAL" : "UNKNOWN");
    }
  }
  {
    RUN("TLSv1.2 resumed", TLS1_2_VERSION, "P-256",
        "ECDHE-RSA-AES128-GCM-SHA256", false, true)
      check(d.session_reused, s.name, "reused", "");
  }
  {
    RUN("TLSv1.2 static RSA", TLS1_2_VERSION, NULL, "AES128-GCM-SHA256",
        false, false)
    {
      check_str(s.name, "group", d.group, "");
      check_str(s.name, "type", tls_kex_type_name(d.kex_type), "CLASSICAL");
    }
  }

  SSL_SESSION_free(saved_session);
  X509_free(rsa_cert);
  X509_free(ec_cert);
  EVP_PKEY_free(rsa);
  EVP_PKEY_free(ec);
  printf("%d failure(s)\n", failures);
  return failures != 0;
}
