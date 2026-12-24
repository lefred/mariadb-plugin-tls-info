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

#include "tls_probe.h"

#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

/*
  The plugin is not linked with a TLS library: MariaDB may embed its own copy,
  and handing its SSL objects to the code of another copy would crash. All TLS
  functions are instead resolved, when the plugin is loaded, from what the
  server has already loaded.

  They are declared weak, so that a function missing at run time (e.g. the
  plugin was compiled with OpenSSL 3.5 headers and the server runs with 3.0)
  is a NULL pointer rather than an error.
*/
#if defined(__GNUC__) && !defined(_WIN32) && !defined(__APPLE__)
#define TLS_FUNCTION(F) \
  extern "C" __typeof__(F) F __attribute__((weak));
#define TLS_HAVE(F) (&F != NULL)
#else
#define TLS_FUNCTION(F)
#define TLS_HAVE(F) true
#endif

#ifdef HAVE_WOLFSSL

TLS_FUNCTION(wolfSSL_get_version)
TLS_FUNCTION(wolfSSL_version)
TLS_FUNCTION(wolfSSL_get_cipher)
TLS_FUNCTION(wolfSSL_get_cipher_name)
TLS_FUNCTION(wolfSSL_get_curve_name)
TLS_FUNCTION(wolfSSL_session_reused)
TLS_FUNCTION(wolfSSL_get_certificate)
TLS_FUNCTION(wolfSSL_get_peer_certificate)
TLS_FUNCTION(wolfSSL_get_peer_signature_nid)
TLS_FUNCTION(wolfSSL_get_peer_signature_type_nid)
TLS_FUNCTION(wolfSSL_X509_free)
TLS_FUNCTION(wolfSSL_X509_get_pubkey)
TLS_FUNCTION(wolfSSL_EVP_PKEY_base_id)
TLS_FUNCTION(wolfSSL_EVP_PKEY_bits)
TLS_FUNCTION(wolfSSL_EVP_PKEY_free)
TLS_FUNCTION(wolfSSL_OBJ_nid2sn)
TLS_FUNCTION(wolfSSL_ERR_clear_error)
TLS_FUNCTION(wolfSSL_lib_version)

#else /* OpenSSL */

TLS_FUNCTION(OpenSSL_version)
TLS_FUNCTION(OpenSSL_version_num)
TLS_FUNCTION(ERR_set_mark)
TLS_FUNCTION(ERR_pop_to_mark)
TLS_FUNCTION(SSL_ctrl)
TLS_FUNCTION(SSL_get_version)
TLS_FUNCTION(SSL_get_current_cipher)
TLS_FUNCTION(SSL_CIPHER_get_name)
TLS_FUNCTION(SSL_CIPHER_get_kx_nid)
TLS_FUNCTION(SSL_session_reused)
TLS_FUNCTION(SSL_get_certificate)
TLS_FUNCTION(X509_get0_pubkey)
TLS_FUNCTION(X509_free)
TLS_FUNCTION(EVP_PKEY_free)
TLS_FUNCTION(OBJ_nid2sn)
/* These two are macros for differently named functions in OpenSSL 3 */
TLS_FUNCTION(EVP_PKEY_base_id)
TLS_FUNCTION(EVP_PKEY_bits)
#ifdef TLS_INFO_HAVE_SSL_GET0_GROUP_NAME
TLS_FUNCTION(SSL_get0_group_name)
#endif
#ifdef TLS_INFO_HAVE_SSL_GROUP_TO_NAME
TLS_FUNCTION(SSL_group_to_name)
#endif
#ifdef TLS_INFO_HAVE_SSL_GET0_PEER_CERTIFICATE
TLS_FUNCTION(SSL_get0_peer_certificate)
#else
TLS_FUNCTION(SSL_get_peer_certificate)
#endif
#ifdef TLS_INFO_HAVE_SSL_GET_PEER_SIGNATURE_TYPE_NID
TLS_FUNCTION(SSL_get_peer_signature_type_nid)
#endif
#ifdef TLS_INFO_HAVE_EVP_PKEY_GET0_TYPE_NAME
TLS_FUNCTION(EVP_PKEY_get0_type_name)
#endif
#ifdef TLS_INFO_HAVE_SSL_GET_PEER_TMP_KEY
TLS_FUNCTION(EVP_PKEY_get0_EC_KEY)
TLS_FUNCTION(EC_KEY_get0_group)
TLS_FUNCTION(EC_GROUP_get_curve_name)
#endif

#endif /* HAVE_WOLFSSL */


template <size_t N> static void copy(char (&to)[N], const char *from)
{
  snprintf(to, N, "%s", from ? from : "");
}


/** Name of a public key algorithm, NULL if unknown */
static const char *key_type_name(const EVP_PKEY *key)
{
#ifdef TLS_INFO_HAVE_EVP_PKEY_GET0_TYPE_NAME
  /* Also works for algorithms that have no numeric id, such as ML-DSA */
  if (TLS_HAVE(EVP_PKEY_get0_type_name))
    if (const char *name= EVP_PKEY_get0_type_name(key))
      return name;
#endif
  int id= EVP_PKEY_base_id(key);
  switch (id) {
  case EVP_PKEY_RSA:     return "RSA";
  case EVP_PKEY_EC:      return "EC";
#ifndef HAVE_WOLFSSL
  case EVP_PKEY_DSA:     return "DSA";
#ifdef EVP_PKEY_RSA_PSS
  case EVP_PKEY_RSA_PSS: return "RSA-PSS";
#endif
#ifdef EVP_PKEY_ED25519
  case EVP_PKEY_ED25519: return "ED25519";
  case EVP_PKEY_ED448:   return "ED448";
#endif
#endif
  case NID_undef:        return NULL;
  }
  return id > 0 ? OBJ_nid2sn(id) : NULL;
}


/**
  Key size in bits. For algorithms with a fixed parameter set (EdDSA, ML-DSA)
  the type says it all and the "size" libraries report is not comparable with
  anything, so it is left out.
*/
static unsigned int key_bits(const EVP_PKEY *key, const char *type)
{
  if (!type || (strcmp(type, "RSA") && strcmp(type, "RSA-PSS") &&
                strcmp(type, "EC") && strcmp(type, "DSA")))
    return 0;
  int bits= EVP_PKEY_bits(key);
  return bits > 0 ? (unsigned int) bits : 0;
}


static void probe_certificate(X509 *cert, char (&type)[32], unsigned int *bits)
{
  if (!cert)
    return;
#ifdef HAVE_WOLFSSL
  EVP_PKEY *key= X509_get_pubkey(cert);         /* new reference */
#else
  EVP_PKEY *key= X509_get0_pubkey(cert);        /* owned by the certificate */
#endif
  if (!key)
    return;
  copy(type, key_type_name(key));
  if (bits)
    *bits= key_bits(key, type);
#ifdef HAVE_WOLFSSL
  EVP_PKEY_free(key);
#endif
}


/**
  Compose the IANA name of a signature scheme from its parts, for libraries
  that cannot tell the name (OpenSSL before 3.5, wolfSSL).
*/
static void compose_signature_name(int type_nid, int hash_nid,
                                   const char *key_type,
                                   char *to, size_t size)
{
  char hash[32]= "";
  if (hash_nid != NID_undef)
    if (const char *name= OBJ_nid2sn(hash_nid))
    {
      size_t i;
      for (i= 0; name[i] && i < sizeof(hash) - 1; i++)
        hash[i]= (name[i] >= 'A' && name[i] <= 'Z') ?
                 (char) (name[i] - 'A' + 'a') : name[i];
      hash[i]= 0;
    }

  if (type_nid == NID_rsaEncryption && hash[0])
    snprintf(to, size, "rsa_pkcs1_%s", hash);
  else if (type_nid == NID_rsassaPss && hash[0])
    snprintf(to, size, "rsa_pss_%s_%s",
             strcmp(key_type, "RSA-PSS") ? "rsae" : "pss", hash);
  else if (type_nid == NID_X9_62_id_ecPublicKey && hash[0])
    snprintf(to, size, "ecdsa_%s%s",
             !strcmp(hash, "sha256") ? "secp256r1_" :
             !strcmp(hash, "sha384") ? "secp384r1_" :
             !strcmp(hash, "sha512") ? "secp521r1_" : "", hash);
#ifdef NID_ED25519
  else if (type_nid == NID_ED25519)
    snprintf(to, size, "ed25519");
#endif
#ifdef NID_ED448
  else if (type_nid == NID_ED448)
    snprintf(to, size, "ed448");
#endif
}


/**
  The signature the client made in the handshake to authenticate itself
  (CertificateVerify). This is neither the signature inside a certificate, nor
  the one made by the server.
*/
static void probe_client_signature(SSL *ssl, Tls_details *details)
{
  /*
    Without client certificate there is no such signature, and a resumed
    session is authenticated by the pre-shared key instead.
  */
  if (!details->client_key_type[0] || details->session_reused)
    return;

#ifdef TLS_INFO_HAVE_SSL_GET0_PEER_SIGNATURE_NAME
  const char *name= NULL;
  if (SSL_get0_peer_signature_name(ssl, &name) > 0 && name)
  {
    copy(details->signature_algorithm, name);
    return;
  }
#endif
#if defined(HAVE_WOLFSSL) || \
    defined(TLS_INFO_HAVE_SSL_GET_PEER_SIGNATURE_TYPE_NID)
  int type_nid= NID_undef, hash_nid= NID_undef;
  if (!TLS_HAVE(SSL_get_peer_signature_type_nid))
    return;
#ifdef HAVE_WOLFSSL                     /* a macro for SSL_ctrl() in OpenSSL */
  if (!TLS_HAVE(SSL_get_peer_signature_nid))
    return;
#endif
  if (SSL_get_peer_signature_type_nid(ssl, &type_nid) != 1)
    return;
  if (SSL_get_peer_signature_nid(ssl, &hash_nid) != 1)
    hash_nid= NID_undef;                /* EdDSA has no separate hash */
  compose_signature_name(type_nid, hash_nid, details->client_key_type,
                         details->signature_algorithm,
                         sizeof(details->signature_algorithm));
#endif
}


#ifdef TLS_INFO_HAVE_SSL_GET_PEER_TMP_KEY
/*
  OpenSSL 1.1.1 does not report the negotiated group, but in TLS 1.3 it keeps
  the client's ephemeral key, which belongs to that group.
*/
static void probe_group_from_ephemeral_key(SSL *ssl, char (&to)[64])
{
  EVP_PKEY *key= NULL;
  if (!SSL_get_peer_tmp_key(ssl, &key) || !key)
    return;
  int id= EVP_PKEY_base_id(key);
  if (id == EVP_PKEY_EC)
  {
    const EC_KEY *ec= EVP_PKEY_get0_EC_KEY(key);
    const EC_GROUP *group= ec ? EC_KEY_get0_group(ec) : NULL;
    int nid= group ? EC_GROUP_get_curve_name(group) : NID_undef;
    if (nid != NID_undef)
      copy(to, OBJ_nid2sn(nid));
  }
  else if (id == EVP_PKEY_X25519 || id == EVP_PKEY_X448)
    copy(to, OBJ_nid2sn(id));
  EVP_PKEY_free(key);                   /* the macro returned a reference */
}
#endif


static void probe_key_exchange(SSL *ssl, Tls_details *details)
{
#ifdef HAVE_WOLFSSL
  copy(details->group, wolfSSL_get_curve_name(ssl));
#else
#ifdef TLS_INFO_HAVE_SSL_GET0_GROUP_NAME
  if (TLS_HAVE(SSL_get0_group_name))
    copy(details->group, SSL_get0_group_name(ssl));
#endif
#ifdef TLS_INFO_HAVE_SSL_GET_NEGOTIATED_GROUP
  if (!details->group[0])
  {
    /* A NID, or TLSEXT_nid_unknown | <IANA code point> if there is none */
    int id= (int) SSL_get_negotiated_group(ssl);
    if (id > 0)
    {
#ifdef TLS_INFO_HAVE_SSL_GROUP_TO_NAME
      if (TLS_HAVE(SSL_group_to_name))
        copy(details->group, SSL_group_to_name(ssl, id));
#endif
      if (!details->group[0] && (id & TLSEXT_nid_unknown))
        snprintf(details->group, sizeof(details->group), "0x%04X",
                 (unsigned int) id & 0xFFFF);
      else if (!details->group[0])
        copy(details->group, OBJ_nid2sn(id));
    }
  }
#endif
#ifdef TLS_INFO_HAVE_SSL_GET_PEER_TMP_KEY
  if (!details->group[0])
    probe_group_from_ephemeral_key(ssl, details->group);
#endif
#endif

  if (details->group[0])
  {
    if (const Tls_group *group= tls_group_find(details->group))
    {
      copy(details->group, group->name);
      details->kex_type= group->type;
    }
    return;
  }

#ifndef HAVE_WOLFSSL
  /*
    There is no group in static RSA key exchange, and finite field
    Diffie-Hellman does not name one before TLS 1.3. The cipher suite then
    identifies the key exchange, and both are classical.
  */
  if (const SSL_CIPHER *cipher= SSL_get_current_cipher(ssl))
  {
    int kx= SSL_CIPHER_get_kx_nid(cipher);
    if (kx == NID_kx_rsa || kx == NID_kx_dhe)
      details->kex_type= TLS_KEX_CLASSICAL;
  }
#endif
}


const char *tls_probe_check()
{
#ifdef HAVE_WOLFSSL
  if (!TLS_HAVE(wolfSSL_get_version) || !TLS_HAVE(wolfSSL_version) ||
      !TLS_HAVE(wolfSSL_get_cipher) || !TLS_HAVE(wolfSSL_get_cipher_name) ||
      !TLS_HAVE(wolfSSL_get_curve_name) ||
      !TLS_HAVE(wolfSSL_session_reused) ||
      !TLS_HAVE(wolfSSL_get_certificate) ||
      !TLS_HAVE(wolfSSL_get_peer_certificate) ||
      !TLS_HAVE(wolfSSL_X509_free) || !TLS_HAVE(wolfSSL_X509_get_pubkey) ||
      !TLS_HAVE(wolfSSL_EVP_PKEY_base_id) ||
      !TLS_HAVE(wolfSSL_EVP_PKEY_bits) ||
      !TLS_HAVE(wolfSSL_EVP_PKEY_free) || !TLS_HAVE(wolfSSL_OBJ_nid2sn) ||
      !TLS_HAVE(wolfSSL_ERR_clear_error) || !TLS_HAVE(wolfSSL_lib_version))
    return "the plugin was compiled for wolfSSL, "
           "which this server does not use";
#else
  if (!TLS_HAVE(OpenSSL_version) || !TLS_HAVE(OpenSSL_version_num) ||
      !TLS_HAVE(ERR_set_mark) || !TLS_HAVE(ERR_pop_to_mark) ||
      !TLS_HAVE(SSL_ctrl) || !TLS_HAVE(SSL_get_version) ||
      !TLS_HAVE(SSL_get_current_cipher) || !TLS_HAVE(SSL_CIPHER_get_name) ||
      !TLS_HAVE(SSL_CIPHER_get_kx_nid) || !TLS_HAVE(SSL_session_reused) ||
      !TLS_HAVE(SSL_get_certificate) || !TLS_HAVE(X509_get0_pubkey) ||
#ifdef TLS_INFO_HAVE_SSL_GET0_PEER_CERTIFICATE
      !TLS_HAVE(SSL_get0_peer_certificate) ||
#else
      !TLS_HAVE(SSL_get_peer_certificate) ||
#endif
      !TLS_HAVE(X509_free) || !TLS_HAVE(EVP_PKEY_free) ||
      !TLS_HAVE(EVP_PKEY_base_id) || !TLS_HAVE(EVP_PKEY_bits) ||
      !TLS_HAVE(OBJ_nid2sn))
    return "the plugin was compiled for another version of OpenSSL, or this "
           "server does not use OpenSSL";
  /* 1.1.x and 3.x are not binary compatible */
  if ((OpenSSL_version_num() >> 28) != (OPENSSL_VERSION_NUMBER >> 28))
    return "the plugin was compiled for another major version of OpenSSL";
#endif
  return NULL;
}


const char *tls_probe_library()
{
#ifdef HAVE_WOLFSSL
  static char library[64];              /* always written with same content */
  if (!library[0])
    snprintf(library, sizeof(library), "WolfSSL %s", wolfSSL_lib_version());
  return library;
#else
  return OpenSSL_version(OPENSSL_VERSION);
#endif
}


void tls_probe(void *ssl_arg, Tls_details *details)
{
  SSL *ssl= (SSL *) ssl_arg;

  memset(details, 0, sizeof(*details));

  /*
    Later on, the server examines the error queue to interpret the result of
    its own I/O. Don't leave anything there.
  */
#ifndef HAVE_WOLFSSL
  ERR_set_mark();
#endif

  copy(details->version, SSL_get_version(ssl));
#ifdef HAVE_WOLFSSL
  /* Same as what the server does for Ssl_cipher, see ssl_compat.h */
  copy(details->cipher, wolfSSL_version(ssl) == TLS1_3_VERSION ?
                        wolfSSL_get_cipher(ssl) :
                        wolfSSL_get_cipher_name(ssl));
#else
  copy(details->cipher, SSL_CIPHER_get_name(SSL_get_current_cipher(ssl)));
#endif
  details->session_reused= SSL_session_reused(ssl) != 0;

  probe_key_exchange(ssl, details);

  /* Our certificate is owned by the SSL object */
  probe_certificate(SSL_get_certificate(ssl), details->server_key_type,
                    &details->server_key_bits);

#ifdef TLS_INFO_HAVE_SSL_GET0_PEER_CERTIFICATE
  probe_certificate(SSL_get0_peer_certificate(ssl), details->client_key_type,
                    NULL);
#else
  if (X509 *cert= SSL_get_peer_certificate(ssl))        /* new reference */
  {
    probe_certificate(cert, details->client_key_type, NULL);
    X509_free(cert);
  }
#endif

  probe_client_signature(ssl, details);

#ifdef HAVE_WOLFSSL
  ERR_clear_error();
#else
  ERR_pop_to_mark();
#endif
}
