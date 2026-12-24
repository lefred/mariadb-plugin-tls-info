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

#include "tls_groups.h"
#include <stddef.h>

static const Tls_group tls_groups[]=
{
  /* Hybrid: classical key exchange combined with ML-KEM */
  { "X25519MLKEM768",     TLS_KEX_HYBRID_PQC, { NULL, NULL } },
  { "SecP256r1MLKEM768",  TLS_KEX_HYBRID_PQC, { NULL, NULL } },
  { "SecP384r1MLKEM1024", TLS_KEX_HYBRID_PQC, { NULL, NULL } },
  { "curveSM2MLKEM768",   TLS_KEX_HYBRID_PQC, { NULL, NULL } },

  /* ML-KEM alone */
  { "MLKEM512",  TLS_KEX_PURE_PQC, { NULL, NULL } },
  { "MLKEM768",  TLS_KEX_PURE_PQC, { NULL, NULL } },
  { "MLKEM1024", TLS_KEX_PURE_PQC, { NULL, NULL } },

  /* Elliptic curves */
  { "X25519",    TLS_KEX_CLASSICAL, { "curve25519", NULL } },
  { "X448",      TLS_KEX_CLASSICAL, { "curve448", NULL } },
  { "secp256r1", TLS_KEX_CLASSICAL, { "prime256v1", "P-256" } },
  { "secp384r1", TLS_KEX_CLASSICAL, { "P-384", NULL } },
  { "secp521r1", TLS_KEX_CLASSICAL, { "P-521", NULL } },
  { "secp224r1", TLS_KEX_CLASSICAL, { "P-224", NULL } },
  { "secp256k1", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "curveSM2",  TLS_KEX_CLASSICAL, { "SM2", NULL } },
  { "brainpoolP256r1",      TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "brainpoolP384r1",      TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "brainpoolP512r1",      TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "brainpoolP256r1tls13", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "brainpoolP384r1tls13", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "brainpoolP512r1tls13", TLS_KEX_CLASSICAL, { NULL, NULL } },

  /* Finite field Diffie-Hellman */
  { "ffdhe2048", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "ffdhe3072", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "ffdhe4096", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "ffdhe6144", TLS_KEX_CLASSICAL, { NULL, NULL } },
  { "ffdhe8192", TLS_KEX_CLASSICAL, { NULL, NULL } }
};


/*
  Next significant character of a group name, lowercased. Everything but
  ASCII letters and digits is skipped. Deliberately locale independent.
*/
static char next_char(const char **str)
{
  for (; **str; (*str)++)
  {
    char c= **str;
    if (c >= 'A' && c <= 'Z')
      c= (char) (c - 'A' + 'a');
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
    {
      (*str)++;
      return c;
    }
  }
  return 0;
}


static bool same_name(const char *a, const char *b)
{
  char ca, cb;
  do
  {
    ca= next_char(&a);
    cb= next_char(&b);
    if (ca != cb)
      return false;
  } while (ca);
  return true;
}


const Tls_group *tls_group_find(const char *name)
{
  if (!name || !*name)
    return NULL;
  for (size_t i= 0; i < sizeof(tls_groups) / sizeof(tls_groups[0]); i++)
  {
    const Tls_group *group= &tls_groups[i];
    if (same_name(name, group->name))
      return group;
    for (size_t j= 0; j < 2 && group->aliases[j]; j++)
      if (same_name(name, group->aliases[j]))
        return group;
  }
  return NULL;
}


const char *tls_kex_type_name(tls_kex_type type)
{
  switch (type) {
  case TLS_KEX_CLASSICAL:  return "CLASSICAL";
  case TLS_KEX_HYBRID_PQC: return "HYBRID_PQC";
  case TLS_KEX_PURE_PQC:   return "PURE_PQC";
  case TLS_KEX_UNKNOWN:    break;
  }
  return "UNKNOWN";
}


const char *tls_kex_is_pqc(tls_kex_type type)
{
  switch (type) {
  case TLS_KEX_CLASSICAL:  return "NO";
  case TLS_KEX_HYBRID_PQC:
  case TLS_KEX_PURE_PQC:   return "YES";
  case TLS_KEX_UNKNOWN:    break;
  }
  return NULL;
}
