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
  Classification of TLS key exchange groups.

  This is the only place that knows which groups are post-quantum. To support
  a newly standardized group, add one line to the table in tls_groups.cc.
*/
#ifndef TLS_GROUPS_INCLUDED
#define TLS_GROUPS_INCLUDED

enum tls_kex_type
{
  TLS_KEX_UNKNOWN= 0,
  TLS_KEX_CLASSICAL,
  TLS_KEX_HYBRID_PQC,
  TLS_KEX_PURE_PQC
};

struct Tls_group
{
  const char *name;                     /* canonical (IANA) spelling */
  tls_kex_type type;
  const char *aliases[2];               /* other spellings, or NULL */
};

/**
  Find a group by name.

  Case and punctuation are ignored: "P-256", "p256" and "ML_KEM_768",
  "MLKEM768" are equivalent.

  @return the group, or NULL when the name is NULL or not known. An unknown
          group must never be assumed to be classical.
*/
const Tls_group *tls_group_find(const char *name);

/** "CLASSICAL", "HYBRID_PQC", "PURE_PQC" or "UNKNOWN" */
const char *tls_kex_type_name(tls_kex_type type);

/** "YES", "NO", or NULL when it cannot be determined */
const char *tls_kex_is_pqc(tls_kex_type type);

#endif /* TLS_GROUPS_INCLUDED */
