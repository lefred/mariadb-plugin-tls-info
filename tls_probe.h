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
  Extraction of connection metadata from an SSL object.

  Everything that depends on the TLS library lives in tls_probe.cc, which has
  no dependency on MariaDB headers and can therefore be tested standalone.
*/
#ifndef TLS_PROBE_INCLUDED
#define TLS_PROBE_INCLUDED

#include "tls_groups.h"

/* Plain copies. An empty string means "not available". */
struct Tls_details
{
  char version[16];
  char cipher[64];
  char group[64];
  char signature_algorithm[64];         /* the peer's handshake signature */
  char server_key_type[32];
  char client_key_type[32];
  unsigned int server_key_bits;         /* 0: not available or meaningful */
  tls_kex_type kex_type;
  bool session_reused;
};

/**
  Check that the running process provides the TLS functions the plugin was
  compiled for.

  @return NULL if it does, otherwise an explanation
*/
const char *tls_probe_check();

/** Name and version of the TLS library loaded in the process */
const char *tls_probe_library();

/**
  Describe an established TLS connection.

  The SSL object is not protected by any lock, so this must only be called by
  the thread that performs I/O on it. The thread's TLS error queue is left as
  it was.

  @param ssl      SSL object (server side), handshake completed
  @param details  filled in with copies, nothing points into the SSL object
*/
void tls_probe(void *ssl, Tls_details *details);

#endif /* TLS_PROBE_INCLUDED */
