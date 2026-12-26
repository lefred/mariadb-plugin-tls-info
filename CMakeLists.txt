# Copyright (c) 2026 lefred.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; version 2 of the License.

cmake_minimum_required(VERSION 3.12)

project(tls_info CXX)

set(PLUGIN_NAME "tls_info")
set(PLUGIN_AUTHOR "lefred")
set(PLUGIN_VERSION "0.2.1")
set(PLUGIN_HEX_VERSION "0x000201")
set(PLUGIN_DESCRIPTION "TLS and post-quantum key exchange details of client connections")
set(PLUGIN_LICENSE "PLUGIN_LICENSE_GPL")
set(PLUGIN_MATURITY "MariaDB_PLUGIN_MATURITY_BETA")

set(TLS_INFO_SOURCES tls_info.cc tls_probe.cc tls_groups.cc)

#
# New MariaDB external plugin infrastructure (out of tree builds).
# QUIET, because in the server source tree MYSQL_ADD_PLUGIN() is used.
#
if(NOT COMMAND MYSQL_ADD_PLUGIN)
  find_package(mariadb-plugin QUIET)
  # The devel packages belong to servers that use the system OpenSSL
  find_package(OpenSSL REQUIRED)
  set(SSL_INCLUDE_DIRS ${OPENSSL_INCLUDE_DIR})
  set(SSL_LIBRARIES ${OPENSSL_LIBRARIES})
  set(SSL_DEFINES "-DHAVE_OPENSSL -DOPENSSL_API_COMPAT=0x10100000L")
endif()

if(NOT SSL_DEFINES)
  message(STATUS "${PLUGIN_NAME} disabled: the server is built without TLS")
  return()
endif()

#
# What does this OpenSSL provide? wolfSSL has a fixed set of functions, see
# HAVE_WOLFSSL in tls_probe.cc.
#
set(TLS_INFO_DEFINES)
if(NOT SSL_DEFINES MATCHES "HAVE_WOLFSSL")
  include(CheckCXXSourceCompiles)
  include(CMakePushCheckState)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_INCLUDES ${SSL_INCLUDE_DIRS})
  set(CMAKE_REQUIRED_LIBRARIES ${SSL_LIBRARIES})

  macro(TLS_INFO_CHECK name code)
    check_cxx_source_compiles("
      #include <openssl/ssl.h>
      #include <openssl/evp.h>
      int main() { SSL *ssl= 0; (void) ssl; ${code}; return 0; }"
      TLS_INFO_HAVE_${name})
    if(TLS_INFO_HAVE_${name})
      list(APPEND TLS_INFO_DEFINES TLS_INFO_HAVE_${name})
    endif()
  endmacro()

  # OpenSSL 3.2
  tls_info_check(SSL_GET0_GROUP_NAME "SSL_get0_group_name(ssl)")
  # OpenSSL 3.0
  tls_info_check(SSL_GET_NEGOTIATED_GROUP
    "int id= (int) SSL_get_negotiated_group(ssl) | TLSEXT_nid_unknown; (void) id")
  tls_info_check(SSL_GROUP_TO_NAME "SSL_group_to_name(ssl, 0)")
  tls_info_check(SSL_GET0_PEER_CERTIFICATE "SSL_get0_peer_certificate(ssl)")
  tls_info_check(EVP_PKEY_GET0_TYPE_NAME "EVP_PKEY_get0_type_name(0)")
  # OpenSSL 1.1.1
  tls_info_check(SSL_GET_PEER_SIGNATURE_TYPE_NID
    "int nid; SSL_get_peer_signature_type_nid(ssl, &nid)")
  if(NOT TLS_INFO_HAVE_SSL_GET_NEGOTIATED_GROUP)
    tls_info_check(SSL_GET_PEER_TMP_KEY
      "EVP_PKEY *key; SSL_get_peer_tmp_key(ssl, &key); int id= EVP_PKEY_X448; (void) id")
  endif()
  # OpenSSL 3.5
  tls_info_check(SSL_GET0_PEER_SIGNATURE_NAME
    "const char *name; SSL_get0_peer_signature_name(ssl, &name)")
  cmake_pop_check_state()
endif()

add_definitions(${SSL_DEFINES})
include_directories(${SSL_INCLUDE_DIRS})

#
# Deliberately NOT linked with ${SSL_LIBRARIES}: the plugin has to use the TLS
# library that is already in the server process, see tls_probe.cc.
#
if(EXTERNAL_PLUGIN AND COMMAND MARIADB_ADD_PLUGIN)

  message(STATUS "Building ${PLUGIN_NAME} using MARIADB_ADD_PLUGIN")

  MARIADB_ADD_PLUGIN(${PLUGIN_NAME}
    ${TLS_INFO_SOURCES}
    MODULE_ONLY
    RECOMPILE_FOR_EMBEDDED
    AUTHOR "${PLUGIN_AUTHOR}"
    VERSION "${PLUGIN_VERSION}"
    DESCRIPTION "${PLUGIN_DESCRIPTION}"
  )

elseif(COMMAND MYSQL_ADD_PLUGIN)

  message(STATUS "Building ${PLUGIN_NAME} using MYSQL_ADD_PLUGIN")

  MYSQL_ADD_PLUGIN(${PLUGIN_NAME}
    ${TLS_INFO_SOURCES}
    MODULE_ONLY
    RECOMPILE_FOR_EMBEDDED
  )

  # MARIADB_ADD_PLUGIN above does this by itself
  if(TARGET ${PLUGIN_NAME})
    target_compile_definitions(${PLUGIN_NAME} PRIVATE
      PLUGIN_AUTHOR="${PLUGIN_AUTHOR}"
      PLUGIN_VERSION="${PLUGIN_VERSION}"
      PLUGIN_HEX_VERSION=${PLUGIN_HEX_VERSION}
      PLUGIN_LICENSE=${PLUGIN_LICENSE}
      PLUGIN_NAME="${PLUGIN_NAME}"
    )
  endif()

else()

  message(FATAL_ERROR
    "Cannot build ${PLUGIN_NAME}: neither MARIADB_ADD_PLUGIN nor "
    "MYSQL_ADD_PLUGIN is available.")

endif()

if(TARGET ${PLUGIN_NAME})
  target_compile_definitions(${PLUGIN_NAME} PRIVATE
    ${TLS_INFO_DEFINES}
    PLUGIN_MATURITY=${PLUGIN_MATURITY})

  #
  # Standalone tests of the parts that don't depend on the server:
  #   cmake --build . --target tls_probe_test && ./tls_probe_test
  #
  if(NOT SSL_DEFINES MATCHES "HAVE_WOLFSSL")
    add_executable(tls_probe_test EXCLUDE_FROM_ALL
                   tls_probe_test.cc tls_probe.cc tls_groups.cc)
    target_compile_definitions(tls_probe_test PRIVATE ${TLS_INFO_DEFINES})
    target_link_libraries(tls_probe_test ${SSL_LIBRARIES})
  endif()
endif()

if(EXTERNAL_PLUGIN)
  include(CPack)
endif()
