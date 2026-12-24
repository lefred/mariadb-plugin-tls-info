#
# Run a query in a client whose TLS parameters are restricted through the
# OpenSSL configuration (there is no client option for the groups).
#
# $tls_version   TLSv1.2 or TLSv1.3
# $tls_groups    e.g. X25519, or empty for the default
# $tls_ciphers   for TLSv1.2, or empty for the default
# $tls_options   additional client options
# $tls_query     the query
#
# If such a connection cannot be made, the test is skipped with $tls_need as
# the reason.
#
--disable_query_log
--let _TLS_VERSION= $tls_version
--let _TLS_GROUPS= $tls_groups
--let _TLS_CIPHERS= $tls_ciphers
perl;
  open(F, ">", "$ENV{MYSQL_TMP_DIR}/tls_info.cnf") or die $!;
  print F "openssl_conf = init\n[init]\nssl_conf = ssl\n",
          "[ssl]\nsystem_default = tls\n[tls]\n",
          "MinProtocol = $ENV{_TLS_VERSION}\nMaxProtocol = $ENV{_TLS_VERSION}\n";
  print F "Groups = $ENV{_TLS_GROUPS}\n" if $ENV{_TLS_GROUPS};
  print F "CipherString = $ENV{_TLS_CIPHERS}\n" if $ENV{_TLS_CIPHERS};
  close F;
EOF
--let $tls_client= OPENSSL_CONF=$MYSQL_TMP_DIR/tls_info.cnf $MYSQL --protocol=tcp --host=127.0.0.1 --ssl --disable-ssl-verify-server-cert $tls_options
--error 0,1
--exec $tls_client -e "SELECT 1" > $MYSQL_TMP_DIR/tls_info.out 2>&1
if ($sys_errno)
{
  --remove_file $MYSQL_TMP_DIR/tls_info.cnf
  --remove_file $MYSQL_TMP_DIR/tls_info.out
  --skip $tls_need
}
--remove_file $MYSQL_TMP_DIR/tls_info.out
--enable_query_log
--exec $tls_client -t -e "$tls_query"
--remove_file $MYSQL_TMP_DIR/tls_info.cnf
