#
# Both the server and the client use OpenSSL, on a system where a variable can
# be set in front of a command
#
--source include/not_windows.inc
--source include/have_ssl_communication.inc
if (`SELECT @@version_ssl_library NOT LIKE 'OpenSSL%'`)
{
  --skip Needs a server that uses OpenSSL
}
