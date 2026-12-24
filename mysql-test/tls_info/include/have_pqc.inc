#
# ML-KEM based groups need OpenSSL 3.5. Trying is not enough: older versions
# ignore groups they don't know in the configuration, and use the default.
#
--source have_openssl_client.inc
if (`SELECT @@version_ssl_library NOT REGEXP '^OpenSSL ([4-9]|[1-9][0-9]|3[.]([5-9]|[1-9][0-9]))[.]'`)
{
  --skip Needs OpenSSL 3.5 or later
}
