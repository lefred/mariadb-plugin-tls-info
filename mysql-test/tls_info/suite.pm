package My::Suite::Tls_info;

@ISA = qw(My::Suite);

use File::Basename;
use File::Spec;
$ENV{TLS_INFO_STD_DATA}= File::Spec->rel2abs(dirname(__FILE__)) . "/std_data";

return "No TLS_INFO plugin" unless $ENV{TLS_INFO_SO};
return "Not run for embedded server" if $::opt_embedded_server;

sub is_default { 1 }

bless { };
