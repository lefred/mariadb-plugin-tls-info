# Wait until no connection refers to the uninstalled collector any more
--let $wait_condition= SELECT COUNT(*) = 0 FROM information_schema.plugins WHERE plugin_name = 'TLS_INFO'
--source include/wait_condition.inc
