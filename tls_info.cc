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
  TLS_INFO: TLS details of the client connections.

  An SSL object is not protected by any lock: the thread serving a connection
  calls SSL_read() and SSL_write() on it at any moment, and no server mutex
  (LOCK_thd_data included) prevents that. Reading the SSL object of another
  connection is thus always a data race. Therefore

  - TLS details are collected by the thread of the connection itself, once,
    when the audit interface tells that it has logged in;
  - they are kept, as copies, in a cache indexed by connection id;
  - INFORMATION_SCHEMA.TLS_CONNECTIONS only reads this cache. From other
    connections it uses nothing but the connection id.

  The library contains two plugins: TLS_CONNECTIONS (the table) and TLS_INFO
  (the collector and the status variables). They can be deinitialized in any
  order, and possibly while the other one is running. The cache belongs to
  the former and the collector does nothing when the cache is not active. This
  also covers a server that refuses TLS_CONNECTIONS because of a version
  mismatch: the collector then never looks inside THD.
*/

#define MYSQL_SERVER 1
#include <my_global.h>
#include <mysql_version.h>
#include <mysql/plugin.h>
#include <mysql/plugin_audit.h>
#include "sql_plugin.h"
#include "sql_class.h"
#include "sql_i_s.h"
#include "sql_show.h"
#include "set_var.h"
#include "sys_vars_shared.h"
#include "log.h"
#include "hash.h"
#include "violite.h"
#include "tls_probe.h"

#include <algorithm>
#include <atomic>
#include <mutex>
#include <new>

#if MYSQL_VERSION_ID < 110400
#error "tls_info requires MariaDB 11.4 or later"
#endif


/**
  What is known about one TLS connection.

  Immutable once it is in the cache; if the user changes, it is replaced. The
  strings are allocated together with the structure.
*/
struct Tls_connection
{
  my_thread_id id;                      /* the key in the cache */
  std::atomic<uint32> references;
  const char *user;                     /* as in PROCESSLIST */
  const char *host;                     /* host name or IP address */
  const char *priv_user;                /* the account */
  const char *priv_host;
  Tls_details tls;
};


/** An element of the list a query works on */
struct Tls_connection_ref
{
  Tls_connection *connection;           /* referenced, thus not freed */
  bool live;                            /* its thread still exists */
};


static void release(void *connection_arg)
{
  Tls_connection *connection= static_cast<Tls_connection*>(connection_arg);
  if (connection->references.fetch_sub(1, std::memory_order_acq_rel) == 1)
    my_free(connection);
}


/**
  Cache of TLS connections.

  Its mutex is a leaf: nothing else is locked while holding it, and it is only
  held for the duration of a hash operation or of copying pointers.
  std::mutex, because it needs neither initialization nor destruction, and
  can be used regardless of the state of the plugins.
*/
static class Tls_connection_cache
{
  std::mutex mutex;
  HASH hash;
  bool active;

  Tls_connection *find(my_thread_id id)
  {
    return reinterpret_cast<Tls_connection*>
      (my_hash_search(&hash, reinterpret_cast<const uchar*>(&id),
                      sizeof(id)));
  }

public:
  bool start()
  {
    std::lock_guard<std::mutex> guard(mutex);
    if (my_hash_init(PSI_NOT_INSTRUMENTED, &hash, &my_charset_bin, 64,
                     offsetof(Tls_connection, id), sizeof(my_thread_id),
                     NULL, release, HASH_UNIQUE))
      return true;
    active= true;
    return false;
  }

  void stop()
  {
    std::lock_guard<std::mutex> guard(mutex);
    if (active)
      my_hash_free(&hash);
    active= false;
  }

  bool is_active()
  {
    std::lock_guard<std::mutex> guard(mutex);
    return active;
  }

  /** Add a connection, or replace it. Takes over the caller's reference. */
  void put(Tls_connection *connection)
  {
    std::lock_guard<std::mutex> guard(mutex);
    if (active)
    {
      if (Tls_connection *old= find(connection->id))
        my_hash_delete(&hash, reinterpret_cast<uchar*>(old));
      if (!my_hash_insert(&hash, reinterpret_cast<uchar*>(connection)))
        return;
    }
    release(connection);
  }

  void remove(my_thread_id id)
  {
    std::lock_guard<std::mutex> guard(mutex);
    if (active)
      if (Tls_connection *connection= find(id))
        my_hash_delete(&hash, reinterpret_cast<uchar*>(connection));
  }

  /** Remove this very entry, unless it was replaced in the meantime */
  void remove(Tls_connection *connection)
  {
    std::lock_guard<std::mutex> guard(mutex);
    if (active && find(connection->id) == connection)
      my_hash_delete(&hash, reinterpret_cast<uchar*>(connection));
  }

  bool contains(my_thread_id id)
  {
    std::lock_guard<std::mutex> guard(mutex);
    return active && find(id);
  }

  bool get(my_thread_id id, Tls_details *details)
  {
    std::lock_guard<std::mutex> guard(mutex);
    Tls_connection *connection= active ? find(id) : NULL;
    if (connection)
      *details= connection->tls;
    return connection != NULL;
  }

  /**
    Get references to the connections that the caller may see

    @param      thd     allocate the array on the memroot of this THD
    @param      visible decides which connections to include
    @param[out] list    the array
    @param[out] count   number of its elements, each to be released

    @return true on error (out of memory, reported)
  */
  bool snapshot(THD *thd,
                bool (*visible)(const Security_context *caller,
                                const Tls_connection *connection),
                Tls_connection_ref **list, size_t *count)
  {
    std::lock_guard<std::mutex> guard(mutex);
    *count= 0;
    *list= NULL;
    if (!active || !hash.records)
      return false;
    if (!(*list= static_cast<Tls_connection_ref*>
                 (thd_alloc(thd, hash.records * sizeof(**list)))))
      return true;
    for (ulong i= 0; i < hash.records; i++)
    {
      Tls_connection *connection=
        reinterpret_cast<Tls_connection*>(my_hash_element(&hash, i));
      if (!visible(thd->security_ctx, connection))
        continue;
      connection->references.fetch_add(1, std::memory_order_relaxed);
      (*list)[*count].connection= connection;
      (*list)[*count].live= false;
      (*count)++;
    }
    return false;
  }
} cache;


/**
  The SSL object of a connection, or NULL if it doesn't use TLS.
  Must be called by the thread of this connection.
*/
static void *own_ssl(THD *thd)
{
  DBUG_ASSERT(thd == current_thd);
  Vio *vio= thd->net.vio;
  return vio && vio_type(vio) == VIO_TYPE_SSL ? vio->ssl_arg : NULL;
}


/** Put the current connection into the cache, if it's TLS over TCP */
static void track_connection(THD *thd)
{
  void *ssl= own_ssl(thd);
  /* TLS is possible, though pointless, over a Unix socket. It has no port. */
  if (!ssl || !thd->peer_port)
    return;

  /*
    The identity the client logged in with. thd->security_ctx may
    temporarily be the one of the definer of a stored routine.
  */
  const Security_context *sctx= &thd->main_security_ctx;
  const char *user= safe_str(sctx->user), *host= safe_str(sctx->host_or_ip);
  size_t user_size= strlen(user) + 1, host_size= strlen(host) + 1;
  size_t priv_user_size= strlen(sctx->priv_user) + 1;
  size_t priv_host_size= strlen(sctx->priv_host) + 1;

  char *buf= static_cast<char*>
    (my_malloc(PSI_NOT_INSTRUMENTED, sizeof(Tls_connection) + user_size +
               host_size + priv_user_size + priv_host_size, MYF(0)));
  if (!buf)
  {
    /* A successful COM_CHANGE_USER invalidates the previous identity even
       when we cannot allocate its replacement. */
    cache.remove(thd->thread_id);
    return;                             /* not worth failing a login */
  }

  Tls_connection *connection= new (buf) Tls_connection;
  char *str= buf + sizeof(Tls_connection);
  connection->id= thd->thread_id;
  connection->references.store(1, std::memory_order_relaxed);
  connection->user= static_cast<char*>(memcpy(str, user, user_size));
  str+= user_size;
  connection->host= static_cast<char*>(memcpy(str, host, host_size));
  str+= host_size;
  connection->priv_user= static_cast<char*>(memcpy(str, sctx->priv_user,
                                                   priv_user_size));
  str+= priv_user_size;
  connection->priv_host= static_cast<char*>(memcpy(str, sctx->priv_host,
                                                   priv_host_size));
  tls_probe(ssl, &connection->tls);
  cache.put(connection);
}


/*
  INFORMATION_SCHEMA.TLS_CONNECTIONS
*/

namespace Show {

static ST_FIELD_INFO tls_connections_fields[]=
{
  Column("CONNECTION_ID",        ULonglong(),                   NOT_NULL),
  Column("USER",                 Varchar(USERNAME_CHAR_LENGTH), NOT_NULL),
  Column("HOST",                 Varchar(HOSTNAME_LENGTH),      NOT_NULL),
  Column("TLS_VERSION",          Varchar(16),                   NULLABLE),
  Column("TLS_CIPHER",           Varchar(64),                   NULLABLE),
  Column("TLS_GROUP",            Varchar(64),                   NULLABLE),
  Column("KEY_EXCHANGE_TYPE",    Varchar(16),                   NOT_NULL),
  Column("IS_PQC",               Varchar(3),                    NULLABLE),
  Column("SIGNATURE_ALGORITHM",  Varchar(64),                   NULLABLE),
  Column("SERVER_CERT_KEY_TYPE", Varchar(32),                   NULLABLE),
  Column("SERVER_CERT_KEY_BITS", ULong(),                       NULLABLE),
  Column("CLIENT_CERT_KEY_TYPE", Varchar(32),                   NULLABLE),
  Column("SESSION_REUSED",       Varchar(3),                    NOT_NULL),
  Column("TLS_LIBRARY",          Varchar(128),                  NOT_NULL),
  CEnd()
};

} // namespace Show


/** Store a string, NULL and the empty string both being SQL NULL */
static void store_or_null(Field *field, const char *value)
{
  if (!value || !*value)
  {
    field->set_null();
    return;
  }
  field->set_notnull();
  field->store(value, strlen(value), system_charset_info);
}


/** Security_context::is_priv_user() takes one or the other since 11.5 */
struct Account_part
{
  const char *str;
  operator const char *() const { return str; }
  operator LEX_CSTRING() const { return { str, strlen(str) }; }
};


/** Same rules as thd_visible_in_processlist() */
static bool is_visible(const Security_context *caller,
                       const Tls_connection *connection)
{
  if (caller->master_access & PRIV_STMT_SHOW_PROCESSLIST)
    return true;
  /* The method is not declared const in some versions */
  return const_cast<Security_context*>(caller)->
    is_priv_user(Account_part{ connection->priv_user },
                 Account_part{ connection->priv_host });
}


struct Live_arg
{
  Tls_connection_ref *begin, *end;
};


/*
  Only uses the connection id, which never changes while the THD is in the
  list. Doesn't lock anything.
*/
static my_bool mark_live(THD *thd, Live_arg *arg)
{
  Tls_connection_ref *pos=
    std::lower_bound(arg->begin, arg->end, thd->thread_id,
                     [](const Tls_connection_ref &a, my_thread_id id)
                     { return a.connection->id < id; });
  if (pos != arg->end && pos->connection->id == thd->thread_id)
    pos->live= true;
  return 0;
}


static bool store_connection(THD *thd, TABLE *table,
                             const Tls_connection *connection)
{
  const Tls_details *tls= &connection->tls;
  CHARSET_INFO *cs= system_charset_info;
  const char *kex_type= tls_kex_type_name(tls->kex_type);
  const char *reused= tls->session_reused ? "YES" : "NO";
  const char *library= tls_probe_library();
  Field **field= table->field;

  restore_record(table, s->default_values);
  field[0]->store((longlong) connection->id, true);
  field[1]->store(connection->user, strlen(connection->user), cs);
  field[2]->store(connection->host, strlen(connection->host), cs);
  store_or_null(field[3], tls->version);
  store_or_null(field[4], tls->cipher);
  store_or_null(field[5], tls->group);
  field[6]->store(kex_type, strlen(kex_type), cs);
  store_or_null(field[7], tls_kex_is_pqc(tls->kex_type));
  store_or_null(field[8], tls->signature_algorithm);
  store_or_null(field[9], tls->server_key_type);
  if (tls->server_key_bits)
  {
    field[10]->set_notnull();
    field[10]->store((longlong) tls->server_key_bits, true);
  }
  else
    field[10]->set_null();
  store_or_null(field[11], tls->client_key_type);
  field[12]->store(reused, strlen(reused), cs);
  field[13]->store(library, strlen(library), cs);
  return schema_table_store_record(thd, table);
}


static int fill_tls_connections(THD *thd, TABLE_LIST *tables, COND *)
{
  Tls_connection_ref *list;
  size_t count;
  int error= 0;
  DBUG_ENTER("fill_tls_connections");

  /*
    This connection may have been there before the plugin. It's the only one
    that we can safely add now.
  */
  if (thd == current_thd && !cache.contains(thd->thread_id))
    track_connection(thd);

  /*
    An empty table would be mistaken for the absence of TLS. This is not only
    about UNINSTALL PLUGIN TLS_INFO: if INSTALL SONAME is used while the
    previous collector is not completely uninstalled, the server silently
    installs nothing but the table.
  */
  static const LEX_CSTRING collector= { STRING_WITH_LEN("TLS_INFO") };
  if (!plugin_is_ready(&collector, MYSQL_AUDIT_PLUGIN))
    push_warning(thd, Sql_condition::WARN_LEVEL_WARN, ER_PLUGIN_IS_NOT_LOADED,
                 "Plugin 'TLS_INFO' is not active, "
                 "new connections are missing from TLS_CONNECTIONS");

  if (cache.snapshot(thd, is_visible, &list, &count))
    DBUG_RETURN(1);

  /*
    Normally connections remove themselves from the cache when they end. That
    can be missed if the collector is being uninstalled, or was installed in
    the middle of the last command of a connection. A THD is in
    server_threads from before its login until after its disconnect event, so
    whatever is not there now is gone for good.
  */
  std::sort(list, list + count,
            [](const Tls_connection_ref &a, const Tls_connection_ref &b)
            { return a.connection->id < b.connection->id; });
  Live_arg arg= { list, list + count };
  server_threads.iterate(mark_live, &arg);

  for (size_t i= 0; i < count; i++)
  {
    Tls_connection *connection= list[i].connection;
    if (!list[i].live)
      cache.remove(connection);
    else if (!error && !thd->killed)
      error= store_connection(thd, tables->table, connection);
    release(connection);
  }
  DBUG_RETURN(error);
}


/**
  Check that our TLS functions are those of the server.

  @return true, with the reason in the error log, if they are not
*/
static bool wrong_tls_library()
{
  if (const char *reason= tls_probe_check())
  {
    sql_print_error("TLS_INFO: cannot be used: %s", reason);
    return true;
  }

  static const LEX_CSTRING name= { STRING_WITH_LEN("version_ssl_library") };
  bool mismatch= false;
  mysql_mutex_lock(&LOCK_global_system_variables);
  if (sys_var *var= intern_find_sys_var(name.str, name.length))
  {
    const char *server= *reinterpret_cast<const char *const *>
      (var->value_ptr(current_thd, OPT_GLOBAL, &null_clex_str));
    const char *ours= tls_probe_library();
    if (server && strcmp(server, ours))
    {
      sql_print_error("TLS_INFO: cannot be used: the server uses %s, "
                      "but the plugin would use %s", server, ours);
      mismatch= true;
    }
  }
  mysql_mutex_unlock(&LOCK_global_system_variables);
  return mismatch;
}


static int tls_connections_init(void *p)
{
  ST_SCHEMA_TABLE *schema= static_cast<ST_SCHEMA_TABLE*>(p);
  schema->fields_info= Show::tls_connections_fields;
  schema->fill_table= fill_tls_connections;
  return wrong_tls_library() || cache.start();
}


static int tls_connections_deinit(void *)
{
  cache.stop();
  return 0;
}


/*
  The collector
*/

/*
  Unlike in tls_connections_init(), no use of server internals here: the
  server only checks the exact version for INFORMATION_SCHEMA plugins.
*/
static int tls_info_init(void *)
{
  return tls_probe_check() != NULL;
}


static void tls_info_notify(MYSQL_THD thd, unsigned int event_class,
                            const void *event_arg)
{
  if (event_class != MYSQL_AUDIT_CONNECTION_CLASS || !thd ||
      !cache.is_active())
    return;

  const mysql_event_connection *event=
    static_cast<const mysql_event_connection*>(event_arg);
  switch (event->event_subclass) {
  case MYSQL_AUDIT_CONNECTION_CONNECT:
  case MYSQL_AUDIT_CONNECTION_CHANGE_USER:
    /* After a failed COM_CHANGE_USER the old user is restored */
    if (!event->status)
      track_connection(thd);
    break;
  case MYSQL_AUDIT_CONNECTION_DISCONNECT:
    cache.remove(thd->thread_id);
    break;
  }
}


/*
  Status variables. For a connection without TLS they are empty, just like
  Ssl_version and Ssl_cipher.
*/

static bool get_details(THD *thd, Tls_details *details)
{
  if (!cache.is_active())
    return false;
  /*
    Try the cache first: performance_schema.status_by_thread evaluates status
    variables on behalf of other connections.
  */
  if (cache.get(thd->thread_id, details))
    return true;
  if (thd != current_thd)
    return false;
  void *ssl= own_ssl(thd);
  if (ssl)
    tls_probe(ssl, details);
  return ssl != NULL;
}


static const char *group_value(const Tls_details *tls)
{ return tls->group; }

static const char *kex_type_value(const Tls_details *tls)
{ return tls_kex_type_name(tls->kex_type); }

static const char *pqc_value(const Tls_details *tls)
{
  const char *is_pqc= tls_kex_is_pqc(tls->kex_type);
  return is_pqc ? is_pqc : "UNKNOWN";
}

static const char *signature_algorithm_value(const Tls_details *tls)
{ return tls->signature_algorithm; }

static const char *session_reused_value(const Tls_details *tls)
{ return tls->session_reused ? "YES" : "NO"; }


template <const char *(*VALUE)(const Tls_details *)>
static int show_tls_info(MYSQL_THD thd, struct st_mysql_show_var *var,
                         void *buff, struct system_status_var *,
                         enum enum_var_type)
{
  Tls_details details;
  char *to= static_cast<char*>(buff);
  var->type= SHOW_CHAR;
  var->value= to;
  strmake(to, get_details(thd, &details) ? VALUE(&details) : "",
          SHOW_VAR_FUNC_BUFF_SIZE - 1);
  return 0;
}


static struct st_mysql_show_var tls_info_status[]=
{
  { "Tls_info_group",
    (char*) &show_tls_info<group_value>, SHOW_SIMPLE_FUNC },
  { "Tls_info_key_exchange_type",
    (char*) &show_tls_info<kex_type_value>, SHOW_SIMPLE_FUNC },
  { "Tls_info_pqc",
    (char*) &show_tls_info<pqc_value>, SHOW_SIMPLE_FUNC },
  { "Tls_info_signature_algorithm",
    (char*) &show_tls_info<signature_algorithm_value>, SHOW_SIMPLE_FUNC },
  { "Tls_info_session_reused",
    (char*) &show_tls_info<session_reused_value>, SHOW_SIMPLE_FUNC },
  { NULL, NULL, SHOW_UNDEF }
};


static struct st_mysql_information_schema tls_connections_descriptor=
{ MYSQL_INFORMATION_SCHEMA_INTERFACE_VERSION };

static struct st_mysql_audit tls_info_descriptor=
{
  MYSQL_AUDIT_INTERFACE_VERSION,
  NULL,
  tls_info_notify,
  { MYSQL_AUDIT_CONNECTION_CLASSMASK }
};


maria_declare_plugin(tls_info)
{
  MYSQL_INFORMATION_SCHEMA_PLUGIN,
  &tls_connections_descriptor,
  "TLS_CONNECTIONS",
  PLUGIN_AUTHOR,
  "TLS details of the active client connections",
  PLUGIN_LICENSE,
  tls_connections_init,
  tls_connections_deinit,
  PLUGIN_HEX_VERSION,
  NULL,
  NULL,
  PLUGIN_VERSION,
  PLUGIN_MATURITY
},
{
  MYSQL_AUDIT_PLUGIN,
  &tls_info_descriptor,
  "TLS_INFO",
  PLUGIN_AUTHOR,
  "Collects the TLS details for INFORMATION_SCHEMA.TLS_CONNECTIONS",
  PLUGIN_LICENSE,
  tls_info_init,
  NULL,
  PLUGIN_HEX_VERSION,
  tls_info_status,
  NULL,
  PLUGIN_VERSION,
  PLUGIN_MATURITY
}
maria_declare_plugin_end;
