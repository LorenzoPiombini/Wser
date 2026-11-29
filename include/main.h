#ifndef _MAIN_H
#define _MAIN_H

#include <limits.h>

extern char certificates_path[PATH_MAX];
extern char server_log_file[PATH_MAX];
extern char acme_webroot[PATH_MAX];
extern char **domains;
extern char **proxies;

#define HDR sizeof(char *)
void free_proxy_data(char **proxies);

#endif

