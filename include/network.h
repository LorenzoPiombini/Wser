#ifndef _NETWORK_H_
#define _NETWORK_H_

#include "request.h"
#include "response.h"
#include "stdint.h"
#include <stdarg.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/random.h>
#include <sys/un.h>
#include <netdb.h>
#include <errno.h>
#include <ifaddrs.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define MULTI_PROC -78
#define SINGLE_PROC 0
#define SSL_HD_F 18
#define SSL_SET_E 19
#define HANDSHAKE 20
#define SSL_READ_E 21
#define SSL_WRITE_E 22
#define NO_CON_DATA 23
#define WRITE_OK 24
#define SSL_CLOSE 25
#define CLEAN_TEARDOWN 26
#define INT_PROC_SOCK_SSL 0
#define INT_PROC_SOCK_PORT_EIGTHY_CERT_REN 1

#define HIDE_IP 0xFF
extern char unix_sock_ssl[20];
extern char unix_sock_http[20];

extern SSL_CTX *ctx_client;
extern SSL *ssl_client;
#if defined(__APPLE__)
	#define SOCK_NONBLOCK 1
#endif

#if OWN_DB
	#define INT_PROC_SOCK_DB  2
    extern char unix_sock_db[20];
#endif /*OWN_DB -make flag-*/

/*MACRO TO MANIPULATE THE DNS HEADER */ 
#define QR ((uint16_t)0 | 0x8000)
#define SET_QR(n) 			((n) |= 0x8000 )
#define SET_OPCODE(n,val) 	((n) = ((n) &= 0x8FFF) | (((val) & 0x0F) << 11))
#define SET_AA(n) 			((n) |= 0x0400)
#define SET_TC(n) 			((n) |= 0x0200)
#define SET_RD(n) 			((n) |= 0x0100)
#define SET_RA(n) 			((n) |= 0x0080)
#define SET_Z(n)  			((n) &= 0xFF2F )/*must be 0 RFC 1035*/
#define SET_RDCODE(n,val) 	((n) = ((n) &= 0xFFF0 ) | (((val) & 0x0F )))
#define GET_QR(n)           ((n) & 0x8000)

#define GET_OPCODE(n)       (((n) & 0x7800) >> 11)
#define GET_AA(n)           ((n) & 0x0400)
#define GET_TC(n)           (((n) & 0x0200) >> 9)
#define GET_RD(n)           ((n) & 0x0100)
#define GET_RA(n)           ((n) & 0x0080)
#define GET_Z(n)            (((n) & 0x0070) >> 4)
#define NO_ERROR 			0
#define FORMAT_ERROR 		1 
#define SERVER_FAILURW      2               
#define NAME_ERROR			3
#define NOT_IMPLEMENTED     4 
#define REFUSE  			5
#define GET_RCODE(n)        ((n) & 0x000F)
#define IS_A_POINTER(n)		((n) & 0xC000)

/*TYPES OF QUERY*/
enum{
	A = 1,
	NS = 2,         
	CNAME = 5,    
	SOA  = 6, 
	MB  = 7,     
	MG  = 8,    
	MR  = 9,   
	NULL_TYPE = 10, 
	WKS  = 11,
	PTR = 12,   
	HINFO  = 13,  
	MINFO  = 14,
	MX = 15,
	TXT = 16
};

struct DNS_header{
	uint16_t id;
	uint16_t fields; /*(RFC 1035) this contains QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |*/
	uint16_t qdcount;
	uint16_t ancount;
	uint16_t nscount;
	uint16_t arcount;
};

struct DNS_question{
	uint8_t qname[255];
	uint16_t qtype;
	uint16_t qclass;
};

struct DNS_record{
	uint8_t name[255];
	uint16_t type;
	uint16_t class;
	uint32_t ttl;
	uint16_t rdlength;
	uint8_t *rdata; /*variable data*/
};

extern SSL_CTX *ctx;

#define MAX_HOST_LT 50
#define MAX_PT_LT 20
#define MAX_RESOURCE_LT 1024
#define MAX_CON_DAT_ARR 20
struct Url{
	char protocol[MAX_PT_LT];
	char host[MAX_HOST_LT];
	char resource[MAX_RESOURCE_LT];
};


struct Connection_data{
	int fd;
    int (*retry_read)(SSL *,void *, size_t, size_t *);
	int (*retry_handshake)(SSL *);
	int (*retry_write)(SSL *,const void *,size_t,size_t *);
	int (*close_notify)(SSL *);
	SSL *ssl;
	char *buf;
	size_t buf_size;
	size_t buf_sent;
	struct Response res;
};

extern struct Connection_data cds[MAX_CON_DAT_ARR];

/*Client standard request format strings*/
#define F_STR_GET "%s %s %s\r\n"\
	"Host: %s\r\n"\
	"User-Agent: %s\r\n"\
	"Accept: */*\r\n\r\n"

#define CUSTOM_STR_REQUEST 	"%s %s %s\r\n"

#define USER_FIELDS 1
extern SSL_CTX **ctxs;
extern SSL_CTX *ctx_client;


typedef enum {
    STRING,
    NUMBER,
    USER
}type_T;

typedef struct data data_t;
/*data to pass to internal socket*/
struct data{
    type_T type;
    union{
        void *user;
        union{
            int     i;
            long    l;
            double  d;
            float   f;
        }number;
        char *s;
    }data;
};

#define IP4_ADDR 0U
#define DOMAIN_ADDR 1U
#define PORT_STRING 2U
#define PORT_NUMBER 3U

struct host{
	uint8_t dom_type; //selector for domain type
	char dom[256];
	char port[7];
};

struct chain{
	struct host h;
	int pos,first_hop;
	struct chain *next,*prev;
};

int init_SSL(char** domains, int active_domain, SSL_CTX *** ctxs,char *certificates_path);
void free_SSL_ctxs(SSL_CTX ***ctxs, int active_domain);
int wait_for_connections_SSL(int sock_fd,int *cli_sock);
int listen_port_80(uint16_t *port);
int listen_UNIX_socket(int opt, int type);
int unix_pair(int pair[2]);
uint16_t convert_string_to_type(char *type);
int DNS_query(char *domain, uint16_t type);
int connect_UNIX_socket(int opt, int type);
int connect_to_socket(char *ip_addr, int port);
void clean_connecion_data(struct Connection_data *cd, int sock);
int read_cli_sock_SSL(int cli_sock, struct Request *req, struct Connection_data *cd);
int read_cli_sock(int cli_sock, struct Request *req);
int write_cli_sock(int cli_sock, struct Response *res);
int write_internal_sock(int socket, char  *data);
int write_cli_SSL(int cli_sock, struct Response *res, struct Connection_data *cd);
int wait_for_connections(int sock_fd, int *cli_sock, struct Request *req,int mode);
int wait_for_sock(int fd, short events,int delay);
void stop_listening(int sock_fd);
int parse_URL(char *URL, struct Url *url);
int req_builder(int method, char *urlstr, char *format_str, char *req, int length,int mode);
void SSL_client_close();
int  SSL_client_config();
int socket_chains(char **proxies, int opt,struct Url *u);
int SSL_client_setup(SSL_CTX **ctx_client);
int handle_client_IO(SSL *ssl, int ret);
int wait_for_activity(SSL *ssl, int w_r);
int connect_tcp(char *host, char *port, int opt);
#if defined(__APPLE__)
int raw_socket(const char *if_name);
#elif defined(__linux__)
int raw_socket();
#endif
int sniff_wire();
#endif
