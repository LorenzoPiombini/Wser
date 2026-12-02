#define _GNU_SOURCE             /* See feature_test_macros(7) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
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
#include <openssl/x509.h>

#include <fcntl.h>
#include <assert.h>
#include <poll.h>
#include <ctype.h>
#include "network.h"       
#include "response.h"       
#include "request.h"       
#include "monitor.h"       
#include "default.h"       

char unix_sock_ssl[20] ={0};
char unix_sock_http[20] ={0};

#ifdef OWN_DB
    char unix_sock_db[20] = {0};
    char *sock_arr[] = {unix_sock_ssl,unix_sock_http,unix_sock_db,NULL};
#else
    char *sock_arr[] = {unix_sock_ssl,unix_sock_http,NULL};
#endif 

char cache_id[] = "wser";
SSL_CTX *ctx_client = NULL;
SSL *ssl_client = NULL;

#define USE_HTTPS 0
#define DNS_SERVER "8.8.8.8"

static char prog[] = "wser";

static int SSL_client_setup(SSL_CTX **ctx_client);
static int wait_for_activity(SSL *ssl, int w_r);
static long read_hex_for_transfer_encoding(char *, long *);
static void clean_CRNL(char *str);
static void clean_garbage(char *str);
static void debugf(char *fmt);

static int wait_for_sock(int fd, short events,int delay);
static int send_all(int fd, unsigned char *buf, int len,int delay);
static int recv_all(int fd, unsigned char *buf, int len, int delay);
static int connect_SOCK5(int fd, unsigned char *host,unsigned short port,int delay,int done_hello);
static int split_host_port(char* hostp, struct host *h);
static int connect_timeout(int fd, struct sockaddr *sa, socklen_t salen, int timeout_ms);
static int check_exit_ip(int fd); //test
static int verify_hello_SOCKS5(int fd,char *host);

static void format_domain_for_query(char *domain, uint8_t *formatted_domain);
static char *convert_query_format_domain_to_string(uint8_t* formatted_domain);


/*HTTP client helpers*/
struct http_con {
	int fd;
	SSL *ssl;
	int eof;
};

struct http_buf{
	char *data;
	size_t len;
	size_t cap;
};
static int hb_reserve(struct http_buf *b, size_t extra);
static int hb_append(struct http_buf *b,const char *str,size_t n);
static void hb_consume(struct http_buf *b, size_t n);
static int ssl_wait(struct http_con *c, int ret);
static int parse_content_length(char *v,size_t vlen, unsigned long long *out);
static int is_ip_literal(char *host);
static int read_chunk(struct http_con *c, struct http_buf *in, struct http_buf *out);
static int is_blank_line(char *s, long l);
static void last_conding(char *v, size_t vlen, char **tok, size_t *tlen);

#ifndef HTTP_IO_TIMEOUT_MS
	#define HTTP_IO_TIMEOUT_MS 30000
#endif
#ifndef HTTP_MAX_HEADER_SIZE
	#define HTTP_MAX_HEADER_SIZE (64u * 1024u)
#endif
#ifndef HTTP_MAX_BODY_SIZE
	#define HTTP_MAX_BODY_SIZE (256ull * 1024 * 1024)
#endif
#define HTTP_MAX_CHUNK_LINE 4096u


enum {
	SSL_IO_ERROR = -1, 
	SSL_IO_EOF = 0,
	SSL_IO_RETRY = 1
};

enum http_framing {
	BODY_NONE,
	BODY_LENGTH,
	BODY_CHUNKED,
	BODY_UNTIL_CLOSE
};

/*------------------------------------------------------*/


#define LISTEN_BACKLOG 50
#define MAX_BUF_SIZE 2048

struct Connection_data cds[MAX_CON_DAT_ARR] = {0};

int init_SSL(char** domains, int active_domain, SSL_CTX *** ctxs,char *certificates_path){
	long opts;
	/*certificates_path is initialized to 0 in main.c
		certificates_path is already bounded to PATH_MAX
		so we are good*/
	int base_path_len = (int)strlen(certificates_path);
	char build_path[PATH_MAX] = {0};
	strncpy(build_path,certificates_path,base_path_len);

	unsigned char sid[EVP_MAX_MD_SIZE];
	*ctxs =(SSL_CTX**)calloc(active_domain,sizeof(**ctxs));
	if(!(*ctxs)) return -1;
	/*genrates the SSL contest per domain*/
	for(int i = 0; i < active_domain; i++){
		
		(*ctxs)[i] = SSL_CTX_new(TLS_server_method());
		if(!((*ctxs)[i])) {
			fprintf(stderr,"failed to create SSL context");
			goto failed;
		}


		if(!SSL_CTX_set_min_proto_version((*ctxs)[i],TLS1_2_VERSION)) {
			fprintf(stderr,"failed to set minimum TLS version\n");
			goto failed;
		}

		/*
		 * setting the option for the SSL context
		 *
		 * for documentation on what this option are please see
		 * openSSL documentaion at 
		 * https://docs.openssl.org/master/man7/ossl-guide-tls-server-block/
		 * or 
		 * https://github.com/openssl/openssl/blob/master/demos/guide/tls-server-block.c 
		 **/

		opts = SSL_OP_NO_RENEGOTIATION;
		opts |= SSL_OP_CIPHER_SERVER_PREFERENCE;

		/*apply the selction options */
		SSL_CTX_set_options((*ctxs)[i], opts);

		
		int d_len = strlen(domains[i]);	
		if(base_path_len + d_len > PATH_MAX)goto failed;
	
		strncpy(&build_path[base_path_len],domains[i],d_len);
	
		int custom_path_len =  base_path_len +  d_len;
		if(custom_path_len + 1 >= PATH_MAX) goto failed;

		build_path[custom_path_len++] = '/';
	
		int chain_len = (int)strlen("fullchain.pem");	
		if(custom_path_len + chain_len >= PATH_MAX) goto failed;

		strncpy(&build_path[custom_path_len],"fullchain.pem",chain_len);
		
		if(SSL_CTX_use_certificate_chain_file((*ctxs)[i],build_path) <= 0 ) {
			   fprintf(stderr,
            "(%s): cannot load certificate chain '%s'\n",
            prog, build_path);
			goto failed;
		}

		int privat_len = (int)strlen("privkey.pem");	
		if(custom_path_len + privat_len >= PATH_MAX) goto failed;
		strncpy(&build_path[custom_path_len],"privkey.pem",privat_len);
		custom_path_len += privat_len;
		build_path[custom_path_len] = '\0';

		if(SSL_CTX_use_PrivateKey_file((*ctxs)[i], build_path,SSL_FILETYPE_PEM) <= 0) {
			fprintf(stderr,"error use privatekey ");
			goto failed;
		}
		/*zerod out the portion that we reuse next iteration*/
		memset(&build_path[base_path_len],0,PATH_MAX - base_path_len);

		if (SSL_CTX_check_private_key((*ctxs)[i]) != 1) {
			fprintf(stderr, "Certificate/private key mismatch\n");
			goto failed;
		}
		/*create an unique session id */
		unsigned int sid_len = 0;
		if (EVP_Digest(domains[i],d_len,sid,&sid_len,EVP_sha256(),NULL) != 1) goto failed;
		if (SSL_CTX_set_session_id_context((*ctxs)[i],(void*)sid,sid_len) != 1) goto failed;
	
		SSL_CTX_set_session_cache_mode((*ctxs)[i],SSL_SESS_CACHE_SERVER);
		SSL_CTX_sess_set_cache_size((*ctxs)[i], 1024);
		SSL_CTX_set_timeout((*ctxs)[i],3600);
		SSL_CTX_set_verify((*ctxs)[i],SSL_VERIFY_NONE, NULL);

		if (SSL_CTX_set_cipher_list((*ctxs)[i],"ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!RC4:!3DES") != 1) goto failed;

		if (SSL_CTX_set_ciphersuites((*ctxs)[i],"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256") != 1) goto failed;

		memset(sid,0,EVP_MAX_MD_SIZE);
	}
	return 0;

failed:
	free_SSL_ctxs(ctxs,active_domain);
	return -1;
}

void free_SSL_ctxs(SSL_CTX ***ctxs, int active_domain)
{
	for(int i = 0; i < active_domain; ++i){
		SSL_CTX_free((*ctxs)[i]);
		(*ctxs)[i] = NULL;
	}
	free(*ctxs);
	*ctxs = NULL;
}

int listen_port_80(uint16_t *port)
{

	int try = 10;/* number of tryes in case of error*/
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(*port); 
	addr.sin_addr.s_addr = INADDR_ANY;
	errno = 0;
	int sock_fd = socket(AF_INET,SOCK_STREAM | SOCK_NONBLOCK,0);
	if(sock_fd == -1) return -1;
		
    int opt = 1;
    if ( setsockopt(sock_fd,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt)) == -1){
        close(sock_fd);
        return -1;
    }

sock_setup:

       	if(bind(sock_fd, (struct sockaddr *)&addr,sizeof(addr)) == -1){
            close(sock_fd);
            if(*port != 8080)
                *port = 8080;
            else
                (*port)++;

            while(errno == EACCES){
                if(try == 0) break;
                errno = 0;
                addr.sin_port = htons(*port); 
                sock_fd = socket(AF_INET,SOCK_STREAM | SOCK_NONBLOCK,0);
                try--;
            }

            if(errno == 0) goto sock_setup;
            return -1;
        }

        if(listen(sock_fd,LISTEN_BACKLOG) == -1){
            close(sock_fd);
            return -1;
        }

	return sock_fd;
}

static int unix_address(struct sockaddr_un *addr, int type)
{
    if(type > 2 || type < 0) return -1;
    if(sock_arr[type][0] == '\0'){
        /*create the socket*/
        uint16_t r;
        if(getrandom(&r,sizeof(uint16_t),0) == -1) return -1;
    
        switch(type){
        default: return -1;
        case INT_PROC_SOCK_SSL:
            if(snprintf(sock_arr[type],20,"/tmp/%uSSL.sock",r) == -1) return -1;
            break;
        case INT_PROC_SOCK_PORT_EIGTHY_CERT_REN:
            if(snprintf(sock_arr[type],20,"/tmp/%uHTTP.sock",r) == -1) return -1;
            break;
#ifdef OWN_DB
        case INT_PROC_SOCK_DB:
            if(snprintf(sock_arr[type],20,"/tmp/%uDB.sock",r) == -1) return -1;
            break;
#endif
        }
    }
    
    if(strlen(sock_arr[type]) >= sizeof(addr->sun_path)) {
		errno = ENAMETOOLONG; 
		return -1; 
	}

    addr->sun_family = AF_UNIX;
    memcpy(addr->sun_path, sock_arr[type], strlen(sock_arr[type]) + 1);
    return 0;
}

static int close_failed_socket(int fd)
{
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}

int connect_UNIX_socket(int opt,int type)
{
    
    struct sockaddr_un addr = {0};
    if(unix_address(&addr, type)) return -1;

    int flags = SOCK_SEQPACKET | SOCK_CLOEXEC;

    if (opt == SOCK_NONBLOCK) 
		flags |= SOCK_NONBLOCK;

    int fd = socket(AF_UNIX, flags, 0);
    if(fd < 0) return -1;
    if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0){
        if(opt == SOCK_NONBLOCK && errno == EINPROGRESS) return fd;
        return close_failed_socket(fd);
    }
    return fd;
}

int listen_UNIX_socket(int opt, int type)
{
    struct sockaddr_un addr = {0};
    if(unix_address(&addr, type)) return -1;

    struct stat st;
    if(lstat(sock_arr[type], &st) == 0){
        /* Never remove an unrelated regular file or follow a symlink. */
        if(!S_ISSOCK(st.st_mode)){ errno = EEXIST; return -1; }
        if(unlink(sock_arr[type]) == -1) return -1;
    } else if(errno != ENOENT){
        return -1;
    }

    int flags = SOCK_SEQPACKET | SOCK_CLOEXEC;
    if(opt == SOCK_NONBLOCK) flags |= SOCK_NONBLOCK;

    int fd = socket(AF_UNIX, flags, 0);
    if(fd < 0) return -1;

    if(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return close_failed_socket(fd);
    if(listen(fd, 20) < 0){
        int error = errno;
        unlink(sock_arr[type]);
        errno = error;
        return close_failed_socket(fd);
    }
    return fd;
}

int unix_pair(int pair[2])
{
    int flags = SOCK_NONBLOCK | SOCK_SEQPACKET | SOCK_CLOEXEC;
    if (socketpair(AF_UNIX,flags,0,pair) == -1) return -1;
    return 0;
}

int connect_to_socket(char *ip_add, int port)
{
	struct sockaddr_in addr = {0};

	addr.sin_family = AF_INET;
	addr.sin_port = htons(port); 
	addr.sin_addr.s_addr = inet_addr(ip_add);
	errno = 0;

	int sock_fd = socket(AF_INET,SOCK_STREAM | SOCK_NONBLOCK,0);
	if(sock_fd == -1) return -1;

	
	int result = 0;
con_to_sock:
	result = connect(sock_fd,(const struct sockaddr*) &addr,sizeof(addr));
	if(result == -1 && errno == EINPROGRESS)goto con_to_sock;
	
	if(result == -1){
		fprintf(stderr,"failed to connect to port '%d', %s\n",port,strerror(errno));
		return -1;
	}
	return sock_fd;
}

static char *convert_query_format_domain_to_string(uint8_t* formatted_domain)
{
	char *p = (char*)formatted_domain;	
	char *dom = malloc(255);
	if(!dom)
		return NULL;
	memset(dom,0,255);

	char *start = &dom[0];
	for(;*p;p++){
		if(p == (char*)&formatted_domain[0]){
			continue;
		}else if((int)*p < 0x41){
			*dom++ = '.';
			continue;
		}
		*dom++ = *p;
	}
	return start;
}
static void format_domain_for_query(char *domain, uint8_t *formatted_domain)
{
	size_t s = strlen(domain);
	char cpy[s+1];
	memset(cpy,0,s+1);
	strncpy(cpy,domain,s+1);

	uint8_t buf[255] = {0};
	
	int i = 0, j = 1, x = 0;
	for(char *p = &cpy[0]; *p;p++,i++){
		if(*p == '.'){
			buf[x] = (uint8_t)i;
			x = j;
			j++;
			i = -1;
			continue;
		}
		buf[j] = (uint8_t)*p;
		j++;
	}
	buf[x] = (uint8_t)i;
	memcpy(formatted_domain,buf,255);
}
uint16_t convert_string_to_type(char *type){

	if(strlen(type) == 1 && (strncmp(type,"A",1) == 0))
		return (uint16_t)A;
	if(strlen(type) == 2 && (strncmp(type,"NS",2) == 0))
		return (uint16_t)NS;
	if(strlen(type) == 5 && (strncmp(type,"CNAME",5) == 0))
		return (uint16_t)CNAME;
	if(strlen(type) == 3 && (strncmp(type,"SOA",3) == 0))
		return (uint16_t)CNAME;
	if(strlen(type) == 2 && (strncmp(type,"MB",2) == 0))
		return (uint16_t)MB;
	if(strlen(type) == 2 && (strncmp(type,"MG",2) == 0))
		return (uint16_t)MG;
	if(strlen(type) == 2 && (strncmp(type,"MR",2) == 0))
		return (uint16_t)MR;
	if(strlen(type) == 2 && (strncmp(type,"MX",2) == 0))
		return (uint16_t)MX;
	if(strlen(type) == 3 && (strncmp(type,"TXT",3) == 0))
		return (uint16_t)TXT;
	if(strlen(type) == 5 && (strncmp(type,"HINFO",5) == 0))
		return (uint16_t)HINFO;
	if(strlen(type) == 5 && (strncmp(type,"MINFO",5) == 0))
		return (uint16_t)MINFO;

	return 0;
}
int DNS_query(char *domain, uint16_t type)
{

	/*PREPARE THE DNS query*/

	struct DNS_header header = {0};
	if(getrandom(&header.id,sizeof(uint16_t),0) == -1)
		return -1;

	header.id = htons(header.id);
	SET_RD(header.fields);
	SET_Z(header.fields);
	header.fields = htons(header.fields);
	header.qdcount = htons((uint16_t)1);

	struct DNS_question question= {0};
	format_domain_for_query(domain,question.qname);
	question.qtype = htons(type);
	question.qclass = htons((uint16_t)1); /*CLASS IN*/

	uint8_t b[512] = {0};
	int qname_sz =(int) strlen((char*)question.qname);
	
	memcpy(b,&header,sizeof(header));
	memcpy(&b[sizeof(header)],question.qname,qname_sz+1);/*+1 is to respect the format of QNAME*/
	memcpy(&b[sizeof(header)+qname_sz+1],&question.qtype,sizeof(uint16_t));
	memcpy(&b[sizeof(header)+qname_sz+1+sizeof(uint16_t)],&question.qclass,sizeof(uint16_t));

	/*create UDP socket*/
	int udp_sock = socket(AF_INET,SOCK_DGRAM,0);
	if(udp_sock == -1)
		return -1;

	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(53); /*port number as per RFC 1035*/ 
	addr.sin_addr.s_addr = inet_addr(DNS_SERVER) ;
	uint16_t size_of_query =(uint16_t) (sizeof(header)+qname_sz+1+(2*sizeof(uint16_t)));

	if(sendto(udp_sock,b,size_of_query,0,(struct sockaddr*)&addr,(socklen_t)sizeof(addr)) == -1){
		close(udp_sock);
		return -1;
	}
	
	uint8_t raw_response[512] = {0};
	int addr_size = (int)sizeof(addr);
	if(recvfrom(udp_sock,raw_response,512,0,(struct sockaddr*)&addr,(socklen_t*)&addr_size) == -1){
		close(udp_sock);
		return -1;
	}

	/*parse the response*/
	int bread = 0;
	struct DNS_record res_r = {0};
	struct DNS_question res_q = {0};
	struct DNS_header res_h = *(struct DNS_header*)raw_response;
	if(res_h.id != header.id)
		return -1;

	res_h.fields = ntohs(res_h.fields);
	uint8_t * big_raw_response = NULL;
	if(GET_TC(res_h.fields) == (uint8_t)1){
		printf("data is truncated\n");
		close(udp_sock);
		udp_sock = -1;
		
		/*create TCP socket*/
		int tcp_sock = socket(AF_INET,SOCK_STREAM,0);
		if(tcp_sock == -1)
			return -1;
	
		if(connect(tcp_sock,(struct sockaddr*)&addr,(socklen_t)sizeof(addr)) == -1)
			return -1;

		uint8_t b_for_tcp[size_of_query+2];
		memset(b_for_tcp,0,size_of_query+2);
		uint16_t c = htons(size_of_query);
		memcpy(b_for_tcp,&c,sizeof(uint16_t));
		memcpy(&b_for_tcp[sizeof(uint16_t)],b,size_of_query);
		 
		big_raw_response = malloc(1024*4);
		if(!big_raw_response)
			return -1;
		ssize_t br = 0, bw = 0;
		if((bw = write(tcp_sock,b_for_tcp,size_of_query+2))== -1)
			return -1;
		if((br = read(tcp_sock,big_raw_response,1024*4)) == -1)
			return -1;
		uint16_t  size = ntohs(*(uint16_t*)big_raw_response);
	

		close(tcp_sock);
		memset(&res_h,0,sizeof(struct DNS_header));
		res_h = *(struct DNS_header*)&big_raw_response[2];
		if(res_h.id != header.id){
			free(big_raw_response);
			return -1;
		}	

		bread += sizeof(uint16_t);
		if(GET_TC(res_h.fields) == (uint8_t)1){
			printf("data is truncated even with TCP\n");
			free(big_raw_response);
			return -1;
		}
	}

	if(res_h.ancount == 0){
		printf("no record in the answer\n");
		if(big_raw_response)
			free(big_raw_response);
		else
			close(udp_sock);
		return -1;
	}

	if((uint16_t)GET_QR(res_h.fields) != QR){
		if(big_raw_response)
			free(big_raw_response);
		else
			close(udp_sock);
		return -1;
	}

	printf("QR -> response.\n");
	printf("OPCODE -> %s - %s.\n",((uint8_t)GET_OPCODE(res_h.fields)) == 0 ? "QUERY" : "ERROR!",
				(uint8_t)GET_RCODE(res_h.fields) == (uint8_t)NO_ERROR ? "NOERROR":"ERROR!");

	bread += (int)sizeof(struct DNS_header);
	memcpy(res_q.qname,
			!big_raw_response ? &raw_response[bread] : &big_raw_response[bread],qname_sz+1);
	bread += qname_sz +1;
	
	res_q.qtype = *(uint16_t*) (!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]);
	bread += (int)sizeof(uint16_t);
	


	res_q.qclass = *(uint16_t*) (!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]);
	bread += (int)sizeof(uint16_t);
	
	
	/*RESOURCE RECORD*/
	uint16_t offset = 0;
	uint16_t p = ntohs(*(uint16_t*) (!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]));
	
	if(IS_A_POINTER(p)){
		/*get the offset of the domain in the message*/
		offset = p & 0x0FFF; 
		bread += sizeof(uint16_t);	
		uint8_t name[qname_sz+1];
		memset(name,0,qname_sz+1);

		memcpy(name,!big_raw_response ? &raw_response[offset] : &big_raw_response[bread],qname_sz+1);
		char *dom_converted = convert_query_format_domain_to_string(name);
		if(!dom_converted){
			if(big_raw_response)
				free(big_raw_response);
			else
				close(udp_sock);
			return -1;
		}

		printf("domain -> %s\n",dom_converted);
		free(dom_converted);
	}

	res_r.type = *(uint16_t*)(!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]);
	bread += sizeof(uint16_t);	
	res_r.class = *(uint16_t*)(!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]);
	bread += sizeof(uint16_t);	

	if(res_r.type != question.qtype || res_r.class != question.qclass){
		if(big_raw_response)
			free(big_raw_response);
		else
			close(udp_sock);
		return -1;
	}

	res_r.ttl = *(uint32_t*) (!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]);
	bread += sizeof(uint32_t);	
	res_r.rdlength = ntohs(*(uint16_t*)(!big_raw_response ? &raw_response[bread] : &big_raw_response[bread]));
	bread += sizeof(uint16_t);
	
	uint32_t ip_address = *(uint32_t*) (!big_raw_response ? &raw_response[bread] :&big_raw_response[bread]);

	// 32 bit integer 
	// 0000 0000 0000 0000 0000 0000 0000 0000 
	// i did not swap from big endian to little endian that is why
	// the printf statement is reversed
	uint8_t f = (uint8_t)((ip_address & 0xFF000000) >> 24);
	uint8_t s = (uint8_t)((ip_address & 0x00FF0000) >> 16);
	uint8_t t = (uint8_t)((ip_address & 0x0000FF00) >> 8);
	uint8_t fr = (uint8_t)(ip_address & 0x000000FF);
	printf("ip4 address -> %u.%u.%u.%u\n",fr,t,s,f);

	if(big_raw_response)
		free(big_raw_response);
	else
		close(udp_sock);
	return 0;
}

int write_cli_SSL(int cli_sock, struct Response *res, struct Connection_data *cd)
{
    int i;
    for(i = 0; i < MAX_CON_DAT_ARR; ++i) if(cd[i].fd == cli_sock) break;
    if(i == MAX_CON_DAT_ARR || !cd[i].ssl) return -1;
    struct Connection_data *c = &cd[i];
    if(!c->buf){
        if(!res) return -1;
        size_t h = strlen(res->header_str);
        if(res->body.size > SIZE_MAX - h) return -1;
        c->buf_size = h + res->body.size;
        c->buf_sent = 0;
        c->buf = malloc(c->buf_size ? c->buf_size : 1);
        if(!c->buf) return -1;
        memcpy(c->buf, res->header_str, h);
        memcpy(c->buf + h, res->body.d_cont ? res->body.d_cont : res->body.content, res->body.size);
    }
    while(c->buf_sent < c->buf_size){
        size_t n = 0;
        ERR_clear_error();
        int r = SSL_write_ex(c->ssl, c->buf + c->buf_sent, c->buf_size - c->buf_sent, &n);
        if(r == 1){ c->buf_sent += n; continue; }
        int err = SSL_get_error(c->ssl, r);
        if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE){
            c->retry_read = NULL;
            c->retry_handshake = NULL;
            c->retry_write = SSL_write_ex;
            if(modify_monitor_event(cli_sock, err == SSL_ERROR_WANT_WRITE ? EPOLLOUT : EPOLLIN) == -1) return -1;
            return SSL_WRITE_E;
        }
        c->retry_write = NULL;
        free(c->buf);
        c->buf = NULL;
        return -1;
    }
    c->retry_write = NULL;
    free(c->buf);
    c->buf = NULL;
    c->buf_size = c->buf_sent = 0;
    /* Send close_notify without spinning on a nonblocking peer. */
    SSL_shutdown(c->ssl);
    return 0;
}

int write_internal_sock(int socket, char *buf)
{
	errno = 0;
	int len = strlen(buf);
	ssize_t bwritten = 0;
	ssize_t s = 0;

write_to_sock:
	s = write(socket,&buf[bwritten],len - bwritten);
    if(errno == EAGAIN 
			|| errno == EWOULDBLOCK) {
        bwritten += s;
        if( bwritten < len) goto write_to_sock;
	} else if(s < 0){
        return -1;
    }
    return 0;
}
int write_cli_sock(int cli_sock, struct Response *res)
{
    size_t header_size = strlen(res->header_str);
    if(res->body.size > SIZE_MAX - header_size) return -1;
    size_t total = header_size + res->body.size;
    if(res->sent > total) return -1;
    while(res->sent < total){
        const char *p;
        size_t remaining;
        if(res->sent < header_size){
            p = res->header_str + res->sent;
            remaining = header_size - res->sent;
        } else {
            size_t offset = res->sent - header_size;
            p = (res->body.d_cont ? res->body.d_cont : res->body.content) + offset;
            remaining = res->body.size - offset;
        }
        ssize_t n = send(cli_sock, p, remaining, MSG_NOSIGNAL);
        if(n > 0){ res->sent += (size_t)n; continue; }
        if(n < 0 && errno == EINTR) continue;
        if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return EAGAIN;
        return -1;
    }
    return 0;
}


void clean_connecion_data(struct Connection_data *cd, int sock)
{
	if(sock != -1){
				
		int i;
		for(i = 0; i < MAX_CON_DAT_ARR; i++){
			if(cd[i].fd != sock) continue;

			cd[i].fd = -1;
			if(cd[i].ssl){
				SSL_free(cd[i].ssl);
				cd[i].ssl = NULL;
			}

			cd[i].retry_read = NULL;
			cd[i].retry_handshake = NULL;
			cd[i].retry_write = NULL;
			cd[i].close_notify = NULL;
			clear_response(&cd[i].res);
			if(cd[i].buf){
				free(cd[i].buf);
				cd[i].buf = NULL;
			}
			return;
		}

		return;
	}

	int i;
	for(i = 0; i < MAX_CON_DAT_ARR; i++){
		
		cd[i].fd = -1;
		if(cd[i].ssl){
			SSL_free(cd[i].ssl);
			cd[i].ssl = NULL;
		}

		cd[i].retry_read = NULL;
		cd[i].retry_handshake = NULL;
		cd[i].retry_write = NULL;
		cd[i].close_notify = NULL;
		clear_response(&cd[i].res);
		if(cd[i].buf){
			free(cd[i].buf);
			cd[i].buf = NULL;
		}
	}
}

int read_cli_sock_SSL(int cli_sock, struct Request *req, struct Connection_data *cd)
{
    int i;
    for(i = 0; i < MAX_CON_DAT_ARR; ++i) if(cd[i].fd == cli_sock) break;
    if(i == MAX_CON_DAT_ARR || !cd[i].ssl) return NO_CON_DATA;
    struct Connection_data *c = &cd[i];
    if(!SSL_is_init_finished(c->ssl)){
        ERR_clear_error();
        int r = SSL_accept(c->ssl);
        if(r != 1){
            int err = SSL_get_error(c->ssl, r);
            if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return -1;
            c->retry_handshake = SSL_accept;
            if(modify_monitor_event(cli_sock, err == SSL_ERROR_WANT_WRITE ? EPOLLOUT : EPOLLIN) == -1) return -1;
            return HANDSHAKE;
        }
        c->retry_handshake = NULL;
    }
    for(;;){
        int status = handle_request(req);
        if(status != BDY_MISS){ c->retry_read = NULL; return status; }
        size_t cap = req->d_req ? req->capacity : sizeof(req->req);
        if(req->size < 0 || (size_t)req->size > cap) return BAD_REQ;
        if((size_t)req->size == cap){
            if(cap >= MAX_REQUEST_SIZE) return BAD_REQ;
            if(set_up_request(cap, req)) return -1;
            cap = req->capacity;
        }
        char *raw = req->d_req ? req->d_req : req->req;
        size_t n = 0;
        ERR_clear_error();
        int r = SSL_read_ex(c->ssl, raw + req->size, cap - (size_t)req->size, &n);
        if(r == 1){ req->size += n; continue; }
        int err = SSL_get_error(c->ssl, r);
        if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return -1;
        c->retry_read = SSL_read_ex;
        if(modify_monitor_event(cli_sock, err == SSL_ERROR_WANT_WRITE ? EPOLLOUT : EPOLLIN) == -1) return -1;
        return SSL_READ_E;
    }
}

int read_cli_sock(int cli_sock, struct Request *req)
{
    for(;;){
        int status = handle_request(req);
        if(status != BDY_MISS) return status;
        size_t cap = req->d_req ? req->capacity : sizeof(req->req);
        if(req->size < 0 || (size_t)req->size > cap) return BAD_REQ;
        if((size_t)req->size == cap){
            if(cap >= MAX_REQUEST_SIZE) return BAD_REQ;
            if(set_up_request(cap, req)) return -1;
            cap = req->capacity;
        }
        char *raw = req->d_req ? req->d_req : req->req;
        ssize_t n = recv(cli_sock, raw + req->size, cap - (size_t)req->size, 0);
        if(n > 0){ req->size += n; continue; }
        if(n == 0) return BAD_REQ;
        if(errno == EINTR) continue;
        if(errno == EAGAIN || errno == EWOULDBLOCK) return EAGAIN;
        return -1;
    }
}

int wait_for_connections_SSL(int sock_fd,int *cli_sock)
{
	struct sockaddr cli_info;
	socklen_t len = sizeof(cli_info);
	errno = 0;

	if((*cli_sock = accept4(sock_fd,&cli_info,&len,SOCK_NONBLOCK)) == -1){
		if(errno == EAGAIN || errno == EWOULDBLOCK) {
			return errno;
		}
		return -1;
	}

	return 0;
}

int wait_for_connections(int sock_fd,int *cli_sock, struct Request *req,int mode)
{
	struct sockaddr cli_info;
	socklen_t len = sizeof(cli_info);
	errno = 0;

	if((*cli_sock = accept4(sock_fd,&cli_info,&len,SOCK_NONBLOCK)) == -1){
		if(errno == EAGAIN || errno == EWOULDBLOCK) {
			return errno;
		}
		return -1;
	}

	if( mode != MULTI_PROC){
		int e = 0;
		if(( e = read_cli_sock(*cli_sock,req)) == -1){
			fprintf(stderr,"(%s): cannot read data from socket",prog);
			return -1;
		}

		if( e == EAGAIN || e == EWOULDBLOCK || e == BAD_REQ) return e;

	}
	return 0;	
}

void stop_listening(int sock_fd)
{
	close(sock_fd);
}

void SSL_client_close(){
	SSL_CTX_free(ctx_client);
	SSL_free(ssl_client);
}

int SSL_client_config(){
	if(SSL_client_setup(&ctx_client) != 0){
		if(ctx_client)
			SSL_CTX_free(ctx_client);

		return -1;
	}
	if((ssl_client = SSL_new(ctx_client)) == NULL){
		SSL_CTX_free(ctx_client);
		return -1;
	}
	return 0;
}

static int verify_hello_SOCKS5(int fd,char *host)
{
	unsigned char hello[4] = {0};

	int i = 0;
	/*hello*/
	hello[i++] = 0x05;
	hello[i++] = 0x01;
	hello[i++] = 0x00;

	if (send_all(fd,hello,i,8000) == -1) return -1;

	memset(hello,0,4);

	if (recv_all(fd,hello,2,15000) == -1) return -1;

	if (hello[0] != 0x05){
		fprintf(stderr,"(%s): proxy '%s' does not support SOCK5\n",prog,host);
		return -1;
	}

	if (hello[1] != 0x00) {
		fprintf(stderr,"(%s): proxy '%s' does not support no-auth\n",prog,host);
		return -1;
	}
	return 0;
}

static int connect_SOCK5(int fd, unsigned char *host,unsigned short port,int delay,int done_hello)
{

	unsigned char hello[4] = {0};
	unsigned char connect[265] = {0};
	
	int i = 0;
	if (!done_hello){
		/*hello*/
		hello[i++] = 0x05;
		hello[i++] = 0x01;
		hello[i++] = 0x00;

		if (send_all(fd,hello,i,8000) == -1) return -1;

		memset(hello,0,4);

		if (recv_all(fd,hello,2,15000) == -1) return -1;

		if (hello[0] != 0x05){
			fprintf(stderr,"(%s): proxy '%s' does not support SOCK5\n",prog,host);
			return -1;
		}

		if (hello[1] != 0x00) {
			fprintf(stderr,"(%s): proxy '%s' does not support no-auth\n",prog,host);
			return -1;
		}

	}
	i = 0;
	/*connect*/
	connect[i++] = 0x05;
	connect[i++] = 0x01;
	connect[i++] = 0x00;

	if (inet_pton(AF_INET, host, &connect[i + 1]) == 1){
		connect[i++] = 0x01;
		i += 4;
	} else if (inet_pton(AF_INET6, host, &connect[i + 1]) == 1){
		connect[i++] = 0x04;
		i += 4;
	} else {
		size_t s = strlen((char*)host);
		if (s > 255) return -1;
		connect[i++] = 0x03;
		connect[i++] = (unsigned char) s; 
		memcpy(&connect[i],host,s);
		i += (int)s;
	}

	connect[i++] = port >> 8;
	connect[i++] = port & 0x00FF;

	if (send_all(fd,connect,i,8000) == -1) return -1;


	memset(connect,0,256);
	if (recv_all(fd,connect,4,15000) == -1) return -1;

	if (connect[1] != 0x00){
		fprintf(stderr,"(%s): SOCK5 CONNECT to '%s:%u' failed with code 0x%02x\n",prog,host,port,connect[1]);
		return (int) connect[1];
		return -1;
	}


	size_t addr_len = 0;
	switch(connect[3]){
		default : return -1;
		case 0x01: addr_len = 4; break;
		case 0x04: addr_len = 16; break;
		case 0x03: 
				   {
					   memset(connect,0,4);	
					   if(recv_all(fd,connect,1,15000) == -1) return -1;

					   addr_len = (size_t)connect[0];
					   break;
				   }
	}

	memset(connect,0,4);	

	/* 	this read is just to consume the bytes
		maybe in the future we can log this data
	 */
	if (recv_all(fd,connect,(int)(addr_len + 2),15000) == -1) return -1;
	return 0;	
}


static int connect_timeout(int fd, struct sockaddr *sa, socklen_t salen, int timeout_ms)
{
	errno = 0;
	int flags = fcntl(fd,F_GETFL);
	if (flags == -1 
			|| fcntl(fd,F_SETFL,flags | SOCK_NONBLOCK) == -1) return -1;

	if (connect(fd,sa,salen) == 0) return 0;
	if (errno != EINPROGRESS) return -1;

	struct pollfd monitoring = {fd,POLLOUT};
	int r = 0;
	do {
		r = poll(&monitoring,1,timeout_ms);
	} while(r == -1 && errno == EINTR);

	if (r == 0) {
		printf("<-- TIMED OUT\n");
		fflush(stdout);
		return -1;
	}
	if (r == -1) return -1;

	int soerr = 0;
	socklen_t len = sizeof(soerr);
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) == -1) return -1;
	if (soerr != 0) {
		printf("failed with %s\n", strerror(soerr));
		return -1;
	}
	return 0;
}


int connect_tcp(char *host, char *port, int opt)
{

	/*get addr info*/
	int rsl = 0;
	struct addrinfo hints = {0};
	struct addrinfo *result;

	hints.ai_family = AF_UNSPEC; /* allow IPv4 and IPv6*/
	hints.ai_socktype =  SOCK_STREAM;
	hints.ai_flags = 0;
	hints.ai_protocol = 0;

	if((rsl = getaddrinfo(host,port, &hints,&result)) != 0){
		fprintf(stderr, "(%s): getaddrinfo: %s\n",prog, gai_strerror(rsl));
		return -1;
	}

	int  sock_fd = -1;
	struct addrinfo *rp;
	for( rp = result; rp != NULL; rp = rp->ai_next){
		if((sock_fd = socket(	rp->ai_family, 
						rp->ai_socktype,
						rp->ai_protocol
						)) == -1) continue;

		if(opt == SOCK_NONBLOCK){
			if(connect_timeout(sock_fd,rp->ai_addr,rp->ai_addrlen,8000) != -1) break;
		} else {
			if(connect(sock_fd,rp->ai_addr,rp->ai_addrlen) != -1) break;
		}
		close(sock_fd);
	}

	if(!rp) {
		fprintf(stderr,"(%s): could not connect to '%s'.\n",prog,host);
		freeaddrinfo(result);
		return -1;
	}
	freeaddrinfo(result);

	if (opt == SOCK_NONBLOCK){
		if (fcntl(sock_fd, F_SETFL, SOCK_NONBLOCK) == -1){
			close(sock_fd);
			return -1;
		}
	}
	return sock_fd;	
}


static void last_conding(char *v, size_t vlen, char **tok, size_t *tlen)
{
	char *p = v, *end = v + vlen;
	while(p < end) {
		char *comma = memchr(p, ',', (size_t)(end - p));
		char *a = p, *b = comma ? comma : end;
		char *semi = memchr(a, ';', (size_t)(end - p));
		if (semi) b = semi;
		while (a < b && (*a == ' ' || *a == '\t')) a++;
		while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
		if (b > a) {
			*tok = a;
			*tlen = (size_t)(b - a);
		}
		p = comma ? comma + 1: end;
	}
}

static int hb_reserve(struct http_buf *b, size_t extra)
{
	if (extra > (SIZE_MAX - (b->len - 1))) return -1;
	
	size_t need = b->len + extra + 1;
	if (need <= b->cap) return 0;

	size_t ncap = b->cap ? b->cap : 4096;
	while (ncap < need) {
		if (ncap > SIZE_MAX / 2 ) {
			ncap = need;
			break;
		}
		ncap *= 2;
	}

	char *p = realloc(b->data,ncap);
	if (!p) return -1;
	
	if (!b->data)
		p[0] = '\0';

	b->data = p;
	b->cap = ncap;
	return 0;
}

static int hb_append(struct http_buf *b,const char *str,size_t n)
{
	if (hb_reserve(b, n) == -1) return -1;
	
	memcpy(b->data + b->len, str, n);
	b->len += n;
	b->data[b->len] = '\0';
	return 0;	
}

static void hb_consume(struct http_buf *b, size_t n)
{
	if (n >= b->len) {
		b->len = 0;
	} else {
		memmove(b->data,b->data + n, b->len -n);
		b->len -= n;
	}
	
	if (b->data)
		b->data[b->len] = '\0';
} 

static int is_blank_line(char *s, long l)
{
	return l == 1 || (l == 2 && s[0] == '\r');
}

static int read_chunk(struct http_con *c, struct http_buf *in, struct http_buf *out)
{
	for(;;) {
		long l = need_line(c, in, HTTP_MAX_CHUNK_LINE);
		if (l < 0) return -1;
		
		const char *p = in->data, *d = in->data + l;
		unsigned long long size = 0;
		
		while (p < e && isxdigit((unsigned char)*p)){
			unsigned int d = isdigit((unsigned char)*p) ? (unsigned char)(*p - '0')
								: (unsigned int )(tolower((unsigned char)*p) - 'a' + 10);
			if (size > (ULLONG_MAX -d) / 16) return -1;
			size = size * 16 +d;
			p++;
			digits++;
		}
		
		if (!digits) return -1;
		
		while (p < e && (*p == ' ' || *p == '\t')) p++;
		if (*p != ';' && *p != '\r' && *p != '\n') return -1;

		hb_consume(in,(size_t)l);
		if (size == 0) break;
		if (size > HTTP_MAX_BODY_SIZE - out->len) return -1; 
		
		unsigned long long remaining = size;
		while (remaining > 0) {
			if (in->len == 0 && conn_fill(c,in) <= 0) return -1;
			size_t take = in->len < remaining ? in->len : (size_t)remaining;

			if (hb_append(out, in->data, take) == -1) return -1;

			hb_consume(in, take);
			remaining -= take;
		}
		
		l = need_line(c, in,2);
		if (l < 0 || !is_blank_line(in->data,l)) return -1;
		hb_consume(in,(size_t)l);
	}

	size_t trailer_bytes = 0;
	for (;;) {
		long l = need_line(c, in, HTTP_MAX_HEADER_SIZE);
		if (l == -2) return 0;
		if (l == -1) return -1;
		
		int blank = is_blank_line(in->data,l);
		hb_consume(in, (size_t)l);
		if (blank) return 0;	
		
		trailer_bytes += (size_t)l;
		if (trailer_bytes > HTTP_MAX_HEADER_SIZE) return -1;
	}
}

static int conn_write_all(struct http_con *c, char *buf, size_t len)
{
	while (len > 0) {

		if (c->ssl) {
			size_t n = 0;
			ERR_clear_error();

			int ret = SSL_write_ex(c->ssl,len,&n);
			if (ret != 1) {
				switch (ssl_wait(c,ret)) {
					case SSL_IO_RETRY: continue;	
					case SSL_IO_EOF: c->eof = 1; break;
					default: return -1;
				}
			}

				buf += n;
				len -= n;
		}else {
			ssize_t n = send(c->fd, buf, len, MSG_NOSIGNAL);
			if (n < 0) {
				if (errno == EINTR) continue;
				if (errno == EAGAIN || errno == EWOULDBLOCK) {
					if (wait_for_sock(c->fd, POLLOUT) == -1) return -1;
					continue;
				}
				return -1;
			}
			buf += n;
			len -= (size_t)n;
		}
	}
	return 0;
}

static ssize_t conn_fill(struct http_con *c, struct http_buf *b)
{
	if (hb_reserve(b,MAX_BUF_SIZE) == -1) return -1;
	
	ssize_t n = conn_read(c, b->data + b->len, MAX_BUF_SIZE);
	if (n > 0) {
		b->len += (size_t)n;	
		b->data[b->len] = '\0';
	}

	return n;	
}

static long http_header_end(char *buf, size_t len, size_t form)
{
	for (size_t i = from; i + 1 < len; i++) {
		if (buf[i] != '\n') continue;
		if (buf[i + 1] == '\n') return (long)(i + 2);
		
		if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n')
			return (long)(i + 3);
	}
	return -1;
}
static ssize_t conn_read(struct http_con *c, char *buf, size_t len)
{
	if (c->eof) return 0;
	
	if (c->ssl){
		for (;;){
			size_t n = 0;
			ERR_clear_error();
			errno = 0;
			int ret = SSL_read_ex(c->ssl, buf, len, &n);
			if (ret == 1) return (ssize_t) n;
			
			switch (ssl_wait(c,ret)) {
			case SSL_IO_RETRY: continue;	
			case SSL_IO_EOF: c->eof = 1; break;
			default: return -1;
			}
		}
	}

	for (;;) {
		ssize_t n = recv(c->fd,buf,len,0);
		if (n > 0) return n;
		if (n == 0) {
			c->eof = 1;
			return 0;
		}
		if (errno == EINTR) continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			if (wait_for_sock(c->fd, POLLIN,HTTP_IO_TIMEOUT_MS) == -1) return -1;
			continue;
		}
		return -1;
	}
}

static int is_ip_literal(char *host)
{
	unsigned char tmp[sizeof(struct in6_addr)];
	return inet_pton(AF_INET, host, tmp) == -1 || inet_pton(AF_INET6, host, tmp) == 1;
}

static int http_parse_status(char *buf, size_t len,size_t from)
{
	if (len < 12 || strncmp(buf, "HTTP/", 5) != 0) return -1;
	
	char *sp = memchr(buf, ' ', len);
	if (!sp) return -1;

	size_t off = (size_t)(sp - buf);
	if (!isdigit((unsigned char)sp[1])
		|| !isdigit((unsigned char) sp[2])
		|| !isdigit((unsigned char) sp[3])) return -1;

	if (off + 4 < len 
		&& sp[4] != ' ' 
		&& sp[4] != '\r'
		&& sp[4] != '\n') return -1;
	
	return (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
}

static int http_next_header(char *hdr, size_t len, size_t *pos, char **name, size_t *nlen, char **val, size_t vlen)
{
	while (*pos < len) {
		char *line = hdr + *pos;

		char *nl = memchr(line, '\n', len - *pos);

		size_t llen = nl ? (size_t)(nl - line) : len - *pos;

		*pos += llen + (nl ? 1 : 0);
		if (llen && line[llen -1] == '\r') llen--;
		if (llen == 0) return 0;
		
		char *colon = memchr(line, ':',llen);
		if (!colon || colon == line) continue; /*malformed header*/
		
		char *v = colon + 1;
		char *e = line + llen;
		while (v < e && (*v == ' ' || *v == '\t')) v++;
		while (e > v && (e[-1] == ' ' || e[-1] == '\t')) e--;

		*name = line;
		*nlen = (size_t)(colon - line);
		*val = v;
		*vlen = (size_t)(e - v);
		return 1;
	}

	return 0;
}

static int name_is(char *name, size_t nlen, char *want)
{
	size_t wl = strlen(want);
	return nlen == wl && strncasecmp(name, want, wl) == 0;
} 
static int parse_content_length(char *v,size_t vlen, unsigned long long *out)
{

}
int perform_http_request_ex(char *URL, char *req, char **body,size_t *body_len, int options)
{
	int rc = -1;
	int sock_fd = -1;
	struct Url url = {0};
	struct http_buf  in = {0}, chunked = {0};
	struct http_buf  *resutl = &in;
	struct http_con c = {
			.fd = -1,
			.ssl = NULL,
			.eof = 0
	};

	if (body) *body = NULL;
	if (body_len) *body_len = 0;
	if (!URL || !req) return -1;
	
	if (parse_URL(URL,&url) == -1) return -1;

	int secure = strncasecmp(url.protocol,"https", 5) == 0;
	int is_head = strncmp(req,"HEAD ", 5) == 0;
	
	if (secure){
		if (!ctx_client && SSL_client_setup(&ctx_client) != 0) {
			if (ctx_client)
				SSL_CTX_free(ctx_client);
			goto out;
		}
		
		if (ssl_client && !SSL_clear(ssl_client)) {
			SSL_free(ssl_client);
			ssl_client = NULL;
		}
		
		if(!ssl_client && (ssl_client = SSL_new(ctx_client)) == NULL)
			goto out;
		c.ssl = ssl_client;
	}
	
	if (options == HIDE_IP){
		fprintf(stdout,"(%s): -h selected, building proxy chain may take few minutes..\n",prog);
		sock_fd = socket_chains(proxies,SOCK_NONBLOCK,&url);
	}else{
		sock_fd = connect_tcp(url.host,url.protocol,SOCK_NONBLOCK);
	}
	
	if (sock_fd == -1) {
		fprintf(stderr,"(%s): cannot connect to '%s'\n",prog,URL);
		goto out;
	}
	
	if (c.ssl) {
		if (!SSL_set_fd(c.ssl, sock_fd)) goto out;
		
		if (!is_ip_literal(url.host) 
			&& !SSL_set_tlsext_host_name(c.ssl, url.host)) goto out;
		
		if (!SSL_set1_host(c.ssl,url.host)) goto out;

		for (;;) {
			ERR_clear_error();
			int ret = SSL_connect(c.ssl);
			if (ret == 1) break;
			
			if (ssl_wait(&c,ret) == -1) {
				fprintf(stderr,"(%s): TLS handshake with '%s' failed.\n",prog,url.host);
				ERR_print_errors_fp(stderr);
				goto out;
			}
		}
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
		x509 *cert = SSL_get0_peer_certificate(c.ssl);
		int have_cert = cert != NULL;
#else
		x509 *cert = SSL_get_peer_certificate(c.ssl);
		int have_cert = cert != NULL;
		X509_free(cert);
#endif
		long vr = SSL_get_verify_result(c.ssl);			
		if (!have_cert || vr != X509_V_OK) {
			fprintf(stderr,
				"(%s): certificate verification for '%s' failed: %s.\n",
				prog,
				url.host,
				have_cert ? X509_verify_cert_error_string(vr): "no certificate");
				goto out;
		}
	}
	
	/*send request*/
	if (conn_write_all(&c, req,strlen(req)) == -1) {
		fprintf(stderr, "(%s): cannot send request to '%s'.\n",prog,url.host);
		goto out;
	}
	
	int status = -1;
	size_t hdr_len = 0;
	for (;;) {
		long end;
		size_t scan_from = 0;
		while((end = http_header_end(in.data, in.len, scan_from)) == -1) {
			if (in.len > HTTP_MAX_HEADER_SIZE) {
				fprintf(stderr,"(%s): response header too large.\n",prog);	
				goto out;
			}
		
			scan_from = in.len > 3 ? in.len - 3 : 0;
			ssize_t n = conn_fill(&c,&in);
			if (n <= 0) {
				fprintf(stderr,"(%s): %s before the response headers were complete.\n",prog,n == 0 ? "connection close": "read error");
				goto out;
			}
		}
		
		status = http_parse_status(in.data, (size_t)end);
		if (status < 0) {
			fprintf(stderr,"(%s): malformed response status line.\n");
			goto out;
		}
		
		if (status == 101) {
			fprintf(stderr,"(%s): protocol upgrade (101) not supported.\n",prog);
			goto out;
		}

		if (status >= 100 && status < 200) {
			hb_consume(&in, (size_t)end);
			continue;
		}

		hdr_len = (size_t) end;
		break;
	}
	
	enum http_framing framing = BODY_UNTIL_CLOSE;
	unsigned long long connect_length = 0;
	{ /*block for scoping */
	
		int has_te,te_chunked, has_cl,cl_bad;
		has_te = te_chunked = has_cl = cl_bad = 0;
		
		const char *nl = memchr(in.dat, '\n', hdr_len);
		size_t pos = nl ? (size_t)(nl - in.data) + 1 : hdr_len;
		const char *name, *val;
		size_t nlen, vlen;
		
		while(http_next_header(in.data,hdl_len, &pos, &name, &nlen, &val, &vlen)) {
			if (name_is(name, nlen, "Transfer-Encoding")) {
				const char *t = NULL;
				size_t tl = 0;
				last_coding(val, vlen,&t, &tl);
				if (t) {
					has_te = 1;	
					te_chunked = tl == 7 && strncasecmp(t,"chunked",7) == 0;
				}
			} else if (name_is(name, nlen, "Content-Length:")) {
				unsigned long long n;
				if (parse_content_length(val, vlen, &n) == -1
					|| (has_cl && n != content_length)) {
					cl_bad = 1;
				}
				content_length = n;
				has_cl = 1;
			}
		}

		if (is_head || status == 204 || status == 304) {
			framing = BODY_NONE;
		} else if (has_te) {
			framing = te_chunked ? BODY_CHUNKED : BODY_UNTIL_CLOSE;
		} else if (has_cl) {
			if (cl_bad){
				fprintf(stderr,"(%s): invalid Content-Length in response.\n",prog);
				goto out;
			}	
			if (content_length > HTTP_MAX_BODY_SIZE) {
				fprintf(stderr,"(%s): body is too large (%llu bytes).\n",prog,content_length);
				goto out;
			}
			framing = BODY_LENGTH;
		}
	} /*end of scoping block*/
	
	hb_consume(&in, hdr_len);
	switch (framing) {
	case BODY_NONE:
		in.len = 0;
		if (in.data) in.data[0] = '\0';
		break;
	case BODY_LENGTH:
		while (in.len < content_length) {
			ssize_t n = conn_fill(&c,&in);
			if (n <= 0) {
				fprintf(stderr,"(%s): response truncated (%zu of %llu bytes)\n",prog,in.len,content_length);
				goto out;
			}
		}
		in.len = (size_t) content_length;
		if (in.data) in.data[in.len] = '\0';
		break;
	case BODY_CHUNKED:
		if (read_chunked(&c, &in, &chunked) == -1) {
			fprintf(stderr,"(%s): malformed  or truncated chuncked response.\n");
			goto out;
		}
		result = &chuncked;
		break;
	case BODY_UNTIL_CLOSE:
		for (;;) {
			ssize_t n = conn_fill(&c, &in);
			if (n == 0) break;
			if (n < 0) {
				fprintf(stderr,"(%s): cannot read from '%s'.\n",prog,URL);
				goto out;
			}
			if (in.len > HTTP_MAX_BODY_SIZE) {
				fprintf(stderr,"(%s): response body too large\n",prog);	
				goto out;
			}
		}
		break;
	}
	
	if (body) {
		if (hb_reserve(result,0) == -1) goto out;
		*body = result->data;
		if (body_len) *body_len = result->len;
		result->data = NULL;
	} else if(result->len > 0) {
		fwrite(result->data,1,result->len,stdout);
		fflush(stdout);
	}

	rc = 0;

out:
	/*TODO*/
	if (c.ssl) {
		if (rc == 0 && !c.eof && SSL_is_init_finished(c.ssl)) SSL_shutdown(ssl_client);
		SSL_free(ssl_client);
		ssl_client = NULL;
	}

	if (sock_fd != -1) close(sock_fd);
	free(in.data);
	free(chuncked.data);
	return rc;
}

int perform_http_request(char *URL, char *req, char **body, int options)
{
	return perform_http_request_ex(URL,req,body,NULL,options);
}
#if 0 /*refactor started for perform http req*/
	/*process the url*/
	struct Url url = {0};
	if(parse_URL(URL,&url) == -1) return -1;	

	int secure = 0;
	if(!ssl_client){
		if(strncmp(url.protocol,"https",5) == 0)
			secure = 1;
	} else{
		secure = 1;
	}

	if(secure){
		if(!ssl_client){
			if(SSL_client_setup(&ctx_client) != 0){
				if(ctx_client)
					SSL_CTX_free(ctx_client);

				return -1;
			}
			if((ssl_client = SSL_new(ctx_client)) == NULL){
				SSL_CTX_free(ctx_client);
				return -1;
			}
		}else{
			SSL_clear(ssl_client);
		}
	}


	int sock_fd = -1;
	if (options == HIDE_IP){
		fprintf(stdout,"(%s): -h selected, building proxy chain may take few minutes..\n",prog);
		sock_fd = socket_chains(proxies,SOCK_NONBLOCK,&url);
	}else{
		if(secure)
			sock_fd = connect_tcp(url.host,url.protocol,SOCK_NONBLOCK);
		else
			sock_fd = connect_tcp(url.host,url.protocol,0);
	}

	if (sock_fd == -1) {
		return -1;
	} 

	if(ssl_client){
		if(!SSL_set_fd(ssl_client,sock_fd)){
			close(sock_fd);
			return -1;
		}

		if(!SSL_set_tlsext_host_name(ssl_client,url.host)){
			close(sock_fd);
			return -1;
		}

		if(!SSL_set1_host(ssl_client,url.host)){
			close(sock_fd);
			return -1;
		}

		int ret = 0;
		while((ret = SSL_connect(ssl_client)) != 1){
			int r = ssl_wait(ssl_client,ret); 
			if(r == 1)
				continue;
			else if( r == 0)
				break;

			close(sock_fd);
			return -1;
		}
	}

	size_t bread = 0;
	ssize_t b = 0;
	char buff[MAX_BUF_SIZE] = {0};
	char *pbuf = &buff[0];
	char *all_data_from_the_response = NULL;
	if(ssl_client){
		/*send the request*/
		size_t bwritten = 0;
		while(!SSL_write_ex(ssl_client,req,strlen(req),&bwritten)){
			if(ssl_wait(ssl_client,0) == 1)
				continue;

			close(sock_fd);
			return -1;
		}

		/*read the response*/
		size_t first_alloc = 0;
		long h_end = 0;
		int index = 0;
		int eof = 0;
		int tf = 0;
		int hf = 0;
		long ix = 0;
		size_t sz = 0;
		int cl = 0;
		size_t byte_to_read = MAX_BUF_SIZE-1;
		while((!eof && !SSL_read_ex(ssl_client,&pbuf[index],byte_to_read,&bread)) || (bread <= byte_to_read) || tf){

			if(!hf){
				if((ix = find_headers_end(pbuf,bread)) == -1){
					/*response header is not complete */
					index = bread;
					if((size_t)index >= byte_to_read){
						if(first_alloc){
							byte_to_read =  first_alloc - index - 1;
							assert(byte_to_read < sz);
							assert(byte_to_read > 0);
							assert((sz - strlen(pbuf)) > byte_to_read);
						}else{
							if(&buff[0] == pbuf){
								pbuf = calloc(MAX_BUF_SIZE*2,sizeof(char));
								if(!pbuf){
									/*TODO: handle*/
								}
								first_alloc += MAX_BUF_SIZE*2;
								memcpy(pbuf,buff,strlen(buff));
								index = strlen(pbuf);
								byte_to_read = first_alloc - index - 1;
								continue;
							}	
						}
					}else{
						byte_to_read -= index;
						//assert(byte_to_read < sz);
						assert(byte_to_read > 0);
						//assert((sz - strlen(pbuf)) > byte_to_read);
					}
					continue;
				}
				hf = 1;
			}

			/*HERE YOU HAVE ALL THE HEADER*/
			if(!tf){
				/*check for transfer encoding */
				if(pbuf[0] == '{'){
					if(strstr(pbuf,"\"message\":")){
						break;
					}
				}
				if(strstr(pbuf,"transfer-encoding") || strstr(pbuf,"Transfer-Encoding")){
					tf = 1;
					long result = read_hex_for_transfer_encoding(&pbuf[ix], &ix); 
					if(result == 0){
						sz = (size_t)result;
						break;
					}
					if (result == -1) {
						fprintf(stderr,"(%s): an error occured reading the response %s:%d\n",prog,__FILE__,__LINE__);	
						/*TODO clean up?*/
						return -1;
					}

					sz = (size_t)result;

					/*allocate memory for the chunk*/
					if(&buff[0] == pbuf){
						/*Discard the header -- keep the body --*/
						size_t len = strlen(&buff[ix]);
						if(sz < len){
							sz += len;	
						}

						pbuf = calloc(sz+1,sizeof(char));	
						if(!pbuf){
							close(sock_fd);
							return -1;
						}


						byte_to_read = sz - len;
						memcpy(pbuf,&buff[ix],len);
						assert(byte_to_read < sz);
						assert(byte_to_read > 0);
						first_alloc = sz;
						index = strlen(pbuf);
						continue;
					}else{
						/*Discard the header -- keep the body --*/
						/* 100 bytes of extra buffer*/
						char *new= calloc(sz += 100,sizeof(char));
						if(!new){
							close(sock_fd);
							return -1;
						}
						memcpy(new,&pbuf[ix],strlen(&pbuf[ix]));
						free(pbuf);
						pbuf = new;
						index = strlen(pbuf);
						byte_to_read = sz - strlen(&pbuf[ix]) - 1;
						assert(byte_to_read < sz);
						assert(byte_to_read > 0);
						first_alloc = sz;
						continue;
					}
				}

				if(bread == byte_to_read && !hf){
					if(pbuf == &buff[0]){
						index = strlen(buff);	
						pbuf = calloc(MAX_BUF_SIZE*2,sizeof(char));  
						if(!pbuf){
							close(sock_fd);
							return -1;
						}
						first_alloc = (MAX_BUF_SIZE * 2);
						memcpy(pbuf,buff,strlen(buff));
						byte_to_read = MAX_BUF_SIZE-1;
						sz = first_alloc;
						assert((sz - strlen(pbuf)) > byte_to_read);
						continue;
					}

					char *new = realloc(pbuf,first_alloc += MAX_BUF_SIZE);
					if(!new){
						close(sock_fd);
						return -1;
					}
					pbuf = new;
					index = strlen(pbuf);
					byte_to_read = first_alloc - index - 1;
					continue;
				}

				/*header is compleate*/
				char *cont_lt = NULL;
				if((cont_lt = strstr(pbuf,"Content-Length"))){
					cl = 1;
					cont_lt += strlen("Content-Length: ");
					char *end = strstr(cont_lt,"\r");
					assert(end != NULL);
					long lt = end - cont_lt;
					char num[lt+1];
					memset(num,0,lt+1);
					strncpy(num,cont_lt,lt);
					errno = 0;
					long n = strtol(num,NULL,10);
					if(errno == EINVAL){
						/*Handle this*/	
					}

					if((int)strlen(&pbuf[ix]) == n){
						break;
					}else if((int)strlen(&pbuf[ix]) < n){
						char *temp = calloc(n+1,sizeof(char));
						if(!temp){
							/*handle*/
						}

						memcpy(temp,&pbuf[ix],strlen(&pbuf[ix]));
						if(&buff[0] != pbuf){
							free(pbuf);
							pbuf = NULL;
						}

						pbuf = temp;
						first_alloc = n;
						index = strlen(pbuf);
						/* we already have part of the body */
						byte_to_read = n - index;
						continue;
					}

					/*TODO: is this necessery?*/

					if(&buff[0] != pbuf){
						free(pbuf);
						pbuf = NULL;
					}

					pbuf = calloc(n+1,sizeof(char));
					if(!pbuf){
						/*handle*/

					}
					first_alloc = n;
					index = 0;
					byte_to_read = n;
					continue;
				}
				if(cl){
					if(byte_to_read - bread > 0){
						index = strlen(pbuf);
						byte_to_read = byte_to_read - bread;
						continue;
					}
					cl = 0;
					break;
				}
			}else{
				//	debugf(pbuf);
				if(!strstr(pbuf,"\r\n0\r\n")){
					char *CRNL = strstr(pbuf,"\r\n");
					if(CRNL){
						/*make sure you have the all size data*/
						*CRNL = ' ';
						if(!strstr(CRNL,"\r\n")){
							*CRNL = '\r';
							index = strlen(pbuf);		
							byte_to_read = sz - index -1;
							assert(byte_to_read < sz);
							if(byte_to_read == 0){
								char *f = strstr(CRNL,"\r\n");
								*f = '\0';
								long sn = strtol(pbuf,NULL,16);
								char *new = realloc(pbuf,sz+sn);
								if(!new){
									close(sock_fd);
									return -1;
								}
								pbuf = new;
								sz += sn;
								index = strlen(pbuf);		
								byte_to_read = sz - index -1;
								assert(byte_to_read < sz);
								assert(byte_to_read > 0);
								assert((sz - strlen(pbuf)) > byte_to_read);
								continue;
							}

							if((size_t)index > sz){
								/*realloc*/
								printf("you are missing a realloc\n");
							}
							continue;
						}
						/*we have all the chunked size info*/
						*CRNL = '\r';
						CRNL += 2;
						long hinx =(int) (CRNL - pbuf);
						long sz_to_realloc = read_hex_for_transfer_encoding(CRNL,&hinx);		
						if(sz_to_realloc == 0)
							break;
						if(sz_to_realloc == -1){
							/*TODO clean up?*/
							return -1;	
						}

						char *new = realloc(pbuf,sz += sz_to_realloc);
						if(!new){
							close(sock_fd);
							break;
						}
						pbuf  = new;
						memset(&pbuf[strlen(pbuf)],0,sz- strlen(pbuf));
						index = strlen(pbuf); 
						byte_to_read = sz_to_realloc-1;
						assert(byte_to_read < sz);
						assert(byte_to_read > 0);
						assert((sz - strlen(pbuf)) > byte_to_read);
						clean_CRNL(pbuf);
						continue;
					}
					index = strlen(pbuf);//strlen is not a great choince		
					byte_to_read = sz - index -1;
					if(byte_to_read == 0 && first_alloc > 0){
						/*realloc*/
						char *new = realloc(pbuf,sz += MAX_BUF_SIZE);
						if(!new){
							close(sock_fd);
							break;
						}
						pbuf = new;
						memset(&pbuf[strlen(pbuf)],0,sz - strlen(pbuf));
						byte_to_read = sz - strlen(pbuf) - 1;		
						assert(byte_to_read < sz);
						assert(byte_to_read > 0);
						assert((sz - strlen(pbuf)) > byte_to_read);
					}
					continue;
				}
				/*here you have all the body*/
				tf = 0;
				long l = 0;
				if(&buff[0] == pbuf){
					h_end = find_headers_end(buff, strlen(buff));
					long res = read_hex_for_transfer_encoding(&buff[h_end],&h_end);
					if (res == -1) {
						/*TODO clean up?*/
						return -1;
					}
					l = strlen(&buff[h_end]) + strlen(pbuf) +1;

				}else{
					l =  strlen(pbuf) + 1;
				}

				if(!body){
					/*l already count for +1 */
					all_data_from_the_response = calloc(l,sizeof(char));
					if(!all_data_from_the_response){
						close(sock_fd);
						return -1;
					}
				}else{
					*body = calloc(l,sizeof(char));
					if(!body){
						close(sock_fd);
						return -1;
					}
				}

				clean_CRNL(pbuf);
				/*clear the response properly*/
				clean_garbage(pbuf);
				if(&buff[0] == pbuf){
					size_t first_fragment = strlen(&buff[h_end]);
					strncpy( body ? *body : all_data_from_the_response,&buff[h_end],first_fragment);
					strncpy(body ? &(*body)[first_fragment] : &all_data_from_the_response[first_fragment],pbuf,strlen(pbuf));
					free(pbuf);
					clean_CRNL(body ? *body : all_data_from_the_response);
				}else{
					strncpy( body ? *body : all_data_from_the_response,pbuf,strlen(pbuf));
					free(pbuf);
					pbuf = NULL;
				}
				break;
			}


			int r = 0;
			if((r = ssl_wait(ssl_client,0)) == 1){
				continue;
			}else if(r == 0 || r == 2){
				eof = 1;
				break;
			}
		}

		if(all_data_from_the_response){
			fwrite(all_data_from_the_response,1,strlen(all_data_from_the_response),stdout);
			free(all_data_from_the_response);
		}else if(body){
			if(*body == NULL){
				size_t s = strlen(pbuf);
				*body = calloc(s+1,sizeof(char));	
				if(!(*body)){
					close(sock_fd);
					return -1;
				}
				int inx = find_headers_end(pbuf,s);
				if(inx == -1){
					strncpy(*body,pbuf,s+1);
					if(pbuf != &buff[0])
						free(pbuf);
				}else{
					size_t sz = strlen(&pbuf[inx]);
					strncpy(*body,&pbuf[inx],sz+1);
					if(pbuf != &buff[0])
						free(pbuf);
				}
			}
		}else{
			if(&buff[0] == pbuf){
				fwrite(buff,1,strlen(buff),stdout);
			}else{
				fwrite(pbuf,1,strlen(pbuf),stdout);
				free(pbuf);
			}
		}

		int ret = 0;
		while((ret = SSL_shutdown(ssl_client)) != 1){
			if(ret < 0 && ssl_wait(ssl_client,ret) == 1)
				continue;

			close(sock_fd);
			return -1;
		}

	}else{
		if(write(sock_fd,req,strlen(req)) == -1){
			fprintf(stderr,"(%s): cannot send request to '%s'.\n",prog,URL);
			close(sock_fd);
			return -1;
		}
		if((b = read(sock_fd,buff,MAX_BUF_SIZE-1)) == -1){
			fprintf(stderr,"(%s): cannot read from '%s'.\n",prog,URL);
			close(sock_fd);
			return -1;
		}
	
	}

	close(sock_fd);
	
	int index = -1;
	if (secure && bread < MAX_BUF_SIZE)
		index = find_headers_end(buff,bread);
	else if (b < MAX_BUF_SIZE)
		index = find_headers_end(buff,b);

	if(index >= 0 && body && !(*body)){
		size_t s = strlen(&buff[index]);
		*body = calloc(s+1,sizeof(char));		
		if(!(*body)){

		}
		// the plus one is to avoid a pointless warning
		strncpy(*body,&buff[index],s+1);
	}else if (index >= 0 && buff[0] != '\0') {
		fprintf(stdout,"\n%s\n",buff);
	}else{
		fprintf(stderr,"no response where found\n");
	}
	return 0;
}
#endif
int parse_URL(char *URL, struct Url *url)
{
	if(!URL) return -1;

	char *d = strstr(URL,"//");
	if(!d) return -1;

	strncpy(url->protocol,URL,d - URL -1);
	d += 2;
	int start_host = d - URL;
	char *d_s = strstr(d,"/"); 
	if(!d_s){
		/*in the url we have only the host*/
		strncpy(url->host,&URL[start_host],strlen(&URL[start_host]));
		url->resource[0] = '/';
		return 0;
	}	

	int end_host = d_s - URL;
	strncpy(url->host,&URL[start_host],end_host - start_host);
	strncpy(url->resource,d_s,strlen(&URL[end_host]));
	return 0;
}

static int SSL_client_setup(SSL_CTX **ctx)
{
	*ctx = SSL_CTX_new(TLS_client_method());
	if(!(*ctx))
		return -1;

	SSL_CTX_set_verify(*ctx,SSL_VERIFY_PEER,NULL);

	if(!SSL_CTX_set_default_verify_paths(*ctx))
		return -1;

	if(!SSL_CTX_set_min_proto_version(*ctx,TLS1_2_VERSION))
		return -1;
	return 0;
}


static int ssl_wait(struct http_con *c, int ret)
{
	int saved_err = errno;
	int err = SSL_get_error(c->ssl,ret);
	ERR_print_errors_fp(stderr);
	switch(err){
		default: return -1;
		case SSL_ERROR_WANT_READ: 
			return wait_for_sock(c->fd,POLLIN,HTTP_IO_TIMEOUT_MS) == 0 ?
				SSL_IO_RETRY : SSL_IO_ERROR;
		case SSL_ERROR_WANT_WRITE:
			return wait_for_sock(c->fd,POLLOUT,HTTP_IO_TIMEOUT_MS) == 0 ?
				SSL_IO_RETRY : SSL_IO_ERROR;
		case SSL_ERROR_ZERO_RETURN:return SSL_IO_EOF; 
		case SSL_ERROR_SYSCALL:
			if (saved_err == 0 && ERR_peek_error() == 0) return SSL_IO_EOF;
			break;
		case SSL_ERROR_SSL:
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING 
		if ( ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
			ERR_clear_error();
			return SSL_IO_EOF;
		}
#endif
		break;
	}
	if (saved_err)
		fprintf(stderr,"(%s): TLS I/O error: %s\n",prog,strerror(saved_err));
	ERR_print_errors_fp(stderr);
	return SSL_IO_ERROR;
}

static long read_hex_for_transfer_encoding(char *hex, long *h_end)
{
	char *t = strstr(hex,"\r\n");
	if (!t) return -1;

	int t_pos = (int)(t - hex);
	*t = '\0';
	t--;
	while(*t != '\0' && *t != '\r' && *t != '\n'){ 
		t--; 
	}

	errno = 0;
	*h_end += strlen(++t) + 2;        
	long n = strtol(t,NULL,16);
	if (errno == EINVAL
		|| errno == ERANGE) return -1;

	if (n < 0) return -1;
	hex[t_pos] = '\r';
	return  n;
}

static void clean_CRNL(char *str)
{
	char *n = NULL;
	int c = 0;
	while((n = strstr(str,"\r\n"))){
		if(c == 2) return;
		*n = ' ';
		n++;
		*n = ' ';	
		c++;
	}
}
static void clean_garbage(char *str)
{
	char *space = NULL;
	while(( space = strstr(str, "  "))){
		int start = space - str;
		space += 2;
		while(*space != ' ') space++;


		int end = ++space - str;
		if((end - start) > 8)
			return;

		size_t s = strlen(&str[end+1]);
		char cpy[s+1];
		memset(cpy,0,s+1);
		strncpy(cpy,&str[end+1],s);
		strncpy(&str[start],cpy,s);
		str[start + s]= '\0';
		int trailing = strlen(&str[start+s+1]);
		if(trailing > 0)
			memset(&str[start + s],0,trailing);
	}
}

int req_builder(int method, char *urlstr, char *format_str, char *req, int length,int mode)
{ 
	struct Url url = {0};
	if(parse_URL(urlstr,&url) == -1)
		return -1;

	if(mode != USER_FIELDS){
		switch(method){
			case GET:
				if(snprintf(req,1024,format_str,"GET", 
							url.resource, 
							"HTTP/1.1",
							url.host,
							"wser") == -1){
					fprintf(stderr,"(%s): cannot form GET request.",prog);
					return -1;
				}
				break;
			case POST:
				if(snprintf(req,1024,format_str,"POST", 
							url.resource, "HTTP/1.1",
							url.host,
							"wser",
							length) == -1){

					fprintf(stderr,"(%s): cannot form GET request.",prog);
					return -1;
				}
				break;
			default:
		}

	} else{
		/*build custom request*/
		char cpy[1024] = {0};
		switch(method){
			case GET:
				if(snprintf(cpy,1024,CUSTOM_STR_REQUEST,"GET",
							url.resource,
							"HTTP/1.1") == -1){
					fprintf(stderr,"(%s): cannot form GET request.",prog);
					return -1;
				}
				int l = strlen(cpy);
				if(snprintf(&cpy[l],1024-l,"%s",req) == -1){
					fprintf(stderr,"(%s): cannot form GET request.",prog);
					return -1;
				}

				memset(req,0,1024);
				memcpy(req,cpy,strlen(cpy));
				break;
			default:
		}
	}
	return 0;
}


static void debugf(char *fmt)
{
	char *start = fmt;
	for(;*fmt;fmt++){
		if(*fmt =='\r'){
			printf("\\r");
			continue;
		}
		if(*fmt == '\n'){
			printf("\\n");
			continue;
		}

		printf("%c",*fmt);
	}
	fmt = start;
	printf("\n====================\n");
}

static int send_all(int fd,unsigned char *buf, int len,int delay)
{
	ssize_t writable = (ssize_t) len;
	ssize_t i = 0;
	errno = 0;
	while( writable > 0){
		ssize_t r = write(fd,&buf[i],(size_t)writable);
		if (r <= 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
			if (wait_for_sock(fd,POLLOUT,delay) < 0) return -1;
		} else if (r <= 0 && errno == EINTR){
			continue;
		}else if (r > 0) {
			i += r;
			writable -= r;
		} else {
			return -1;
		}
	}
	return 0;
}

static int recv_all(int fd, unsigned char *buf, int len, int delay)
{
	errno = 0;
	ssize_t readable = (ssize_t) len;
	ssize_t i = 0;
	while ( readable > 0){
		ssize_t r = read(fd,&buf[i],(size_t)readable);
		if (r <= 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
			if (wait_for_sock(fd,POLLIN,delay) < 0) return -1;
		} else if (r <= 0 && errno == EINTR){
			continue;
		}else if (r == 0) {
			return -1;
		}else if (r > 0) {
			i += r;
			readable -= r;
		} else {
			return -1;
		}
	}

	return 0;	
}

/*it does not support ipv6 for now*/
static int split_host_port(char* hostp, struct host *h)
{
	size_t s = strlen(hostp);
	char *end = memchr(hostp,':',s);
	if (!end) return -1;


	int size = end++ - hostp;	
	if (size > 0xff) return -1;
	
	int alpha = 0, num = 0;
	for(int i = 0; i < size; i++) {
		if (hostp[i] == '.' 
				|| hostp[i] == '-' ) continue;  
		if (hostp[i] >= 0x41 && hostp[i] <= 0x5A
				|| hostp[i] >= 0x61 && hostp[i] <= 0x7A) {
			alpha++;
			continue;
		}
		if (hostp[i] >= 0x30 && hostp[i] <=0x39 ) {
			num++;
			continue;
		}
		/*hostp[i] is an invalid char */
		return -1;
	}
	if (alpha == 0){
		h->dom_type = IP4_ADDR;
		/*NOTE: you need to convert to number ?*/
	} else {
		h->dom_type = DOMAIN_ADDR;
	}

	 
	memcpy(h->dom,hostp,size);	
	size_t port_size = s - (size_t)(end - hostp);
	if (port_size > 5) return -1;
	memcpy(h->port,end,s - (size_t)(end - hostp));

	return 0;
}

#define MAX_PROX 64
#define MIN_CHAIN 4
#define BIT(i) (UINT64_C(1) << (i))
#define DE_BIT(i) ~(UINT64_C(1) << (i))

static int socket_rechain(char **proxies, int opt,int  *chain,int len, int *reached)
{

	struct host h = {0};
	if (proxies[chain[0]] == NULL) return -1;
	if (split_host_port(proxies[chain[0]],&h) == -1) return -1;

	int sock_fd  = connect_tcp(h.dom,h.port,opt);
	if (sock_fd == -1){
		fprintf(stderr,"(%s): cannot hop to the first proxy\n",prog);
		return -1;
	}
	*reached = 1;
	for(int i = 1; i < len; i++){

		memset(&h,0,sizeof(struct host));	
		if (split_host_port(proxies[chain[i]],&h) == -1) return -1;

		errno = 0;
		long long n = strtol(h.port,NULL,10);
		if (errno == EINVAL) return -1;

		if (n > 0xFFFF) return -1;

		uint16_t un = (uint16_t)n;

		int delay =  (i -1) * 1000; 
		int r = connect_SOCK5(sock_fd,h.dom,un,delay,0);
		if(r == -1 || r > 0){ 
			close(sock_fd);	
			return -1;
		}
		*reached = i + 1;
	}

	return sock_fd;
}
int socket_chains(char **proxies, int opt,struct Url *u)
{
	// first proxy we use connect_tcp
	// first proxy will know your ip address

	if (!proxies) return -1;

	int sock_fd = -1;
	for(int first = 0; first < 64 && proxies[first]; ++first){
		struct host h = {0};
		if(proxies[first] == NULL) return -1;
		if (split_host_port(proxies[first],&h) == -1) return -1;

		sock_fd  = connect_tcp(h.dom,h.port,opt);
		if (sock_fd == -1){
			fprintf(stderr,"(%s): cannot hop to the first proxy\n",prog);
			continue;
		}

		fprintf(stderr,"(%s): hopped to the first proxy: '%s'\n",prog,h.dom);
		int len = 0;
		int chain[MAX_PROX];
		uint64_t in_chain = 0;
		chain[len++] = first;
		in_chain |= BIT(first);

		int done_hello = 0;
		for (int i = 0; i < 64 && proxies[i] && sock_fd != -1; i++) {
			if (in_chain & BIT(i)) continue;

			memset(&h,0,sizeof(struct host));	
			if (split_host_port(proxies[i],&h) == -1) return -1;

			errno = 0;
			long long n = strtol(h.port,NULL,10);
			if (errno == EINVAL) return -1;


			if (n > 0xFFFF) return -1;

			uint16_t un = (uint16_t)n;
			int r = connect_SOCK5(sock_fd,h.dom,un,0,done_hello);
			if (r == 0){
				chain[len++] = i;
				in_chain |= BIT(i);

				fprintf(stderr,"connected to %s\n",h.dom);
				if(verify_hello_SOCKS5(sock_fd,h.dom) == -1){
					fprintf(stdout,"verify hello failed!\n");
					in_chain &= DE_BIT(i);
					len--;
					done_hello = 0;
				}else{
					done_hello = 1;
					continue;
				}
			}

			fprintf(stderr,"failed to connect to %s\n",h.dom);
			close(sock_fd);
			sock_fd = -1;
			usleep(300 * 1000);

			while (len > 0){
				int reached = 0;	
				sock_fd = socket_rechain(proxies,opt,chain,len,&reached);
				if (sock_fd != -1) break; 
				if (reached == 0) {
					len = 0;
					break;
				}
				len = reached;
			}

			done_hello = 0;
			if (len == 0) {
				sock_fd = -1;
			}


			if (sock_fd != -1 && len >= 4 ){
				/*now the socket is tunneld to the last proxy*/
				for(int i = 0; i < len; i++){
					printf("%s -<>- ",proxies[(int)chain[i]]);
				}

				if(u){
					unsigned short port = 80;
					if (strncmp(u->protocol,"https",5) == 0) port = 443;
					int r = connect_SOCK5(sock_fd,u->host,port,0,done_hello);
					if (r != 0) {
						printf("good chain but the last not failed to accept the connection to the final website\n");	
						close(sock_fd);
						return -1;
					}
				}
				return sock_fd;
			}
		}
		if(sock_fd != -1){
			close(sock_fd);
			sock_fd = -1;
		}
	}

	return sock_fd;
}

static int wait_for_sock(int fd, short events,int delay)
{
	errno = 0;
	struct pollfd pfd = {fd,events};
	for (;;) {
		int r = poll(&pfd, 1, delay);
		if (r > 0) return 0;
		if (r == 0) {
			errno = ETIMEDOUT; 
			return -1;
		}
		if (errno != EINTR) return -1;
	}
}

/* Ask ifconfig.me which IP it sees. fd must be a socket that ends at the last proxy. */
static int check_exit_ip(int fd)
{
	/* 1. last hop: the exit proxy connects to the echo service */
	int r = connect_SOCK5(fd, "ifconfig.me", 80, 0,0);
	if (r != 0) {
		fprintf(stderr, "exit check: CONNECT to ifconfig.me failed (r=%d)\n", r);
		return -1;
	}

	/* 2. plain HTTP request. HTTP/1.0 + Connection: close makes the server
	 *    close when done, so "read until EOF" ends cleanly. /ip returns the
	 *    bare address as text instead of an HTML page. */
	const char *req =
		"GET /ip HTTP/1.0\r\n"
		"Host: ifconfig.me\r\n"
		"User-Agent: curl/8.0\r\n"
		"Connection: close\r\n"
		"\r\n";
	if (send_all(fd, (unsigned char *)req, (int)strlen(req), 8000) == -1) return -1;

	/* 3. read the whole response (non-blocking socket: wait on EAGAIN) */
	char resp[8192];
	size_t used = 0;
	for (;;) {
		ssize_t n = read(fd, resp + used, sizeof resp - 1 - used);
		if (n > 0) {
			used += (size_t)n;
			if (used == sizeof resp - 1) break;          /* buffer full */
			continue;
		}
		if (n == 0) break;                                   /* server closed: done */
		if (errno == EINTR) continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			if (wait_for_sock(fd, POLLIN, 15000) < 0) return -1;
			continue;
		}
		return -1;
	}
	resp[used] = '\0';

	/* the body starts after the blank line that ends the headers */
	char *body = strstr(resp, "\r\n\r\n");
	if (!body) {
		fprintf(stderr, "exit check: unexpected response:\n%s\n", resp);
		return -1;
	}
	body += 4;
	body[strcspn(body, "\r\n")] = '\0';                          /* trim the newline */

	printf("exit IP seen by the server: %s\n", body);
	return 0;
}
