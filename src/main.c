#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h> 
#include <unistd.h> 
#include <fcntl.h>
#include <openssl/ssl.h> 
#include <sys/socket.h>
#include "network.h" 
#include "main.h" 
#include "load.h"
#include "request.h"
#include "monitor.h"
#include "default.h"
#include "handlesig.h"
#include "response.h"
#include "ssl_process.h"
#include "http_process.h"

#if OWN_DB

#include "work_process.h" /* database handler*/
#include "end_points.h"
#include "lua_start.h"
#include "ctype.h"

#endif

char certificates_path[PATH_MAX] = {0};
char server_log_file[PATH_MAX] = {0};
char acme_webroot[PATH_MAX] = {0};
char **proxies = NULL;
#include <stdint.h>

#define ADDR_MASK 0x0000FFFFFFFFFFFFUL
char **domains = NULL;
enum instructions_per_arg{
	CLIENT = 0,
	SECURE = 1,
	PROD = 2,
	DOMAIN = 3
};


static int check_arg_list(int argc, char **argv,char ***domains,int *inst);
static int init_domains(char ** argv,uint64_t domains);
static void free_domains(char **domains,int domain_count);

#define GET_DOMS_COUNT(s) (((uint64_t)s) >> 48) 
char prog[] = "wser";

int main(int argc, char **argv)
{	
	/*this function pupulate TLS certificate path variable, and server log file variable*/
	if(check_default_setting(&proxies) == -1){
		fprintf(stderr,"(%s): cannot start the server, configuration issue.",prog);
		return -1;
	} 

	int inst[4] = {-1,-1,-1,-1};
	int secure = 0;
	if (check_arg_list(argc,argv,&domains,inst) == -1) {
		printf("wrong arguments order or syntax\n");
		free_proxy_data(proxies);
		return -1;
	}
	
	char **d = (char **)((uint64_t)domains & ADDR_MASK);
	for(int i = 0; i < 4; i++){
		switch(inst[i]){
		default: break;
		case CLIENT: goto client;
		case SECURE: secure = 1; break;
		case DOMAIN: 
			if(domains == NULL){
				fprintf(stderr,"cannot start the server, domain needed.\n");
				free_proxy_data(proxies);
				return -1;
			}
			break;
		case PROD: 
			if(domains == NULL){
				fprintf(stderr,"cannot start the server, domain needed.\n");
				free_proxy_data(proxies);
				return -1;
			}
			
			pid_t child = fork();
			if(child == 0){
				free_proxy_data(proxies);
				/*in the child*/
				int in = open("/dev/null",O_RDONLY);
				int out = open(server_log_file,O_WRONLY |O_CREAT|O_TRUNC, 0664);
				if(in < 0 || out < 0){
					exit(1);
				}
				dup2(in,0);
				dup2(out,1);
				dup2(out,2);
				close(in);
				close(out);

				if(secure){	
					/*TODO: the domain is a dbl ptr, 
						need to change this
					*/
					char *nohup_args[] = {"nohup","./wser","-sl",*domains,NULL};
					if(execv("/bin/nohup",nohup_args) == -1){
						printf("could not run the server in the background.\n");
						exit(1);
					}
					exit(0);
				}else{
					char *nohup_args[] = {"nohup","./wser","-l",*domains,NULL};
					if(execv("/bin/nohup",nohup_args) == -1){
						printf("could not run the server in the background.\n");
						exit(1);
					}
					exit(0);

				}
			}
			int nr_domains = (int)GET_DOMS_COUNT(domains);

			printf("running server in the background with %s serving ",secure ? "HTTPS":"HTTP");
			for(int i=0; i < nr_domains;i++){
				if(nr_domains - i > 1)
					printf("%s,",d[i]);
				else
					printf("%s\n",d[i]);
			}
			free_domains(d,nr_domains);
			free_proxy_data(proxies);
			return 0;
		}
	}

    if(secure && domains == NULL){
        fprintf(stderr,"(%s): cannot start the server,at least domain needed for secure connection.\n",prog);
		free_proxy_data(proxies);
        return -1 ;
    }

    if(handle_sig_main_process() == -1) return -1;

    int ssl_pair[2] = {-1,-1};
    int http_pair[2] = {-1,-1};
    
	/*start listening on port 80*/
	int con = -1, con80 = -1;
	uint16_t port = secure ? 443 : 80;
	if((con = listen_port_80(&port)) == -1){
		fprintf(stderr,"(%s): cannot listen to port %d.\n",prog,port);
		free_proxy_data(proxies);
		return -1;
	}


	fprintf(stdout,"(%s): listening on port %d...\n",prog,port);

	if(secure){
		/*listen also on port 80 to automate certificate renual and reloading */
		port = 80;
		if((con80 = listen_port_80(&port)) == -1){
			fprintf(stderr,"(%s): cannot listen to port %d.\n",prog,port);
			free_proxy_data(proxies);
			close(con);
			return -1;
		}
	}


	pid_t ssl_handle_child = -1;
	if(secure){

        if (unix_pair(ssl_pair) == -1){
            fprintf(stderr,"(%s): failed to start ssl process, socketpair() failed %s:%d\n",prog,__FILE__,__LINE__);
			stop_listening(con);
			return -1;
        }

		/*start SSL handle process*/
		ssl_handle_child = server_fork();
		if(ssl_handle_child == -1){
			stop_listening(con);
			return -1;
		}

		if(ssl_handle_child == 0){
			/*start signal handle for this process*/
			free_proxy_data(proxies);
			if(handle_sig_ssl_process() == -1)
				exit(1);

			/* clean what we do not need*/
            close(con);
            if (ssl_pair[1] > -1) close(ssl_pair[1]);
            if(con80 >= 0) close(con80);

			SSL_work_process(ssl_pair[0],(uint64_t)domains,certificates_path);
            signal_server_parent(SIGINT);
			exit(1);
		}
		close(ssl_pair[0]);
		ssl_proc = ssl_handle_child;
	}


	/* 
	 * setup needed
	 * to send client socket file descriptors to the SSL and HTTP process
	 * */

	int data; 
	struct iovec iov;
	struct msghdr msgh = {0};
	struct cmsghdr *cmsgp;

	/* Ancillary data buffer, wrapped in a union
	   in order to ensure it is suitably aligned */
	union {        
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;

	msgh.msg_name = NULL;
	msgh.msg_namelen = 0;

	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	iov.iov_base = &data;
	iov.iov_len = sizeof(int);
	data = 1234;

	/* Set 'msghdr' fields that describe ancillary data */
	msgh.msg_control = u.buf;
	msgh.msg_controllen = sizeof(u.buf);

	/* Set up ancillary data describing file descriptor to send */
	cmsgp = CMSG_FIRSTHDR(&msgh);
	cmsgp->cmsg_level = SOL_SOCKET;
	cmsgp->cmsg_type = SCM_RIGHTS;
	cmsgp->cmsg_len = CMSG_LEN(sizeof(int));


    if(unix_pair(http_pair) == -1){
        fprintf(stderr,"(%s): failed to start http process, socketpair() failed %s:%d\n",prog,__FILE__,__LINE__);
        if(ssl_handle_child > 0) signal_server_process(ssl_handle_child,SIGINT);
        if(con80 >= 0) close(con80);
        stop_listening(con);
		free_proxy_data(proxies);
        return -1;
    }

    pid_t port_80_handle_child = server_fork();
    if(port_80_handle_child == -1){
        if(ssl_handle_child > 0) signal_server_process(ssl_handle_child,SIGINT);
        stop_listening(con);
		free_proxy_data(proxies);
        return -1;
    }

	/*start 80(HTTP) and cert renewal handle process*/
	if(port_80_handle_child == 0){
		free_proxy_data(proxies);
        close(con);
        close(http_pair[1]);
        if(ssl_pair[1] > -1) close(ssl_pair[1]);
        if(con80 > 2) close(con80);

		/*start signal handle for HTTP process*/
		if(handle_sig_http_process() == -1)
			exit(1);

		HTTP_work_process(http_pair[0],secure);
		if(ssl_handle_child > 0) signal_server_process(ssl_handle_child,SIGINT);
		signal_server_parent(SIGINT);
		exit(1);
	}

	
    close(http_pair[0]);

	if(start_monitor(con) == -1) {
		fprintf(stderr,"(%s): monitor event startup failed.\n",prog);
		stop_listening(con);
		return -1;
	}
	
	int reload_event_fd = -1;
	if(secure){
		reload_event_fd = certificate_reload_fd();
		if ( reload_event_fd < 0 ||
#if defined(__linux__)
				add_socket_to_monitor(reload_event_fd, EPOLLIN) == -1
#elif defined(__APPLE__)
				add_socket_to_monitor(reload_event_fd, EVFILT_READ) == -1
#endif
		   ){
					fprintf(stderr, "(%s): cannot monitor SIGHUP\n",prog);
					free_proxy_data(proxies);
					return -1;
		}
	}

	if(con80 != -1){
#if defined(__linux__)
		if(add_socket_to_monitor(con80, EPOLLIN) == -1) 
#elif defined(__APPLE__)
		if(add_socket_to_monitor(con80, EVFILT_READ) == -1) 
#endif
		{
			free_proxy_data(proxies);
			return -1;
		}
	}

	int cli_sock = -1;
	struct Response res;
	memset(&res,0,sizeof(struct Response));

	for(;;){
		if((nfds = monitor_events(-1)) == -1) break;	
		if(nfds == MONITOR_INTERRUPTED) continue;

		for(int i = 0; i < nfds; i++){

			struct Request req;
			memset(&req,0,sizeof(struct Request));
			req.method = -1;
			int r = 0;
			if(secure){
#if defined(__linux__)
				if(events[i].data.fd == con)
#elif defined(__APPLE__)
				if((int)events[i].ident == con)
#endif
				{
					if((r = wait_for_connections_SSL(con,&cli_sock)) == -1) break;

					if(r == EAGAIN || r == EWOULDBLOCK) continue;

					memcpy(CMSG_DATA(cmsgp), &cli_sock, sizeof(int));

					errno = 0;
					/*send ancillary data to data sock*/
					if(sendmsg(ssl_pair[1], &msgh,0) == -1){
						stop_listening(cli_sock);
						int fd_holder = -1;
						memcpy(CMSG_DATA(cmsgp), &fd_holder, sizeof(int));
						continue;
					}
					msgh.msg_controllen = sizeof(u.buf); // Reset this every time!
					stop_listening(cli_sock);
					continue;
				}
#if defined(__linux__)
				else if(events[i].data.fd == con80) /*handle renew certificate*/
#elif defined(__APPLE__)
				else if((int)events[i].ident == con80)/*handle renew certificate*/
#endif
				{
					if((r = wait_for_connections(con80,&cli_sock,&req,MULTI_PROC)) == -1) break;
					if(r == EAGAIN || r == EWOULDBLOCK) continue;
			
					memcpy(CMSG_DATA(cmsgp), &cli_sock, sizeof(int));


					/*send ancillary data to data sock*/
					if(sendmsg(http_pair[1], &msgh,0) == -1){
						stop_listening(cli_sock);
						int fd_holder = -1;
						memcpy(CMSG_DATA(cmsgp), &fd_holder, sizeof(int));
						continue;
					}
					msgh.msg_controllen = sizeof(u.buf); // Reset this every time!
					stop_listening(cli_sock);
					continue;
				}
#if defined(__linux__)
				else if( events[i].data.fd == reload_event_fd)
#elif defined(__APPLE__)
				else if((int)events[i].ident == reload_event_fd)
#endif
				{
					int requested = consume_certificate_reload();
					if (requested == -1){
						fprintf(stderr, "(%s): cannot consume SIGHUP\n",prog);
						continue;
					}
	
					if (requested){
						if (!server_child_running(ssl_proc) ||
								signal_server_process(ssl_proc,SIGHUP) == -1){
								fprintf(stderr,"(%s): TLS process not avaiable, reload failed\n",prog);
						}
					}
					continue;
				}
			}
			if((r = wait_for_connections(con,&cli_sock,&req,MULTI_PROC)) == -1) break;
			if(r == EAGAIN || r == EWOULDBLOCK) continue;

			memcpy(CMSG_DATA(cmsgp), &cli_sock, sizeof(int));

			/*send ancillary data to data sock*/
			if(sendmsg(http_pair[1], &msgh,0) == -1){
				stop_listening(cli_sock);
				int fd_holder = -1;
				memcpy(CMSG_DATA(cmsgp), &fd_holder, sizeof(int));
				continue;
			}
			msgh.msg_controllen = sizeof(u.buf); // Reset this every time!
			stop_listening(cli_sock);
			continue;
		}
	}

	free_proxy_data(proxies);
	stop_monitor();
	stop_listening(con);
	if(secure)
		stop_listening(con80);
	return 0;
	/*real end of main if used as a server*/

client:

	int option = 0;
	int flag = 0;
	while((option = getopt(argc,argv,"hg:")) != -1){
		switch(option){
			case 'h': 
				flag = HIDE_IP;
				break;	
			case 'g':
				{
					char buff[1024] = {0};
					int wrote = 0;
					int personalized_req = 0;
#if 0
					if(argc > 3){
						personalized_req = USER_FIELDS;	
						for(i = 0; i < argc;i++){
							if(strncmp(argv[i],"-H",2) == 0){
								/*Grab the header field and build a new request*/
								if(argv[i+1]){
									int l = strlen(argv[i+1]);
									if(wrote < 1023 &&
										snprintf(&buff[wrote],1023 - wrote,"%s\r\n",argv[i+1]) == -1){
										free_proxy_data(proxies);
										return -1;
									}
									wrote += l+2;
								}
							}
						}

						if(wrote < 1023 &&
								snprintf(&buff[wrote],3,"%s","\r\n") == -1){
							free_proxy_data(proxies);
							return -1;
						}
					}
#endif
					/*create get request*/
					if(req_builder(GET, optarg,F_STR_GET, buff,0,personalized_req) == -1)
						return -1;
					perform_http_request(optarg,buff,NULL,flag);
					free_proxy_data(proxies);
					SSL_client_close();
					break;
				}
			default:
				break;
		}
	}

	return 0;
}
static int check_arg_list(int argc, char **argv,char ***domains,int *inst)
{

	if(argc == 1) return 0; /*should start tnhe server on port 8080 -http*/

	int single_flags = 0;

	for(int i = 1; i < argc; ++i ){
		if(*argv[i] == '-') single_flags++;
	}
	
	if(single_flags == 1){
		if(argv[1][0] != '-') return -1;
		size_t sz = strlen(&argv[1][1]);
		if(sz  == strlen("s")){
			if(strncmp(&argv[1][1],"s",sz) == 0){
				inst[SECURE] = SECURE;	
			}else if(strncmp(&argv[1][1],"c",sz) == 0){
				if(argc - 1	< 2) return -1;
				inst[CLIENT] = CLIENT;
			}else if(strncmp(&argv[1][1],"l",sz) == 0){
				inst[DOMAIN] = DOMAIN;
				uint64_t doms = (uint64_t)domains;
				if(init_domains(argv,doms) == -1){
					printf("cannot initialized domains\n");
					return -1;
				}
			}else{ 
				return -1;
			}
		} else if( sz == strlen("psl")){
			if(strncmp(&argv[1][1],"psl",sz) == 0
			 	|| strncmp(&argv[1][1],"spl",sz) == 0 ){
				inst[PROD] = PROD;	
				inst[SECURE] = SECURE;
				inst[DOMAIN] = DOMAIN;
				uint64_t doms = (uint64_t)domains;
				if(init_domains(argv,doms) == -1){
					printf("cannot initialized domains\n");
					return -1;
				}
			} else if(strncmp(&argv[1][1],"chg",sz) == 0){
				inst[CLIENT] = CLIENT;
				argv[1][0] = '-';
				argv[1][1] = 'h';
				argv[1][2] = 'g';
				argv[1][3] = '\0';
			
			}else{
				return -1;
			}
		}else if(sz == strlen("sl")){
			if(strncmp(&argv[1][1],"sl",sz) == 0){
				inst[DOMAIN] = DOMAIN;
				inst[SECURE] = SECURE;
				uint64_t doms = (uint64_t)domains;
				if(init_domains(argv,doms) == -1){
					printf("cannot initialized domains\n");
					return -1;
				}
			} else if(strncmp(&argv[1][1],"cg",sz) == 0){
				inst[CLIENT] = CLIENT;
				argv[1][0] = '-';
				argv[1][1] = 'g';
				argv[1][2] = '\0';
			} else if(strncmp(&argv[1][1],"pl",sz) == 0){
				inst[DOMAIN] = DOMAIN;
				inst[PROD] = PROD;
				uint64_t doms = (uint64_t)domains;
				if(init_domains(argv,doms) == -1){
					printf("cannot initialized domains\n");
					return -1;
				}
			}else{
				return -1;
			}
		}else{
			return -1;
		}
	}else{
		return -1;
	}

 	return 0;
}


static int init_domains(char ** argv,uint64_t doms)
{
	char ***domains = (char***)(doms & ADDR_MASK); 	
	int domain_count = 0;
	/*init the domains*/	
	char *p = argv[2];
	if(!p) return -1;
	char *end = NULL;
	while((end = strchr(p,','))){
		p = end + 1;
		domain_count++;
	}
	domain_count++;
	if(domain_count > (uint16_t)0xFFFF) return -1;
	*domains = (char**)malloc(sizeof(char*) * domain_count);
	if(!(*domains)) return -1;

	int k = 0;
	p = argv[2];
	while(k < domain_count && (end = strchr(p,','))){
		int dl = end - p;
		(*domains)[k] = (char*)malloc(dl + 1);
		if(!((*domains)[k])) goto clean;
		memset((*domains)[k],0,dl+1);
		memcpy((*domains)[k],argv[2],dl);
		p = end + 1;
		k++;
	}
	size_t l = strlen(p);
	(*domains)[k] = (char*)malloc(l + 1);
	if(!(*domains)[k]) goto clean;
	memset((*domains)[k],0,l+1);
	memcpy((*domains)[k],p,l);
	*domains = (char**)((uint64_t)(*domains) | ((uint64_t)domain_count << 48));
	return 0;
	
clean:
	free_domains(*domains,domain_count);
	return -1;
}

static void free_domains(char **domains,int domain_count){
	for(int i = 0; i < domain_count; i++)
		free(*(domains + i));
	free(domains);
}

void free_proxy_data(char **proxies)
{
	if (!proxies) return;
	
	unsigned char *px = (unsigned char*)proxies - HDR ;
	int size = (int)px[0];
	for (int i = 0; i < size && proxies[i]; i++) {
		free(proxies[i]);
	}
	free(px);
}
