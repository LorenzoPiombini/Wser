#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <strings.h>
#include <time.h>
#include <assert.h>
#include "load.h"
#include "handlesig.h"
#include "ssl_process.h"
#include "network.h"
#include "request.h"
#include "response.h"
#include "monitor.h"

struct p_info{
	pid_t p;
	time_t t;
	int exited;
};

struct p_info proc_list[100] = {0};
#define TIME_OUT 5 /*5 second*/
#define EIGHTkib_limit 8192

SSL_CTX **ctxs = NULL;

static char prog[] = "wser";

#ifdef OWN_DB

#include "worker_process.h" /* database handler*/

static int process_request(struct Request *req, int cli_sock, int work_proc_data_sock);
#else
static int process_request(struct Request *req, int cli_sock);
#endif

static int handle_ssl_steps(struct Connection_data *cd, 
							int cli_sock,
							struct Request *req,
							SSL **ssl,
							SSL_CTX **ctx);


static int reload_SSL_contexts(char **domains,int active_domains, char *certificates_path, struct SNI_config *config);
static int sni_callback(SSL *ssl, int *ad, void *args);

int SSL_work_process(int data_sock, uint64_t domains,char *certificate_path)
{

    int db_pair[2] = {-1,-1};
#ifdef OWN_DB
    if ( unix_pair(db_pair) == -1){
        fprintf(stderr,"(%s): failed to start db process, socketpair() failed %s:%d\n",prog,__FILE__,__LINE__);
        signal_server_parent(SIGINT);
        return -1;
    }
	pid_t work_proc_pid = server_fork();

	if(work_proc_pid == -1){
		/*Parent*/
		fprintf(stderr,"(%s): architecture cannot be implemented.\n",prog);
		return -1;
	}

	if(work_proc_pid == 0){
		/*CHILD*/
		/* start DB handle process */	
        close(db_pair[1]);
		
		if(handle_sig_db_process() == -1)
			exit(1);

		work_process(db_pair[0]);
        signal_server_parent(SIGINT);
        exit(1);
	}
	
	/*parent*/
    close(db_pair[0]);

#endif /* OWN_DB -make flag*/

	if(start_monitor(data_sock) == -1){
		fprintf(stderr,"(%s): cannot start SSL context.\n",prog);
		signal_server_parent(SIGINT);
		exit(-1);
	}

	int reload_event_fd = certificate_reload_fd();

	if (reload_event_fd < 0 ||
#if defined(__linux__)
			add_socket_to_monitor(reload_event_fd, EPOLLIN) == -1
#elif defined(__APPLE__)
			add_socket_to_monitor(reload_event_fd, EVFILT_READ) == -1
#endif
	   ){
		fprintf(stderr,
				"(%s): cannot monitor certificate reload requests\n",
				prog);

		stop_monitor();
		signal_server_parent(SIGINT);
		return -1;
	}

	char **d = (char **)(domains & 0x0000FFFFFFFFFFFF);
	int active_domains = (int)(domains >> 48);
	if(init_SSL(d,active_domains,&ctxs,certificate_path) == -1){
		fprintf(stderr,"(%s): cannot start SSL context.\n",prog);
		stop_monitor();
		signal_server_parent(SIGINT);
		exit(-1);
	}

	struct SNI_config config = {(char**)(domains & 0x0000FFFFFFFFFFFF),ctxs,active_domains};
	/*register the SNI*/
	SSL_CTX_set_tlsext_servername_callback(ctxs[0], sni_callback);
	SSL_CTX_set_tlsext_servername_arg(ctxs[0],&config);

	/*setting up to receiving file descriptor from another process*/
	int            data, cli_sock = 0;
	struct iovec   iov;
	struct msghdr  msgh;

	/* Allocate a char buffer for the ancillary data. See the comments
	   in sendfd() */
	union {
		char   buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} controlMsg;
	struct cmsghdr *cmsgp;

	/* The 'msg_name' field can be used to obtain the address of the
	   sending socket. However, we do not need this information. */

	msgh.msg_name = NULL;
	msgh.msg_namelen = 0;

	/* Specify buffer for receiving real data */

	msgh.msg_iov = &iov;
	msgh.msg_iovlen = 1;
	iov.iov_base = &data;       /* Real data is an 'int' */
	iov.iov_len = sizeof(int);

	/* Set 'msghdr' fields that describe ancillary data */

	msgh.msg_control = controlMsg.buf;
	msgh.msg_controllen = sizeof(controlMsg.buf);

	SSL *ssl_cli = NULL;
	for(;;){
		
		if((nfds = monitor_events(-1)) == -1) goto teardown_a;
		if(nfds == MONITOR_INTERRUPTED) continue;/*you might want to change this to got teardown*/
		
		int i;
		for(i = 0; i < nfds; i++){
			/* Receive ancillary data; real data is ignored */
#if defined(__linux__)
			if(events[i].data.fd == data_sock)
#elif defined(__APPLE__)
			if((int)events[i].ident == data_sock)
#endif
			{
				errno = 0;

#if defined(__linux__)
				if(recvmsg(events[i].data.fd, &msgh, 0) == -1)
#elif defined(__APPLE__)
				if(recvmsg(events[i].ident, &msgh, 0) == -1)
#endif
				{
					if(errno == EAGAIN || errno == EWOULDBLOCK)
						continue;
                    continue;
				}
			}
#if defined(__linux__)
			else if (events[i].data.fd == reload_event_fd)
#elif defined(__APPLE__)
			else if ((int)events[i].ident == reload_event_fd)
#endif
			{

				int requested = consume_certificate_reload();
				if(requested == -1){
					fprintf(stderr,"(%s): cannot conume SIGHUP\n",prog);
				} else if(requested
							 && reload_SSL_contexts(d,
								active_domains,
								certificate_path,
								&config) == -1){
							fprintf(stderr,
								"(%s): certificate reload failed; "
								"keeping previous certificate\n",prog);
				}
				continue;
			}

			cmsgp = CMSG_FIRSTHDR(&msgh);
			if (cmsgp == NULL
					|| cmsgp->cmsg_len != CMSG_LEN(sizeof(int))
					|| cmsgp->cmsg_level != SOL_SOCKET
					|| cmsgp->cmsg_type != SCM_RIGHTS) continue;


			memcpy(&cli_sock, CMSG_DATA(cmsgp), sizeof(int));

            struct timespec tp = {0};
            if(clock_gettime(CLOCK_MONOTONIC,&tp) == -1) tp.tv_sec = time(NULL);

			int child_slot;
            for(child_slot = 0; child_slot < 100; ++child_slot){
                if(proc_list[child_slot].p <= 0 || !server_child_running(proc_list[child_slot].p)) break;
                if(tp.tv_sec - proc_list[child_slot].t > TIME_OUT)
                    if(proc_list[child_slot].p > 1) signal_server_process(proc_list[child_slot].p,SIGKILL);
            }
            if(child_slot == 100){
                close(cli_sock);
                continue; /* at capacity: do not crash the service or leak a child */
            }
            pid_t child = server_fork();
			if(child == 0){
				/*clear ssl que error*/
				ERR_clear_error(); 
				/*free resources that the child does not need*/
				stop_listening(data_sock);

				if(start_monitor(cli_sock) == -1) {
					fprintf(stderr,"(%s): monitor event startup failed.\n",prog);
					goto teardown_a;
				}

				struct Request req = {0};
				int r = handle_ssl_steps(cds,cli_sock,&req,&ssl_cli,&ctxs[0]);

				if(r == -1) goto teardown_a;
                if(r == BAD_REQ){
                    struct Response res = {0};
                    if(generate_response(&res, 400, NULL, &req,0) == -1) goto teardown_a;
                    int w = write_cli_SSL(cli_sock, &res, cds);
                    clear_response(&res);
                    clear_request(&req);
                    if(w != SSL_WRITE_E) goto teardown_a;
                }
			
				if(r == 0 || r == 2){
#ifdef OWN_DB
					if(process_request(&req,cli_sock, db_pair[1]) == 1)
#else 
					if(process_request(&req,cli_sock) == 1)
#endif
					{
						clear_request(&req);
						goto loop;
					}
					clear_request(&req);
					goto teardown_a;
				}

loop:
				int nfds =-1,j = 0;
				for(;;){
					/*start monitoring event with a timer of 5 seconds*/
					if((nfds = monitor_events(5000)) == -1) goto teardown;
					if(nfds == MONITOR_INTERRUPTED){
						continue; /*change with goto teardwn in prod*/
					}
	
				
					for(j = 0; j < nfds; j++){
#if defined(__linux__)
						int r = handle_ssl_steps(cds,events[j].data.fd,&req,&ssl_cli,&ctxs[0]);
#elif defined(__APPLE__)
						int r = handle_ssl_steps(cds,events[j].ident,&req,&ssl_cli,&ctxs[0]);
#endif
						if(r == -1){
							/*shutdown*/
							goto teardown;
						}

						switch(r){
                        case SSL_READ_E:
                        case SSL_WRITE_E:
                        case HANDSHAKE:
                            break; /* resume only after the requested readiness event */
						case 2:
						case 0:
						{
							/*process request*/
#ifdef OWN_DB
#if defined(__linux__)
							if(process_request(&req,events[j].data.fd,db_pair[1]) == 1)
#elif defined(__APPLE__)
							if(process_request(&req,events[j].ident,db_pair[1]) == 1)
#endif

#if defined(__linux__)
							if(process_request(&req,events[j].data.fd) == 1)
#elif defined(__APPLE__)
							if(process_request(&req,events[j].ident) == 1)
#endif
#endif
							{
								clear_request(&req);
								continue;
							}
							goto teardown;
						}
						case BAD_REQ:
						{
							struct Response res = {0};
							/*send a bad request response*/
							if(generate_response(&res,400,NULL,&req,0) == -1) {
								clear_response(&res);
								goto teardown;
							}

							int w = 0;
#if defined(__linux__)
							if((w = write_cli_SSL(events[j].data.fd,&res,cds)) == -1) 
#elif defined(__APPLE__)
							if((w = write_cli_SSL(events[j].ident,&res,cds)) == -1) 
#endif
							{
								clear_response(&res);
								goto teardown;
							}

							if(w == SSL_WRITE_E){
								clear_response(&res);
								break;
							}
							clear_response(&res);
							goto teardown;
						}
						case WRITE_OK:
                        case CLEAN_TEARDOWN:
							goto teardown;
						case SSL_CLOSE:
						case SSL_SET_E:
						case SSL_HD_F:
						default:
						remove_socket_from_monitor(cli_sock);
						stop_monitor();
						clear_request(&req);
#if defined(__linux__)	
						clean_connecion_data(cds,events[j].data.fd);
#elif defined(__APPLE__)
						clean_connecion_data(cds,events[j].ident);
#endif
						free_SSL_ctxs(&ctxs,active_domains);
#if OWN_DB
						close(db_pair[1]);
#endif
						exit(1);
						}
					}
				}
teardown_a:
			clean_connecion_data(cds,cli_sock);
			remove_socket_from_monitor(cli_sock);
			free_SSL_ctxs(&ctxs,active_domains);
			stop_monitor();
			exit(0);
teardown:
			remove_socket_from_monitor(cli_sock);
#if defined(__linux__)	
			clean_connecion_data(cds,events[j].data.fd);
#elif defined(__APPLE__)
			clean_connecion_data(cds,events[j].ident);
#endif
			stop_monitor();
#if OWN_DB
			close(db_pair[1]);
#endif
			exit(0);
		}else if(child == -1){
			/*PARENT*/
			stop_listening(cli_sock);
			/*wait on the children*/
			continue;
		}else{
			/*PARENT*/
			stop_listening(cli_sock);

            proc_list[child_slot].p = child;
            struct timespec tp = {0};
            if(clock_gettime(CLOCK_MONOTONIC,&tp) == -1) tp.tv_sec = time(NULL);
            
            proc_list[child_slot].t = tp.tv_sec;
            int i;
            /*wait on the children*/
			for(i = 0; i < 100;i++){
				if(proc_list[i].p == 0 || proc_list[i].p == -1)
					continue;

				errno = 0;
				if(!server_child_running(proc_list[i].p)){
					proc_list[i].p = -1;
					proc_list[i].t = 0;
					continue;
				}

				if(proc_list[i].t > 0 && ((tp.tv_sec - proc_list[i].t ) > (time_t) TIME_OUT)){
					if(signal_server_process(proc_list[i].p,SIGKILL) == 0){
						continue;
					}
				}
			}
		}
		}
	}
	free_SSL_ctxs(&ctxs,active_domains);
	clean_connecion_data(cds,-1);
	return 0;
}

static int handle_ssl_steps(struct Connection_data *cd, int cli_sock,
        struct Request *req, SSL **ssl, SSL_CTX **ctx)
{
    int i;
    for(i = 0; i < MAX_CON_DAT_ARR; ++i) if(cd[i].fd == cli_sock) break;
    if(i == MAX_CON_DAT_ARR){
        if(cli_sock < 0) return -1;
        for(i = 0; i < MAX_CON_DAT_ARR; ++i) if(cd[i].fd <= 0) break;
        if(i == MAX_CON_DAT_ARR) return -1;
        SSL *session = SSL_new(*ctx);
        if(!session) return -1;
        if(!SSL_set_fd(session, cli_sock)){ SSL_free(session); return -1; }
        cd[i].fd = cli_sock;
        cd[i].ssl = session;
        *ssl = session;
    }
    if(cd[i].retry_write){
        int r = write_cli_SSL(cli_sock, NULL, cd);
        return r == 0 ? WRITE_OK : r;
    }
    if(cd[i].close_notify){
        int r = SSL_shutdown(cd[i].ssl);
        if(r == 1) return CLEAN_TEARDOWN;
        if(r < 0){
            int err = SSL_get_error(cd[i].ssl, r);
            if(err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) return -1;
#if defined(__linux__)
            if(modify_monitor_event(cli_sock, err == SSL_ERROR_WANT_WRITE ? EPOLLOUT : EPOLLIN) == -1) return -1;
#elif defined(__APPLE__)
            if(modify_monitor_event(cli_sock, err == SSL_ERROR_WANT_WRITE ? EVFILT_WRITE : EVFILT_READ) == -1) return -1;
#endif
        }
        return SSL_CLOSE;
    }
    return read_cli_sock_SSL(cli_sock, req, cd);
}

#if OWN_DB
static int process_request(struct Request *req, int cli_sock, int work_proc_data_sock)
#else
static int process_request(struct Request *req, int cli_sock)
#endif
{
	switch(req->method){
	case GET:
    case HEAD:
	{
		struct Response res = {0};
		struct Content cont = {0};
		/* Load content */	
		/*check if the req->resource is an end point for the db or a website page*/
#if OWN_DB
		if(!strstr(req->resource,".html")
			&& !strstr(req->resource,".css")
			&& !strstr(req->resource,".js")
			&& !((strlen(req->resource) == 1) && strncmp(req->resource,"/",1) == 0)){

			fprintf(stderr,"resource is %s\n",req->resource);
		if(load_resource_db(req,&cont,work_proc_data_sock) == 400){
				/*send not found response*/
				if(cont.cnt_st[0] != '\0'){
					if(generate_response(&res,404,&cont,req,0) == -1) break;
				}else{
					if(generate_response(&res,404,NULL,req,0) == -1) break;
				}

				int w = 0;
				if((w = write_cli_SSL(cli_sock,&res,cds)) == -1) break;
				if(w == SSL_WRITE_E){
					clear_response(&res);
					clear_content(&cont);
					return 1;
				}
				clear_response(&res);
				clear_content(&cont);
				return 0;
		}
		/*send 200 response*/
		if(generate_response(&res,200,&cont,req,0) == -1) {
			clear_content(&cont);
			clear_response(&res);
			return 0;
		}

		clear_content(&cont);
		int w = 0;
		if((w = write_cli_SSL(cli_sock,&res,cds)) == -1){
			clear_response(&res);
			return 0;
		}

		if(w == SSL_WRITE_E){
			clear_response(&res);
			return 1;
		}
		clear_response(&res);
		return 0;

		} else{

#endif
			int r = 0;
			if((r=load_resource(req->resource,&cont,0)) == -1){
				/*send not found response*/
				if(generate_response(&res,404,NULL,req,1) == -1) break;

				int w = 0;
				if((w = write_cli_SSL(cli_sock,&res,cds)) == -1) break;
				if(w == SSL_WRITE_E){
					clear_response(&res);
					clear_content(&cont);
					return 1;
				}
				clear_response(&res);
				clear_content(&cont);
				return 0;
			}

			/*send 200 response*/
			if(generate_response(&res,OK,&cont,req,1) == -1) {
				clear_content(&cont);
				clear_response(&res);
				return 0;
			}

			clear_content(&cont);
			int w = 0;
			if((w = write_cli_SSL(cli_sock,&res,cds)) == -1){
				clear_response(&res);
				return 0;
			}

			if(w == SSL_WRITE_E){
				clear_response(&res);
				return 1;
			}
			clear_response(&res);
			return 0;
#if OWN_DB
		}
		return 0;
#endif
	}
	case OPTIONS:
	{
		struct Response res = {0};
		size_t s = strlen(req->origin);
		if(s != strlen(ORIGIN_DEF) 
				|| strncmp(req->origin,ORIGIN_DEF,strlen(ORIGIN_DEF)) != 0) {
			/*send bad request*/
			/*send a bed request response*/
			if(generate_response(&res,400,NULL,req,1) == -1) {
				clear_response(&res);
				return -1;
			}

			int w = 0;
			if((w = write_cli_SSL(cli_sock,&res,cds)) == -1) {
				clear_response(&res);
				return -1;
			}

			if(w == SSL_WRITE_E){
				clear_response(&res);
				return 1;
			}
			clear_response(&res);
			return 0;
		}

		/*send a response to the options request*/
		if(generate_response(&res,200,NULL,req,1) == -1) break;

		clear_request(req);
		int w = 0;

		if((w = write_cli_SSL(cli_sock,&res,cds)) == -1) {
			clear_response(&res);
			return -1;
		}

		if(w == SSL_WRITE_E){
			clear_response(&res);
			return 1;
		}

		clear_response(&res);
		return 0;
	}
	case BAD_REQ:
	{
		struct Response res = {0};
		/*send a bed request response*/
		if(generate_response(&res,400,NULL,req,0) == -1) {
			clear_response(&res);
			return -1;
		}

		int w = 0;
		if((w = write_cli_SSL(cli_sock,&res,cds)) == -1) {
			clear_response(&res);
			return -1;
		}

		if(w == SSL_WRITE_E){
			clear_response(&res);
			return 1;
		}
		clear_response(&res);
		return 0;
	}
	case POST:
#if OWN_DB
	{
		struct Response res = {0};
		struct Content cont = {0};

		fprintf(stderr,"POST branch resource is %s\n",req->resource);		
		int load_code = load_resource_db(req,&cont,work_proc_data_sock);
		
		if(generate_response(&res,load_code,&cont,req,0) == -1) {
			clear_content(&cont);
			clear_response(&res);
			return 0;
		}

		clear_content(&cont);
		int w = 0;
		if((w = write_cli_SSL(cli_sock,&res,cds)) == -1){
			clear_response(&res);
			return 0;
		}

		if(w == SSL_WRITE_E){
			clear_response(&res);
			return 1;
		}
		clear_response(&res);
		return 0;
	}
#endif
	case PUT:
	case DELETE:
	default:
	return 0;
	}
	return -1;
}

static int sni_callback(SSL *ssl, int *ad, void *args)
{
	struct SNI_config *cfg = args;
	const char *hostname = SSL_get_servername(ssl,TLSEXT_NAMETYPE_host_name);
	if(!hostname){
		*ad = SSL_AD_UNRECOGNIZED_NAME;
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}

	
	for(int i = 0; i < cfg->domain_count; ++i){
			if(strcasecmp(hostname,cfg->domains[i]) == 0){
				if(!SSL_set_SSL_CTX(ssl,cfg->ctxs[i])){
					*ad = SSL_AD_UNRECOGNIZED_NAME;
					return SSL_TLSEXT_ERR_ALERT_FATAL;
				}
				return SSL_TLSEXT_ERR_OK;
			}
	}	
	
	*ad = SSL_AD_UNRECOGNIZED_NAME;
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int reload_SSL_contexts(char **domains,int active_domains, char *certificates_path, struct SNI_config *config)
{
	SSL_CTX **next = NULL;
	
	if (init_SSL(domains, active_domains, &next, certificates_path) == -1) return -1;
	

	SSL_CTX_set_tlsext_servername_callback(next[0], sni_callback);
	SSL_CTX_set_tlsext_servername_arg(next[0],config);


	SSL_CTX **old = ctxs;
	ctxs = next;
	
	config->ctxs = next;
	free_SSL_ctxs(&old,	active_domains);
	return 0;
}
