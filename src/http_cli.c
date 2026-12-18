#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <poll.h>
#include <assert.h>
#include "network.h"
#include "http_cli.h"
#include "main.h"

static char prog[] = "wser";
static int header_end(unsigned char *buf, size_t buf_size);
static int http_complete_message(unsigned char *buf, size_t buf_size); 

int perform_http_request(char *URL, char *req, char **body, int options)
{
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
			sock_fd = connect_tcp(url.host,url.protocol,SOCK_NONBLOCK);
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
			int r = handle_client_IO(ssl_client,ret); 
			if(r == 1)
				continue;
			else if( r == 0 || r == 2)
				break;

			close(sock_fd);
			return -1;
		}
	}
	
	ssize_t consumed = 0;
	size_t bread = 0;
	unsigned char *response_buffer = calloc(1,8+BASE_BUFFER_CLIENT_RESPONSE);
	if (!response_buffer) {
		fprintf(stderr,"(%s): not enough memory to perfom the request\n",prog);
		return -1;
	}
	*(uint64_t*)response_buffer = (uint64_t) BASE_BUFFER_CLIENT_RESPONSE;
	unsigned char *pbuf = response_buffer + 8;

	struct Response res = {0};
	res.headers.content_length = -1;
	struct Chunk_parser parser = {0};
	struct http_state_m state = {0}; 
	size_t byte_to_read = BASE_BUFFER_CLIENT_RESPONSE;
	if(ssl_client){ /*HTTPS*/
		/*send the request*/
		size_t bwritten = 0;
		while(!SSL_write_ex(ssl_client,req,strlen(req),&bwritten)){
			if(handle_client_IO(ssl_client,0) == 1)
				continue;

			close(sock_fd);
			return -1;
		}

		int ret = 0, h = 0, h_size = 0;
		for(;;) {
			ret = SSL_read_ex(ssl_client,pbuf + consumed,byte_to_read,&bread);
			if(ret == 1) {
				// check for header
				consumed += bread;
				if(!h){
					h_size = header_end(pbuf,consumed);
					if (h_size == -1) {
						bread = 0;
						if (consumed > MAX_RESPONSE_HEADER_SIZE) {
							fprintf(stderr,"(%s): header is bigger than 8 Kib.\n",prog);
							free(pbuf - 8);
							return -1;
						}
						continue;
					}

					h = 1;
					if(parse_h_response(pbuf,h_size,&res) == -1){
						free(pbuf - 8);
						return -1;
					}

					if (res.headers.content_length >= 0){
						if (res.headers.content_length > MAX_BODY_CLIENT_RESPONSE) {
							fprintf(stderr,"(%s): body is bigger than 16Mib.\n",prog);
							free(pbuf - 8);
							return -1;
						}
						state.body = BODY_FIXED_LENGTH;
					} else if (GET_SUPPORTED_TE(res.headers.tr_enco_type)){
						// Transfer-encoding
						state.body = BODY_CHUNKED;
						parser.state = CHUNK_SIZE;
						parser.body_offt = (size_t)res.headers.h_size + 4;

						// how may bytes we have ? 
						// do we have only the headers?
						// do we already have a chunked part of the message?
						if(consumed - parser.body_offt == 0){ 
							bread = 0;
							continue;
						} else if (parser.body_offt < bread){
							// we already have some chunked body
							size_t old_body_offt = parser.body_offt;
							if (parse_chunked_body (
										pbuf + parser.body_offt,
										(bread - parser.body_offt),
										&parser) == -1){
								free(pbuf - 8);
								return -1;
							}

							int exit = 0;
							switch (parser.state) {
							default: free(pbuf - 8); return -1;
							case CHUNK_NEED_MORE:
								 if (old_body_offt < parser.body_offt)
									 consumed = parser.body_offt;
								 if (parser.parsed > 0
										 && parser.body_offt == 0
										 && parser.remaining > 0)
									 consumed = parser.body_offt;
								 if (consumed != (ssize_t)parser.body_offt)
									 consumed = (ssize_t)parser.body_offt;
								 break;
							case CHUNK_SIZE:
								 if (old_body_offt < parser.body_offt)
									 consumed = parser.body_offt + (parser.r != 0 ? parser.parsed : 0);
								 if (consumed > (ssize_t)parser.body_offt
										 && parser.parsed == 0)
									 consumed = (ssize_t)parser.body_offt;
								 break;
							case CHUNK_CRLF:
									 consumed = parser.body_offt + parser.parsed;
									 break;
							case CHUNK_TRAILER:
							case CHUNK_DONE:
									 exit = 1;
									 consumed = parser.body_offt;
									 pbuf[consumed] = '\0';
									 break;
							}
							bread = 0;
							if (exit) break;
						}
						continue;
					}else{
						state.body = BODY_TILL_CLOSE;
						bread = 0;
						continue;
						//	if we reach here it means content lenght is absent,
						//	and is not even Transfer enconding scenario
						//  header is all we got.
					}
				}

				if (state.body == BODY_FIXED_LENGTH) {
					size_t body_offt = res.headers.h_size + 4;
					size_t body_recieved = consumed - body_offt;
					if (body_recieved == (size_t)res.headers.content_length) break;
					if (state.body == BODY_FIXED_LENGTH
							&& body_recieved > (size_t)res.headers.content_length) {
						free(pbuf - 8);
						return -1;
					}

					if (res.headers.content_length - body_recieved > 0)
						byte_to_read = res.headers.content_length - body_recieved;
					bread = 0;
				} else if (state.body == BODY_CHUNKED){
					size_t old_body_offt = parser.body_offt;
					if (parse_chunked_body(
								pbuf + parser.body_offt,
								bread,
								&parser) == -1){
						free(pbuf -8);
						return -1;
					}

					int exit = 0;
					switch (parser.state) {
						default: free(pbuf - 8); return -1;
						case CHUNK_NEED_MORE:
								 if (old_body_offt < parser.body_offt)
									 consumed = parser.body_offt;
								 if (parser.parsed > 0
										 && parser.body_offt == 0
										 && parser.remaining > 0)
									 consumed = (ssize_t)parser.body_offt;
								 if (consumed != (ssize_t)parser.body_offt)
									 consumed = (ssize_t)parser.body_offt;
								 break;
						case CHUNK_SIZE:
								 if (old_body_offt < parser.body_offt)
									 consumed = parser.body_offt + (parser.r != 0 ? parser.parsed : 0);
								 if (consumed > (ssize_t)parser.body_offt
										 && parser.parsed == 0)
									 consumed = (ssize_t)parser.body_offt;
								 break;
						case CHUNK_CRLF:
								 consumed = parser.body_offt + parser.parsed;
								 break;
						case CHUNK_TRAILER:
						case CHUNK_DONE:
								 exit = 1;
								 consumed = parser.body_offt;
								 pbuf[consumed] = '\0';
								 break;
					}
					bread = 0;
					if (exit) break;
				} else {
					if (byte_to_read - bread > 0 ) byte_to_read -= bread;
					bread = 0;
				}
				// make room if needed
				uint64_t size = *(uint64_t*)(pbuf - 8); 
				if((uint64_t)(consumed + byte_to_read) > size){ 
					if (consumed + byte_to_read > MAX_BUFFER_CLIENT_RESPONSE) {
						free(pbuf - 8);
						fprintf(stderr,"(%s): response is bigger than 16Mib.\n",prog);
						return -1;
					}
					goto mem;
				}
				continue;
			}

			int r = handle_client_IO(ssl_client,ret); 
			if (r == 0) {//clean shutdown received	
				if (state.body == BODY_TILL_CLOSE) break; 
				if (state.body == BODY_FIXED_LENGTH) {
					size_t body_start = res.headers.h_size + 4;
					size_t recieved = consumed - body_start;
					if (recieved == (size_t)res.headers.content_length) break;

				}

				free(pbuf - 8);
				printf("receivd TLS_close_notify() before the end of the data\n");	
				return -1;
			}
			if (r == 1){
				consumed += bread;
				byte_to_read -= bread;
				bread = 0;
				// make room if needed
				uint64_t size = *(uint64_t*)(pbuf - 8); 
				if((uint64_t)(consumed + bread) > size) goto mem;
				continue;
			}
			if(r == 2){
				if (bread == byte_to_read) break;
				if (bread < byte_to_read){
					consumed += bread;
					byte_to_read -= bread;
					uint64_t size = *(uint64_t*)(pbuf - 8);
					if ((uint64_t)(consumed + byte_to_read) >= size) goto mem;
					continue;
				}
			} else {
				printf(	"in here\n"
						"consumed is %ld\n"
						"C-L is %ld\n"
						"r = %d\n",consumed,
						res.headers.content_length,
						r);

				free(pbuf - 8);
				return -1;
			}
mem:
			uint64_t size = *(uint64_t*)(pbuf - 8);
			unsigned char *n = realloc(pbuf - 8,8 + size + byte_to_read);
			if (!n) {
				fprintf(stderr,"(%s): not enough memory, aborting...",prog);
				free((unsigned char *)pbuf - 8);
				return -1;
			}
			// zero out the new mem
			memset(n + 8 + size,0,byte_to_read);
			pbuf = n + 8;
			*(uint64_t*)(pbuf - 8) = size + byte_to_read;
			continue;
		}
	} else {
		/*HTTP*/

		ssize_t r = 0;
		errno = 0;
		size_t req_size = strlen(req);
		ssize_t w = 0;
		while((r = write(sock_fd,&req[w],req_size)) == -1 
				|| r >= 0){
			if(r == -1 
					&& (errno == EAGAIN
						|| errno == EWOULDBLOCK)){
				if(wait_for_sock(sock_fd,POLLOUT,2000) == -1) {
					free(pbuf - 8);
					return 0;
				}
			} else if (r == (ssize_t)req_size){
				break;
			} else if (r > (ssize_t)0 && r < (ssize_t)req_size){
				req_size -= r;
				w += r;
				continue;
			} else {
				fprintf(stderr,"(%s): cannot send request to '%s'.\n",prog,URL);
				close(sock_fd);
				free(pbuf - 8);
				return -1;
			}
		}
		/*regular HTTP - not encripted*/
		errno = 0;
		int h = 0, h_size = 0;
		for (;;) {
			// make room if needed
			uint64_t size = *(uint64_t*)(pbuf - 8); 
			if((uint64_t)(consumed + byte_to_read) > size){ 
				if (consumed + byte_to_read > MAX_BUFFER_CLIENT_RESPONSE) {
					free(pbuf - 8);
					fprintf(stderr,"(%s): response is bigger than 16Mib.\n",prog);
					return -1;
				}
				goto http_mem;
			}
			// read response
			r = read(sock_fd,pbuf + consumed,byte_to_read);
			if (r > 0) {
				consumed += r;
				// check for header
				if(!h){
					h_size = header_end(pbuf,consumed);
					if (h_size == -1) {
						r = 0;
						if (consumed > MAX_RESPONSE_HEADER_SIZE) {
							fprintf(stderr,"(%s): header is bigger than 8 Kib.\n",prog);
							free(pbuf - 8);
							return -1;
						}
						continue;
					}

					h = 1;
					if(parse_h_response(pbuf,h_size,&res) == -1){
						free(pbuf - 8);
						return -1;
					}

					if (res.headers.content_length >= 0){
						if (res.headers.content_length > MAX_BODY_CLIENT_RESPONSE) {
							fprintf(stderr,"(%s): body is bigger than 16Mib.\n",prog);
							free(pbuf - 8);
							return -1;
						}
						state.body = BODY_FIXED_LENGTH;
					} else if (GET_SUPPORTED_TE(res.headers.tr_enco_type)){
						// Transfer-encoding
						state.body = BODY_CHUNKED;
						continue;
					}else{
						state.body = BODY_TILL_CLOSE;
						bread = 0;
						continue;
						//	if we reach here it means content lenght is absent,
						//	and is not even Transfer enconding scenario
					}
				}

				if (state.body == BODY_FIXED_LENGTH) {
					size_t body_offt = res.headers.h_size + 4;
					size_t body_recieved = consumed - body_offt;
					if (body_recieved == (size_t)res.headers.content_length) break;
					if (state.body == BODY_FIXED_LENGTH
							&& body_recieved > (size_t)res.headers.content_length) {
						free(pbuf - 8);
						return -1;
					}

					if (res.headers.content_length - body_recieved > 0)
						byte_to_read = res.headers.content_length - body_recieved;
					r = 0;
				} else {
					if (byte_to_read - bread > 0 ) byte_to_read -= bread;
					r = 0;
				}
				continue;
			}

			if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)){
				if (wait_for_sock(sock_fd,POLLIN,5000) < 0) {
					fprintf(stderr,"(%s): TIMEOUT waiting for to '%s'.\n",prog,URL);
					free(pbuf - 8);
					return -1;
				}
			} else if (r < 0 && errno == EINTR){
				continue;
			}else if (r < 0){
				free(pbuf - 8);
				printf("Error in reading bytes stream: %s.\n",strerror(errno));	
				return -1;
			}else if (r == 0) {
				if (state.body == BODY_TILL_CLOSE) break; 
				if (state.body == BODY_FIXED_LENGTH) {
					size_t body_start = res.headers.h_size + 4;
					size_t recieved = consumed - body_start;
					if (recieved == (size_t)res.headers.content_length) break;

				}

				free(pbuf - 8);
				printf("receivd EOF before the end of the data\n");	
				return -1;
			}
			continue;
http_mem:
			unsigned char *n = realloc(pbuf - 8,8 + size + byte_to_read);
			if (!n) {
				fprintf(stderr,"(%s): not enough memory, aborting...",prog);
				free(pbuf - 8);
				return -1;
			}

			*(uint64_t*) n= size + byte_to_read;
			pbuf = n + 8;
		}
	}

	/*here we have the response*/
	printf("recieved %ld bytes in the response\n",consumed ? consumed : (ssize_t)bread);
	printf("content:\n");
	int i = 0;
	for(i = res.headers.h_size+4; i < consumed;i++){
		//		if (pbuf[i] < 0x20)
		//printf("\\%o",pbuf[i]);
		//else
		//	printf("\\%o",pbuf[i]);
	}
	if (i == consumed) 
		printf("\033[0;32mSUCCESS\033[0;m\n");
	else
		printf("\033[0;31mFAILED\033[0;m\n");
	free(pbuf - 8);
	return 0;
}

static int header_end(unsigned char *buf, size_t buf_size)
{
	if (buf_size < 4) return -1;
	ssize_t c = -1; 
	while (c < (ssize_t)buf_size){ 
		if (((size_t)c + 4) > buf_size) return -1;

		if ((buf)[c] == '\r'
				&& (buf)[c+1] == '\n'
				&& (buf)[c+2] == '\r'
				&& (buf)[c+3] == '\n') break;
		c++; 
	} 
	return c;
}

#if 0
static int http_complete_message(unsigned char *buf, size_t buf_size,struct http_state_m *state)
{
	if (!h && ret == 1){
		/*check if we have a complete header*/
		if (index + bread < BASE_BUFFER_CLIENT_RESPONSE) {
			index += bread;
			continue;
		}else{
			uint64_t size = *(uint64_t*)(pbuf - 8);
			unsigned char *n = realloc(pbuf - 8,8 + size + BASE_BUFFER_CLIENT_RESPONSE );
			if (!n) {
				fprintf(stderr,"(%s): not enough memory, aborting...",prog);
				free((unsigned char *)pbuf - 8);
				return -1;
			}

			pbuf = n + 8;
			*(uint64_t*)(pbuf - 8) = size + BASE_BUFFER_CLIENT_RESPONSE;
			index += bread;
			continue;
		}
	}else if(!h && h_size > 0) {
		h = 1;
		printf("Header is \n%.*s\n",h_size,pbuf);
		/*-- PARSE HEADER RESPONSE --*/

		if (res.headers.tr_enco_type == 0 
				&& res.headers.content_length == 0) { 
			index += bread;
			break;
		}

		if (res.headers.content_length){
			if (bread > (res.headers.h_size + 4)){
				/*you read some of the body already*/
				byte_to_read = res.headers.content_length - (bread - (res.headers.h_size + 4)); 
			} else {
				byte_to_read = res.headers.content_length;
			}
			index += (ssize_t)bread;
			continue;
			if (res.headers.content_length == bread) {
				index += bread;
				break;
			} else if ((ssize_t)res.headers.content_length < bread 
					&& res.headers.content_length + h_size + 4 == bread) {
				index += bread;	
				break;
			}
		} else if (GET_SUPPORTED_TE(res.headers.tr_enco_type)){
			if (IS_TE_GZIP(res.headers.tr_enco_type)){} /*TODO GZIP chunked*/

			/*regular chunked encoding*/
		}
	}
}
#endif
