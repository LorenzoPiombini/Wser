#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include "response.h"
#include "default.h"

static char prog[] = "Wser";
static int set_up_headers(struct Header *headers, int status, size_t body_size);
static void set_status_and_phrase(struct Header *headers, uint16_t status);
static char *create_response_message(struct Response *res, int status, struct Content *cont, struct Request *req, int gzip);
static int parse_body(struct Content *cont, struct Response *res);
static int not_found_header(char *header, struct Request *req, struct Response *res, struct Content *cont);
static int bad_request_header(char *header,struct Content *cont);
static int moved_permanently_header(char *header,struct Request *r);
static int options_response_header(char *header,int status);
static int server_error_header(char *header);
static char *month_parser(int month);
static char *day_parser(int day);
static char *second_parser(int second);
static char *date_formatter();
static int parse_h_res_status_code(char *pbuf,size_t h_size);
static long get_chunk_size(unsigned char *chunk, size_t size, int *chunk_size_len,struct Chunk_parser *parser);
static int get_chunk(unsigned char *chunk,unsigned char *p,size_t size);

int generate_response(struct Response *res, int status, struct Content *cont, struct Request *req,int gzip){
	char *h = create_response_message(res,status,cont,req,gzip);
	if (!h) return -1;

	snprintf(res->header_str, sizeof(res->header_str), "%s", h);
    res->sent = 0;
	if(cont && status != 301 && status != 500 && (req->method != OPTIONS || status != 200)){
        if(parse_body(cont,res) == -1) return -1;
    } else if(status == 400 && !cont){
        memcpy(res->body.content, BAD_REQ_MES, sizeof(BAD_REQ_MES) - 1);
        res->body.size = sizeof(BAD_REQ_MES) - 1;
    }
    if(req->method == HEAD) res->body.size = 0;

	return 0;
}

void clear_response(struct Response *res)
{
	if(res->body.d_cont) free(res->body.d_cont);

	memset(res,0,sizeof(struct Response));
}

static char *create_response_message(struct Response *res, int status, struct Content *cont, struct Request *req, int gzip)
{
	if(set_up_headers(&res->headers,status,cont == NULL ? 0 :cont->size) == -1) return NULL;
	static char h[STD_HD_L] = {0};

	switch(status){
	case 404:
		if(not_found_header(h,req,res,cont != NULL ? cont : NULL) == -1) return NULL;
		return h;
	case 400:
		if(bad_request_header(h,cont) == -1) return NULL;
		return h;
	case 301:
		if(moved_permanently_header(h,req) == -1) return NULL;
		return h;
	case 500:
		if(server_error_header(h) == -1) return NULL;
        memcpy(res->body.content, SERVER_ER_MES, sizeof(SERVER_ER_MES) - 1);
        res->body.size = sizeof(SERVER_ER_MES) - 1;
        return h;
	default:
		break;
	}

	if(req->method == OPTIONS){
		if(options_response_header(h,status) == -1) return NULL;

		return h;
	}
/*
	if(strstr(req->resource,".js") || 
				strstr(req->resource, ".css")){
		if(strncmp(res->headers.protocol_vs,DEFAULT,STD_LEN_PTC) == 0){
			if(snprintf(h,1024,"%s %u %s\r\n"\
					"%s: %s\r\n"\
					"%s: %s\r\n"\
					"%s: %ld\r\n"\
					"%s: %s\r\n"\
					"%s: %s\r\n"\
					"\r\n",res->headers.protocol_vs, res->headers.status, res->headers.reason_phrase,
					"Date", res->headers.date,
					"Content-Type",req->cont_type,
					"Content-Length",(cont ? cont->size : 0),
					"Connection",res->headers.connection,
					"Cache-Control","max-age=10800") == -1){

			return NULL;
			}
		}else if(strncmp(res->headers.protocol_vs,HTTP2,STD_LEN_HTTP2) == 0){
			if(snprintf(h,1024,"%s %u %s\r\n"\
						"%s: %s\r\n"\
						"%s: %ld\r\n"\
						"%s: %s\r\n"\
						"\r\n", res->headers.protocol_vs, res->headers.status, res->headers.reason_phrase,
						"Date", res->headers.date,
						"Content-Length",(cont ? cont->size : 0),
						"Content-Type",req->cont_type) == -1){
				return NULL;
			}
		}

	}else{
	*/
		if(strncmp(res->headers.protocol_vs,DEFAULT,STD_LEN_PTC) == 0){
			if(gzip){
				if(snprintf(h,1024,"%s %u %s\r\n"\
							"%s: %s\r\n"\
							"%s: %s\r\n"\
							"%s: %s\r\n"\
							"%s: %s\r\n"\
							"%s: %s\r\n"\
							"%s: %zu\r\n"\
							"%s: %s\r\n"\
							"\r\n",res->headers.protocol_vs, res->headers.status, res->headers.reason_phrase,
							"Date", res->headers.date,
							"Content-Type",req->cont_type,
							"Content-Encoding","gzip",
							"Vary","Accept-Encoding",
							"Cache-Control", "no-cache",
							"Content-Length",cont->size,
							"Connection","close") == -1){
					return NULL;
				}

			}else{
				if(snprintf(h,1024,"%s %u %s\r\n"\
							"%s: %s\r\n"\
							"%s: %s\r\n"\
							"%s: %ld\r\n"\
							"%s: %s\r\n"\
							"\r\n",res->headers.protocol_vs, res->headers.status, res->headers.reason_phrase,
							"Date", res->headers.date,
							"Content-Type",req->cont_type,
							"Content-Length",(cont ? cont->size : 0),
							"Connection",res->headers.connection) == -1){

					return NULL;
				}
			}
		}else if(strncmp(res->headers.protocol_vs,HTTP2,STD_LEN_HTTP2) == 0){
			if(snprintf(h,1024,"%s %u %s\r\n"\
						"%s: %s\r\n"\
						"%s: %ld\r\n"\
						"%s: %s\r\n"\
						"\r\n", res->headers.protocol_vs, res->headers.status, res->headers.reason_phrase,
						"Date", res->headers.date,
						"Content-Length",(cont ? cont->size : 0),
						"Content-Type",req->cont_type) == -1){
				return NULL;
			}
		}
		/*}*/
		return h;
}


static int set_up_headers(struct Header *headers, int status, size_t body_size)
{
	set_status_and_phrase(headers,(uint16_t)status);
	strncpy(headers->protocol_vs,STD_PTC,STD_LEN_PTC);

	if(status > 400 || status < 203){ 
		char *date = date_formatter();
		if(!date) return -1;
		strncpy(headers->date,date,50); 
		strncpy(headers->connection,"close",50);
	}

	if (body_size > 0) headers->content_length = body_size;

	return 0;
}

static int parse_h_res_status_code(char *pbuf,size_t h_size)
{
	if (h_size < 13) return -1; 
	if (memcmp(pbuf,"HTTP/1.1",8) != 0) return -1;
	char *sc = pbuf + 9;
	int a = (sc[0] - '0') * 100 + (sc[1] - '0') * 10 + (sc[2] - '0'); 
	return a; 
}

// TODO:
// this should do all the parsing job
// if the chunk is complete then you consolidate the chunk in the main buffer
// if the chunk is not complete should return that info to the caller
// and the caller can loop or whatever needs to do!
// the issue:
//			* the fragment can be anywhere, 
//				- the number that tell us how many byte the chunk is,
//					can be broken-up in  different SSL_read_ex() or read()
//				- the chunked data can be across different read aswell. 
//              
//		parse_chunked_body() needs to account for all this
//
	/*you have a number of bytes from the network*/
	//you need to look for either:
	/* (CRLF == "\r\n")
			 chunked-body   = *chunk
				               last-chunk
						       trailer-section
							   CRLF

		where chunk is
			 chunk   = chunk-size [ chunk-ext ] CRLF
                      chunk-data CRLF

		chunk-size     = 1*HEXDIG
		last-chunk     = 1*("0") [ chunk-ext ] CRLF

		chunk-data     = 1*OCTET ; a sequence of chunk-size octets
	 */

int parse_chunked_body(unsigned char *chunk,
						size_t size, 
						struct Chunk_parser *parser)
{
	
	if(!chunk) return -1;

	unsigned char *p = chunk;
	unsigned char *cc = chunk;

	size_t i = 0,j = 0;
	while (i < size){
		int chunk_size_len = 0;
		long s = 0;
		if (parser->state == CHUNK_SIZE
				&&  parser->parsed >= 3) {
			int b = 0 - (parser->parsed -1 );
			s = get_chunk_size(p + b , parser->parsed,&chunk_size_len,parser);
			if (s == -1) return -1;
			if (s == -2) {
				parser->state = CHUNK_SIZE;
				parser->body_offt += j;
				return 0;	
			}
			if (s == -3) {
				int b = 0 - (parser->parsed - 1 );
				s = get_chunk_size(p + b ,parser->parsed,&chunk_size_len,parser);

				if (s == -1) return -1;
				if (s == -2) return -1;
				if (s == -3) return -1;
			}
			parser->chunk_size =  (size_t) s;
			i += (size_t)chunk_size_len;
			parser->parsed = 0;
			if (s == 0){
				parser->state = CHUNK_DONE;
				parser->remaining = 0;
				parser->body_offt += j;
				return 0;
			} 
			parser->state = CHUNK_NEED_MORE;
		}
		if (parser->state == CHUNK_CRLF) {
				if (parser->parsed == 0) {
					if (size - i == 0) return 0;

					if (p[i] != '\r') return -1;
					parser->r = p[i];

					i++;
					parser->parsed = 1;
				} else {
					i += parser->parsed;
					if (size + parser->parsed == 2) {
						if(parser->r == '\r' 
								&& p[i] == '\n'){
							parser->parsed = 0;
							parser->state = CHUNK_SIZE;
							parser->remaining = 0;
							parser->r = parser->n = 0;
							memset(cc+ j, 0, 2);
							return 0;
						}
					}
				}
				if (size -i == 0) return 0;
				if (p[i] != '\n') return -1;
				
				i++;
				parser->parsed = 0;
				parser->state = CHUNK_SIZE;
				parser->remaining = 0;
				continue;
		}

		if (parser->state != CHUNK_NEED_MORE) {
			s = get_chunk_size(p + i ,size - i,&chunk_size_len,parser);
			if (s == -1) return -1;
			if (s == -2) {
				parser->state = CHUNK_SIZE;
				parser->body_offt += j;
				return 0;	
			}

			if (s == -3) {
				int b = 0 - (parser->parsed - 1 );
				s = get_chunk_size(p + b ,parser->parsed,&chunk_size_len,parser);

				if (s == -1) return -1;
				if (s == -2) return -1;
				if (s == -3) return -1;
			}
			parser->chunk_size =  (size_t) s;
			i += (size_t)chunk_size_len;
			parser->parsed = 0;
		} 

		if (parser-> state != CHUNK_NEED_MORE && s == 0){
			parser->state = CHUNK_DONE;
			parser->parsed = 0;
			parser->n = parser->r = 0;
			parser->remaining = 0;
			parser->body_offt += j;
			return 0;
		} 


		int already_need_more = parser->state == CHUNK_NEED_MORE;
		if (already_need_more) {
			if (parser->remaining <=  size){
				i += parser->remaining;
				j += parser->remaining;

				//if (get_chunk(chunk + j, p + i,parser->remaining ) == -1){
				//TODO
				//}

				if (size - parser->remaining >= 2){
					i += 2;
					memmove(cc + j, p + i, size - parser->remaining);
					parser->state = CHUNK_SIZE;
					parser->parsed = 0;
					parser->n = parser->r = 0;
					parser->remaining = 0;
					i -= 2;
					size -= 2;
					continue;
				} else {
					parser->state = CHUNK_CRLF;
					parser->body_offt += j;
					parser->remaining = 0;
					return 0;
				}
			} else {
				parser->state = CHUNK_NEED_MORE;
				parser->remaining -=  size;
				parser->body_offt += size;
				return 0;
			}
		}

		if (parser->chunk_size > size
				|| parser->chunk_size + i > size){

			parser->state = CHUNK_NEED_MORE;
			parser->remaining = (size_t) parser->chunk_size - ((size > i) ? size - i  : 0);
			parser->parsed = 0;

			// get chunk only if size is not 0
			// or i  < size)
			if (size > i &&
					size - i > 0) {
				if (get_chunk(cc + j,p + i,size - i) == -1){
				//TODO
				}
				j += (size - i);
				memset(cc + j, 0,chunk_size_len);
				parser->body_offt += j;
			}
			
			memset(cc + j, 0,chunk_size_len);
			return 0;	
		}

		if (get_chunk(cc + j, p + i,parser->chunk_size) == -1){
			//TODO
		}

		j += parser->chunk_size;
		i += parser->chunk_size;

		// consolidate the memory
		memmove(cc + j,
				p + chunk_size_len  + parser->chunk_size,
				size - (size_t)((p + chunk_size_len  + parser->chunk_size)-cc));

		if (size - i == 0) {
			parser->state = CHUNK_CRLF;
			parser->parsed = 0;
			parser->body_offt += j;
			return 0;
		}

		// after memory consolidation, we can disregard 
		// the chunk_size_len
		i = j;
		if (p[i] != '\r'){ 
			if (size > i) {
				if (size - i > 0) return -1;
			}
					
			parser->state = CHUNK_CRLF;
			parser->parsed = 0;
			parser->body_offt += j;
			return 0;
		}

		i++;

		if (size - i == 0) {
			parser->state = CHUNK_CRLF;
			parser->parsed = 1;
			parser->body_offt += j;
			memset(cc + j + parser->parsed,
					0,
					size - (chunk_size_len + parser->chunk_size));
			return 0;
		}

		if (p[i] != '\n') {
			parser->state = CHUNK_CRLF;
			parser->parsed = 1;
			parser->body_offt += j;
			return 0;
		}

		i++;
		parser->state = CHUNK_SIZE;
		parser->parsed = 0;
		if (size > (chunk_size_len + 2 + parser->chunk_size)){
				memmove(cc + j,
					p +  2 + parser->chunk_size,
					size - (size_t)((p +  2 + parser->chunk_size) - cc));
				memset(cc + j + (size - (size_t)(parser->chunk_size + 2 + chunk_size_len)),
						0,
						chunk_size_len + 2);
				parser->body_offt += j;
				i = j;
				cc += j;
				p = cc;
				i = j = 0;
				continue;
		} else if (size ==(chunk_size_len + 2 + parser->chunk_size)){
			memset(cc + j,0 , 2);
			parser->n = parser->r = 0;	
			parser->body_offt += j;
			return 0;
		}

	}

	parser->body_offt += j;
	return 0;
}
static long get_chunk_size(unsigned char *chunk, size_t size, int *chunk_size_len,struct Chunk_parser *parser)
{

	unsigned char *p, *n_start;
	n_start = p = chunk;
	size_t pos = 0;
	size += parser->parsed;
	while(  pos < size
			&& isxdigit(*p)){
		p++;
		pos++;
	}

	if (pos == size){
		parser->parsed += pos;
		return -2; //NEED_MORE
	}

	if ((*p != '\r' && *p != '\n') && pos == 0) return -1; //ERROR
	if ((size - pos) < 2){ 
		parser->parsed += pos;
		return -2; //NEED_MORE
	}

	if(parser->parsed == 0){
		if (*p == '\r') {
			if (*(p + 1) == '\n') goto get_size;
			parser->r = (char)*p;
			parser->parsed++;	
			parser->parsed += pos;
			return -2;
		}

		if (*(p + 1) == '\n') {
			parser->parsed++;
			parser->n = (char)*p;
			return -3;
		}
		if (isxdigit(*(p - 1))) {
			parser->parsed++;
			return -2;
		}
		return -1; //ERROR
	}

	if(parser->parsed > 0){
		if (!parser->r && *p == '\r') {
			if (*(p + 1) == '\n') goto get_size;
			parser->r = '\r';
			parser->parsed++;
			parser->parsed += pos;
			return -2;
		}

		if ((parser->r && !parser->n) && *p == '\n') {
			parser->parsed++;
			return -3;
		}

		//let see
	}

get_size:
	int n_size = (int)(p - chunk);
	*chunk_size_len = n_size +2;

	char n[n_size+1];
	memset(n,0,n_size+1);
	memcpy(n,n_start,n_size);

	errno = 0;
	long bytes = strtol(n,NULL,16);
	if (bytes < 0 || (errno == EINVAL || errno == ERANGE)) {
		fprintf(stderr,"(%s): cannot  read chuncked size value\n",prog);
		return -1;
	}

	return bytes;

}
// consilidate the chunk in the buffer
static int get_chunk(unsigned char *chunk, unsigned char *p,size_t size)
{
	return memmove(chunk,p,size) == NULL ? -1 : 0;
}

/*
 * @pbuf: response buffer
 * @h_size: response header size 
 * @res: Response
 *
 * */
int parse_h_response(unsigned char *pbuf, size_t h_size, struct Response *res)
{
	char cl_name[] = "Content-Length:";
	char cl_name_sm[] = "content-length:";
	char te_name[] = "Transfer-Encoding:";
	char te_name_sm[] = "transfer-encoding:";
	char gz_name[] = "gzip";
	char ck_name[] = "chunked";

	if (h_size > MAX_RESPONSE_HEADER_SIZE) {
		fprintf(stderr,"(%s): response to big or malformed\n",prog);
		return -1;
	}

	int status_code = -1;
	if((status_code = parse_h_res_status_code((char*)pbuf,h_size)) == -1){
		fprintf(stderr,"(%s): response to big or malformed\n",prog);
		return -1;
	}

	switch(status_code){
		default : 
			res->headers.status = (uint16_t) status_code;
			break;
		case 100:
		case 101:
		case 204:
		case 205:
		case 304:
			res->headers.status = (uint16_t) status_code;
			return 0;
	}

	res->headers.h_size = h_size;
	char *te = memmem(pbuf,h_size,te_name,sizeof(te_name)-1);
	char *te_small = memmem(pbuf,h_size,te_name_sm,sizeof(te_name_sm)-1);
	if(te && te_small) return -1;

	char *cl = memmem(pbuf,h_size,cl_name,sizeof(cl_name)-1);
	char *cl_small = memmem(pbuf,h_size,cl_name_sm,sizeof(cl_name)-1);
	if (cl && cl_small) return -1;
	if ((!cl && !te)
			&& (!cl_small && !te_small)){
		res->headers.content_length = -1;
		return 0;
	}

	if ((cl && te)
			|| (cl && te_small)
			|| (cl_small && te_small)
			|| (cl_small && te)) {
		fprintf(stderr,"(%s): malformed response\n",prog);
		return -1;
	}
	if (te || te_small) {
		res->headers.tr_enco_type |= 0x01;
		res->headers.content_length = -1;
		int i = 0, comma = 0;
		if (te) {
			te += 18;
			if (*te == ' ') te++;
			while (te[i] 
					&& te[i] != '\r'
					&& te[i] != '\n') {
				if (te[i] == ',') comma = 1;
				i++;
			}
		} else if (te_small){
			te_small += 18;
			if (*te_small == ' ') te_small++;
			while (te_small[i] 
					&& te_small[i] != '\r'
					&& te_small[i] != '\n') {
				if (te_small[i] == ',') comma = 1;
				i++;
			}
		}
		if(comma){

			/*TODO multiple values*/
		}
		if ((size_t)i == sizeof(gz_name)-1
				&& memcmp(te ? te : te_small,"gzip",i) == 0) {
			res->headers.tr_enco_type |= TE_GZIP;
			return 0;
		}
		if ((size_t)i == sizeof(ck_name) -1
				&& memcmp(te ? te : te_small,"chunked",i) == 0) {
			res->headers.tr_enco_type |= TE_CHUNKED;
			return 0;
		}
		// we do not support other transfer encoding
		fprintf(stderr,"(%s) transfer encoding type not supported\n",prog);
		return -1;	
	}

	if (cl || cl_small) {
		int n_len = 0;
		if(cl){
			cl += 15;
			// look for other istance in the header to see 
			// if the header is valid
			int remain_h = h_size - ((unsigned char*)cl - pbuf);
			char *other_cl = memmem(cl,remain_h,cl_name,sizeof(cl_name)-1);
			if(other_cl) return -1;
			while (*cl == ' ') cl++;
			int n_start = n_len;
			while (isdigit((unsigned char)cl[n_len])) n_len++;
			if(n_start == n_len) return -1;

			while (cl[n_len] == ' ' 
					|| cl[n_len] == '\t') n_len++;
			if (cl[n_len] != '\r' || cl[n_len + 1] != '\n') return -1;

		} else if (cl_small){
			cl_small += 15;
			// look for other istance in the header to see 
			// if the header is valid
			int remain_h = h_size - ((unsigned char*)cl_small - pbuf);
			char *other_cl_small = memmem(cl_small,remain_h,cl_name_sm,sizeof(cl_name_sm)-1);
			if (other_cl_small) return -1;

			while (*cl_small == ' ') cl_small++;
			int n_start = n_len;
			while (isdigit((unsigned char)cl_small[n_len])) n_len++;
			if(n_start == n_len) return -1;

			while (cl_small[n_len] == ' ' 
					|| cl_small[n_len] == '\t') n_len++;
			if (cl_small[n_len] != '\r' || cl_small[n_len + 1] != '\n') return -1;

		}
		char num[n_len+1];	
		memset(num,0,n_len+1);
		memcpy(num,cl ? cl : cl_small,n_len);

		// convert the number;
		errno = 0;
		long c_len = strtol(num,NULL,10);
		if (c_len < 0 || (errno == EINVAL || errno == ERANGE)) {
			fprintf(stderr,"(%s): cannot convert Content-Length value\n",prog);
			return -1;
		}
		if (c_len > MAX_BUFFER_CLIENT_RESPONSE) { 
			fprintf(stderr,"(%s): response too big or malformed\n",prog);
			return -1;
		}

		res->headers.content_length = (uint32_t)c_len;
		return 0;
	}

	return 0;
}
static void set_status_and_phrase(struct Header *headers, uint16_t status)
{
	switch(status){
		case 100:
			headers->status = status;
			strncpy(headers->reason_phrase,"Continue",50);
			break;
		case 101  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Switching Protocols",50);
			break;
		case 200:   
			headers->status = status;
			strncpy(headers->reason_phrase,"OK",50);
			break;
		case 201:
			headers->status = status;
			strncpy(headers->reason_phrase,"Created",50);
			break;
		case 202  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Accepted",50);
			break;

		case 203  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Non-Authoritative Information",50);
			break;

		case 204  :
			headers->status = status;
			strncpy(headers->reason_phrase,"No Content",50);
			break;

		case 205  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Reset Content",50);
			break;

		case 206  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Partial Content",50);
			break;

		case 300  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Multiple Choices",50);
			break;

		case 301  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Moved Permanently",50);
			break;

		case 302  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Found",50);
			break;

		case 303  :
			headers->status = status;
			strncpy(headers->reason_phrase,"See Other",50);
			break;

		case 304  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Not Modified",50);
			break;

		case 305  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Use Proxy",50);
			break;

		case 307  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Temporary Redirect",50);
			break;

		case 400  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Bad Request",50);
			break;

		case 401  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Unauthorized",50);
			break;

		case 402  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Payment Required ",50);
			break;

		case 403  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Forbidden",50);
			break;

		case 404  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Not Found",50);
			break;

		case 405  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Method Not All",50);
			break;

		case 406  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Not Acceptabl",50);
			break;

		case 407  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Proxy Authen",50);
			break;

		case 408  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Request Tim",50);
			break;

		case 409  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Conflict",50);
			break;

		case 410  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Gone",50);
			break;

		case 411  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Length R",50);
			break;

		case 412  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Precond",50);
			break;

		case 413  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Payloa",50);
			break;

		case 414  :
			headers->status = status;
			strncpy(headers->reason_phrase,"URI T",50);
			break;

		case 415  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Unsupported Media Type",50);
			break;

		case 416  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Range Not Satisfiable",50);
			break;

		case 417  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Expectation Failed",50);
			break;

		case 426  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Upgrade Required",50);
			break;

		case 500  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Internal Server Error",50);
			break;

		case 501  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Not Implemented",50);
			break;

		case 502  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Bad Gateway",50);
			break;

		case 503  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Service Unavailable",50);
			break;

		case 504  :
			headers->status = status;
			strncpy(headers->reason_phrase,"Gateway Timeout",50);
			break;

		case 505  :
			headers->status = status;
			strncpy(headers->reason_phrase,"HTTP Version Not Supported",50);
			break;

		default:
			break;
	}
}

static int parse_body(struct Content *cont, struct Response *res)
{
	if(cont->size < STD_BDY_CNT){
		if(cont->cnt_dy)
			memcpy(res->body.content,cont->cnt_dy,cont->size);
		else
			memcpy(res->body.content,cont->cnt_st,cont->size);

		res->body.size = cont->size;
		return 0;
	}

	res->body.d_cont = calloc(cont->size+1,sizeof(char));
	if(!res->body.d_cont) return -1;

	memcpy(res->body.d_cont,cont->cnt_dy,cont->size);
	res->body.size = cont->size;

	return 0;
}
static int not_found_header(char *header, struct Request *req, struct Response *res, struct Content *cont)
{
	(void)req;
	size_t size = cont ? cont->size : sizeof(NOT_FOUND) - 1;
	if(!cont){
		memcpy(res->body.content, NOT_FOUND, size);
		res->body.size = size;
	}
	int n = snprintf(header, STD_HD_L,
			"HTTP/1.1 404 Not Found\r\nDate: %s\r\nContent-Type: text/html\r\n"
			"Content-Length: %zu\r\nConnection: close\r\n\r\n", res->headers.date, size);
	return n < 0 || n >= STD_HD_L ? -1 : 0;
}

static int bad_request_header(char *header,struct Content *cont)
{
	if(snprintf(header,1024,"%s %d %s\r\n"\
				"Content-Type: %s\r\n"\
				"Content-Length: %ld\r\n\r\n","HTTP/1.1", 400, "Bad request",
				"application/json",
				cont == NULL ? strlen(BAD_REQ_MES) : cont->size) == -1){
		fprintf(stderr,"(%s): cannot form BAD RESPONSE.",prog);
		return -1;
	}
	return 0;
}

static int server_error_header(char *header){
	if(snprintf(header,1024,"%s %d %s\r\n"\
				"Content-Type: %s\r\n"\
				"Content-Length: %ld\r\n\r\n","HTTP/1.1", 500, "Internal Server Error",
				"application/json",strlen(SERVER_ER_MES)) == -1){
		fprintf(stderr,"(%s): cannot form 500 RESPONSE.",prog);
		return -1;
	}
	return 0;
}

static int moved_permanently_header(char *header,struct Request *r)
{
	if(snprintf(header,1024,"HTTP/1.1 301 Moved Permanently\r\n"\
				"Location: %s%s\r\n"\
				"Content-Length: 0\r\n"\
				"Connection: close\r\n\r\n",REDIRECT_DEFAULT_DOMAIN,r->resource) == -1){
		fprintf(stderr,"(%s): cannot form 301 response.",prog);
		return -1;
	}
	return 0;
}

static int options_response_header(char *header, int status)
{
	char *mess = "Response";
	if(status == 200) mess = "OK";
	if(snprintf(header,1024,"%s %d %s\r\n"\
				"Access-Control-Allow-Origin: %s\r\n"\
				"Access-Control-Allow-Methods: %s, %s\r\n"\
				"Access-Control-Allow-Headers: %s\r\n"\
				"Access-Control-Max-Age: %u\r\n"\
				"Content-Length: 0\r\n\r\n",
				"HTTP/1.1", status,mess,
				ORIGIN_DEF,"GET","OPTIONS",
				"Content-type",SECONDS_IN_A_DAY) == -1){
		fprintf(stderr,"(%s): cannot form BAD RESPONSE.",prog);
		return -1;
	}
	return 0;
}

static char *date_formatter()
{
	static char date [50] = {0};

	time_t t =0;
	if((t = time(NULL)) == -1) return NULL;
	struct tm *d = gmtime(&t);
	if(!d) return NULL;


	if(snprintf(date,50,"%s, %02d %s %d %02d:%02d:%s GMT",day_parser(d->tm_wday),
				d->tm_mday,month_parser(d->tm_mon), d->tm_year + 1900,
				d->tm_hour,d->tm_min,second_parser(d->tm_sec)) == -1) return NULL;

	return date;

}

static char *day_parser(int day)
{
	switch(day){
		case 0: return "Sun";
		case 1: return "Mon";
		case 2: return "Tue";
		case 3: return "Wed";
		case 4: return "Thu";
		case 5: return "Fri";
		case 6: return "Sat";
		default: return NULL;
	}
}
static char *month_parser(int month)
{
	switch(month){
		case 0: return "Jan";
		case 1: return "Feb";
		case 2: return "Mar";
		case 3: return "Apr";
		case 4: return "May";
		case 5: return "Jun";
		case 6: return "Jul";
		case 7: return "Aug";
		case 8: return "Sep";
		case 9: return "Oct";
		case 10: return "Nov";
		case 11: return "Dec";
		default: return NULL;
	}

}
static char *second_parser(int second)
{
	switch(second){
		case 0 : return "00";
		case 1 : return "01";
		case 2 : return "02";
		case 3 : return "03";
		case 4 : return "04";
		case 5 : return "05";
		case 6 : return "06";
		case 7 : return "07";
		case 8 : return "08";
		case 9 : return "09";
		default:
				 {
					 static char num [3] = {0};
					 if(snprintf(num,3,"%d",second) == -1 ) return NULL;
					 return num;
				 }
	}
}
