#ifndef _RESPONSE_H_
#define _RESPONSE_H_


#include <stdint.h>
#include <errno.h>
#include "request.h"
#include "load.h"
#include "http_cli.h"

#define STD_PTC "HTTP/1.1"
#define STD_LEN_PTC 9
#define STD_LEN_HTTP2 7 
#define STD_BDY_CNT 8192
#define STD_HD_L 1024
#define SECONDS_IN_A_DAY (60 * 60 * 24)
#define BAD_REQ_MES "{\"error\": \"Bad request\",\"message\": \"Request body could not be read properly.\"}"
#define SERVER_ER_MES "{\"error\": \"Server internal error\",\"message\": \"contact assistance@artech.com .\"}"
#define ALLOWED_METHODS "GET, POST, OPTIONS"

#define OPTIONS_RESPONSE 		3855 	/*00001111 00001111*/
#define BAD_REQ_RESPONSE 		7 	/*00000000 00000111*/
#define NOT_FOUND_RESPONSE 		15 	/*00000000 00001111*/
#define OK_GET_RESPONSE 		23 	/*00000000 00010111*/
#define OK_GET_RESPONSE_BODY		32791 	/*10000000 00010111*/
#define OK_POST_RESPONSE	 	103 	/*00000000 01100111*/
#define OK_CREATED_POST_RESPONSE 	55 	/*00000000 00110111*/
#define SERVER_ERROR 			32768 	/*1000 0000 0000 0000*/


#define MAX_RESPONSE_HEADER_SIZE (1024*8) /*8 Kib*/
#define BASE_BUFFER_CLIENT_RESPONSE 1024*64 /*64 Kib*/
#define MAX_BODY_CLIENT_RESPONSE (1024*1000*16) /*16Mib*/

/*we allow a max of 16.0078 Mib data to be reacieved for the Wser client*/
#define MAX_BUFFER_CLIENT_RESPONSE MAX_RESPONSE_HEADER_SIZE + MAX_BODY_CLIENT_RESPONSE 

struct Header{
	char protocol_vs[STD_LEN_PTC];
	char reason_phrase[MIN_HEAD_FIELD];
	char date[MIN_HEAD_FIELD];
	char cont_type[MIN_HEAD_FIELD];
	char connection[MIN_HEAD_FIELD];
	char keep_alive[MIN_HEAD_FIELD]; /*only for HTTP 1.1*/
	/*fields for OPTIONS responses*/
	char access_control_allow_origin[MIN_HEAD_FIELD];
	char access_control_allow_methods[MIN_HEAD_FIELD];
	char access_control_allow_headers[MIN_HEAD_FIELD];
	long content_length;
	uint32_t access_control_max_age; 
	uint16_t status;
	//transfer enconding type 0 == there is no transfer-encoding
	uint8_t tr_enco_type;
	int h_size;
};

struct Body {
	char content[STD_BDY_CNT];	
	char *d_cont;
	size_t size;
};

struct Response{
	struct Header headers;
	char header_str[STD_HD_L];
	struct Body body;
	size_t sent; /* bytes already sent by write_cli_sock */
};



int generate_response(struct Response *res, int status, struct Content *cont, struct Request *req,int gzip);
void clear_response(struct Response *res);

/*Wser client method*/
int parse_h_response(unsigned char *pbuf, size_t h_size, struct Response *res);
int parse_chunked_body(unsigned char *chunk,size_t size, struct Chunk_parser *parser);
#endif
