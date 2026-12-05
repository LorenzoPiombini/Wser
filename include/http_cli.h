#ifndef _HTTP_H_ 
#define _HTTP_H_ 

enum body_mode{
	BODY_NONE,
	BODY_FIXED_LENGTH,
	BODY_CHUNKED,
	BODY_TILL_CLOSE
};

/*Transfer-Encoding*/
enum chunk_state{
	CHUNK_SIZE,
	CHUNK_DATA,
	CHUNK_CRLF,
	CHUNK_TRAILER,
	CHUNK_DONE
};

enum tran_en_type {
	TE_NONE =		0x01,
	TE_GZIP =		0x01,
	TE_CHUNKED =	0x02,
	TE_COMPRESS =	0x03,
	TE_DEFLATE =	0x08,
};

struct Chunck_parser{
	enum chunk_state state;
	size_t chunk_size;
	size_t remaining;
	size_t parsed;
};


int perform_http_request(char *URL, char *req, char **body,int options);
#endif
