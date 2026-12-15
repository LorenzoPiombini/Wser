#ifndef _HTTP_H_ 
#define _HTTP_H_ 

enum body_mode{
	BODY_NONE,
	BODY_FIXED_LENGTH,
	BODY_CHUNKED,
	BODY_TILL_CLOSE
};



#define GET_SUPPORTED_TE(n) (((uint32_t)n) & 0x03)
#define IS_TE_GZIP(n) (((uint32_t)n) & 0x01)

enum tran_en_type {
	TE_NONE =		0x00,
	TE_GZIP =		0x01,
	TE_CHUNKED =	0x02,
	TE_COMPRESS =	0x04, // not supported
	TE_DEFLATE =	0x08  // not supported
};

/*Transfer-Encoding*/
enum chunk_state{
	CHUNK_SIZE,
	CHUNK_DATA,
	CHUNK_CRLF,
	CHUNK_TRAILER,
	CHUNK_DONE,
	CHUNK_NEED_MORE
};
struct Chunk_parser{
	enum chunk_state state;
	int parsed;
	char r,n;
	size_t chunk_size;
	size_t remaining;
	size_t body_offt;
};

struct http_state_m {
	enum body_mode body;
};

int perform_http_request(char *URL, char *req, char **body,int options);
#endif
