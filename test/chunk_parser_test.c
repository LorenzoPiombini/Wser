#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "response.h"

#define ESCAPE	"\033["
#define RESET   ESCAPE "0m"
#define RED		ESCAPE "0;31m"
#define GREEN	ESCAPE "0;32m"
#define YELLOW	ESCAPE "0;33m"	
#define PURPLE	ESCAPE "0;35m"

char **proxies = NULL; // compiler shut up!
struct test_case {
	const char *name;
	const char *parts[16];
	size_t part_count;
	int should_reject;
};

static const char split_wire[] = "4\r\nWiki\r\n0\r\n\r\n";
static const char split_wire2[] = "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";

static const struct test_case tests[] = {
	{"complete", {"4\r\nWiki\r\n0\r\n\r\n"}, 1, 0},
	{"split-size", {"4", "\r\nWiki\r\n0\r\n\r\n"}, 2, 0},
	{"split-size-cr", {"4\r", "\nWiki\r\n0\r\n\r\n"}, 2, 0},
	{"split-data", {"4\r\nWi", "ki\r\n0\r\n\r\n"}, 2, 0},
	{"split-crlf", {"4\r\nWiki", "\r", "\n0\r\n\r\n"}, 3, 0},
	{"split-terminal",
		{"4\r\nWiki\r\n", "0", "\r", "\n", "\r", "\n"}, 6, 0},
	{"bytewise",
		{"4", "\r", "\n", "W", "i", "k", "i", "\r", "\n",
		 "0", "\r", "\n", "\r", "\n"}, 14, 0},
	{"more-chunk", {"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"}, 1, 0},
	{"multi-split-after-data",{"4\r\nWiki", "\r\n5\r\npedia\r\n0\r\n\r\n"},2, 0},
	{"asan1",{"4\r\nWi","ki"},2,0},
	{"asan2",{"f\r"},1,0},
	{"malformed", {"4\r\nWikiXX0\r\n\r\n"}, 1, 1}
};

static const char *state_name(enum chunk_state state)
{
	switch (state) {
	case CHUNK_SIZE: return "SIZE";
	case CHUNK_DATA: return "DATA";
	case CHUNK_CRLF: return "CRLF";
	case CHUNK_TRAILER: return "TRAILER";
	case CHUNK_DONE: return "DONE";
	case CHUNK_NEED_MORE: return "NEED_MORE";
	default: return "UNKNOWN";
	}
}

/* Set a GDB breakpoint here to stop before every parser call. */
static int feed(unsigned char *buffer, size_t *consumed,
		struct Chunk_parser *parser, const char *part, size_t number)
{
	size_t length = strlen(part);
	int result;

	memcpy(buffer + *consumed, part, length);
	*consumed += length;

	printf(PURPLE "part %zu before: bytes=%zu consumed=%zu state=%s "
		"body=%zu parsed=%d\n" RESET,
		number, length, *consumed, state_name(parser->state),
		parser->decoded_body_offt,parser->parsed);

	result = parse_chunked_body2(buffer,length, parser);

	printf(PURPLE "part %zu after: bytes=%zu consumed=%zu state=%s "
		"body=%zu parsed=%d\n" RESET,
		number, length, *consumed, state_name(parser->state),
		parser->decoded_body_offt,parser->parsed);

	if (result == -1) return -1;

	return 0;
}

static int run_test(const struct test_case *test, int n)
{
	unsigned char buffer[256] = {0};
	struct Chunk_parser parser = {0};
	init_chunk_parser(&parser);
	size_t consumed = 0;

	for (size_t i = 0; i < test->part_count; ++i) {
		if (feed(buffer, &consumed, &parser, test->parts[i], i) == -1) {
			if (test->should_reject) {
				puts(GREEN "PASS" RESET ": malformed input rejected");
				clear_chunk_parser(&parser);
				return 0;
			}
			puts(RED "FAIL" RESET ": valid input rejected");
			clear_chunk_parser(&parser);
			return 1;
		}
		if (parser.state == CHUNK_DONE) break;
	}

	if (test->should_reject) {
		puts(RED"FAIL" RESET ": malformed input accepted");
		clear_chunk_parser(&parser);
		return 1;
	}

	if ((n != 7 && n != 8) && (parser.state != CHUNK_DONE || parser.decoded_body_offt != 4 ||
		memcmp(parser.decoded_body, "Wiki", 4) != 0)) {
		puts(RED "FAIL" RESET ": incorrect final state or decoded body");
		clear_chunk_parser(&parser);
		return 1;
	}

	if ((n == 7 || n == 8)
			&& (parser.state != CHUNK_DONE 
				|| parser.decoded_body_offt != 9
				|| memcmp(parser.decoded_body,"Wikipedia",9) != 0)){
		puts(RED "FAIL" RESET ": incorrect final state or decoded body");
		clear_chunk_parser(&parser);
		return 1;
	}


	puts(GREEN "PASS" RESET ": decoded body is Wiki");
	clear_chunk_parser(&parser);
	return 0;
}

static int run_split_at(size_t cut, int wire_type)
{
	size_t size = 0;
	if (wire_type)
		size = sizeof(split_wire2);
	else
		size = sizeof(split_wire);

	char first[size];
	char second[size];

	memset(first,0,size);
	memset(second,0,size);

	struct test_case test = {
		.name = "split-at",
		.part_count = 2,
		.should_reject = 0
	};

	size_t wire_size = 0;
	if (wire_type)
		wire_size  = sizeof(split_wire2) - 1;
	else
		wire_size  = sizeof(split_wire) - 1;

	if (cut == 0 || cut >= wire_size) {
		fprintf(stderr, "split position must be between 1 and %zu\n",
			wire_size - 1);
		return 2;
	}

	if (wire_type){
		memcpy(first, split_wire2, cut);
		memcpy(second, split_wire2 + cut, wire_size - cut);
	} else {
		memcpy(first, split_wire, cut);
		memcpy(second, split_wire + cut, wire_size - cut);
	}
	test.parts[0] = first;
	test.parts[1] = second;

	printf("forced split after encoded byte %zu\n", cut);
	return run_test(&test,0);
}

static int run_sweep(int wire_type)
{
	size_t wire_size = 0;
	if (wire_type)
		wire_size  = sizeof(split_wire2) - 1;
	else
		wire_size  = sizeof(split_wire) - 1;

	int failures = 0;

	for (size_t cut = 1; cut < wire_size; ++cut) {
		printf("\n--- split position %zu ---\n", cut);
		if (run_split_at(cut,wire_type) != 0)
			failures++;
	}

	printf("\n%zu split positions tested; %d failed\n",
		wire_size - 1, failures);
	return failures == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "sweep") == 0)
		return run_sweep(0);

	if (argc == 2 && strcmp(argv[1], "sweepM") == 0)
		return run_sweep(1);

	if (argc == 3 && strcmp(argv[1], "split-at") == 0) {
		char *end = NULL;
		unsigned long cut = strtoul(argv[2], &end, 10);

		if (end == argv[2] || *end != '\0') {
			fprintf(stderr, "invalid split position: %s\n", argv[2]);
			return 2;
		}
		return run_split_at((size_t)cut,0);
	}

	if (argc != 2) {
		fprintf(stderr, "usage: %s TEST | split-at BYTE\n", argv[0]);
		fprintf(stderr, "tests:");
		for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i)
			fprintf(stderr, " %s", tests[i].name);
		fprintf(stderr, " sweep\n");
		return 2;
	}

	for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
		if (strcmp(argv[1], tests[i].name) == 0)
			return run_test(&tests[i],i);
	}

	fprintf(stderr, "unknown test: %s\n", argv[1]);
	return 2;
}


