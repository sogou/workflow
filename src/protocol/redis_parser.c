/*
  Copyright (c) 2019 Sogou, Inc.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.

  Authors: Wu Jiaxu (wujiaxu@sogou-inc.com)
           Liu Kai (liukaidx@sogou-inc.com)
*/

#ifdef _WIN32
#include "win_compat.h"
#endif
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "list.h"
#include "redis_parser.h"

#define MIN(x, y)	((x) <= (y) ? (x) : (y))
#define MAX(x, y)	((x) >= (y) ? (x) : (y))

#define REDIS_MSGBUF_INIT_SIZE		8
#define REDIS_REPLY_DEPTH_LIMIT		64
#define REDIS_ARRAY_SIZE_LIMIT		(4 * 1024 * 1024)
#define REDIS_ARRAY_CAP_INIT		64

enum
{
	//REDIS_PARSE_INIT = 0,
	REDIS_GET_TYPE = 1,
	REDIS_GET_CR,
	REDIS_GET_LF,
	REDIS_UNTIL_CRLF,
	REDIS_GET_NCHAR,
	REDIS_PARSE_END
};

struct __redis_read_record
{
	struct list_head list;
	redis_reply_t *reply;
	size_t arr_size;
	size_t cur_cap;
};

void redis_reply_deinit(redis_reply_t *reply)
{
	size_t i;

	for (i = 0; i < reply->elements; i++)
	{
		redis_reply_deinit(reply->element[i]);
		free(reply->element[i]);
	}

	free(reply->element);
}

static redis_reply_t **__redis_create_array(size_t size, redis_reply_t *reply)
{
	size_t elements = 0;
	redis_reply_t **element = (redis_reply_t **)malloc(size * sizeof (void *));

	if (element)
	{
		size_t i;

		for (i = 0; i < size; i++)
		{
			element[i] = (redis_reply_t *)malloc(sizeof (redis_reply_t));
			if (element[i])
			{
				redis_reply_init(element[i]);
				elements++;
				continue;
			}

			break;
		}

		if (elements == size)
			return element;

		while (elements > 0)
			free(element[--elements]);

		free(element);
	}

	return NULL;
}

int redis_reply_set_array(size_t size, redis_reply_t *reply)
{
	redis_reply_t **element = __redis_create_array(size, reply);

	if (element == NULL)
		return -1;

	redis_reply_deinit(reply);
	reply->element = element;
	reply->elements = size;
	reply->type = REDIS_REPLY_TYPE_ARRAY;
	return 0;
}

static int __redis_set_array_lazy(size_t size, redis_reply_t *reply)
{
	redis_reply_t **element = (redis_reply_t **)malloc(size * sizeof (void *));

	if (!element)
		return -1;

	redis_reply_deinit(reply);
	reply->element = element;
	reply->elements = 0;
	reply->type = REDIS_REPLY_TYPE_ARRAY;
	return 0;
}

static int __redis_expand_array_lazy(size_t size, redis_reply_t *reply)
{
	redis_reply_t **element;

	element = (redis_reply_t **)realloc(reply->element, size * sizeof (void *));
	if (!element)
		return -1;

	reply->element = element;
	return 0;
}

static redis_reply_t *__redis_array_add_element(redis_reply_t *reply)
{
	redis_reply_t *element = (redis_reply_t *)malloc(sizeof (redis_reply_t));

	if (element)
	{
		redis_reply_init(element);
		reply->element[reply->elements++] = element;
	}

	return element;
}

static int __redis_parse_type(char ch, redis_parser_t *parser)
{
	switch (ch)
	{
	case '+':
	case '-':
	case ':':
	case '$':
	case '*':
		parser->type = ch;
		parser->status = REDIS_UNTIL_CRLF;
		parser->findidx = parser->msgidx;
		return 0;
	}

	return -2;
}

static int __redis_parse_cr(char ch, redis_parser_t *parser)
{
	if (ch != '\r')
		return -2;

	parser->status = REDIS_GET_LF;
	return 0;
}

static int __redis_parse_lf(char ch, redis_parser_t *parser)
{
	if (ch != '\n')
		return -2;

	return 1;
}

static int __redis_parse_line(redis_parser_t *parser)
{
	char *str = parser->msgbuf + parser->msgidx;
	size_t slen = parser->findidx - parser->msgidx;
	const char *offset = (const char *)parser->msgidx;
	struct __redis_read_record *node;
	redis_reply_t *arr;
	redis_reply_t *child;
	size_t cur_cap;
	long long depth;
	char data[32];
	size_t n;

	depth = parser->cur->integer + 1;
	parser->cur->integer = 0;
	if (depth > REDIS_REPLY_DEPTH_LIMIT)
		return -2;

	parser->msgidx = parser->findidx + 2;
	switch (parser->type)
	{
	case '+':
		redis_reply_set_status(offset, slen, parser->cur);
		return 1;

	case '-':
		redis_reply_set_error(offset, slen, parser->cur);
		return 1;

	case ':':
		if (slen == 0 || slen > 30)
			return -2;

		memcpy(data, str, slen);
		data[slen] = '\0';
		redis_reply_set_integer(atoll(data), parser->cur);
		return 1;

	case '$':
		if (!isdigit((unsigned char)*str))
		{
			if (str[0] == '-' && str[1] == '1')
			{
				redis_reply_set_null(parser->cur);
				return 1;
			}

			return -2;
		}

		n = atoll(str);
		if (n == 0)
		{
			redis_reply_set_string(offset, 0, parser->cur);
			parser->status = REDIS_GET_CR;
			return 0;
		}

		parser->nchar = n;
		parser->status = REDIS_GET_NCHAR;
		return 0;

	case '*':
		if (!isdigit((unsigned char)*str))
		{
			if (str[0] == '-' && str[1] == '1')
			{
				redis_reply_set_null(parser->cur);
				return 1;
			}

			return -2;
		}

		n = atoll(str);
		if (n > REDIS_ARRAY_SIZE_LIMIT)
			return -2;

		cur_cap = (n > REDIS_ARRAY_CAP_INIT) ? REDIS_ARRAY_CAP_INIT : n;
		parser->nleft += n;
		if (__redis_set_array_lazy(cur_cap, parser->cur) < 0)
			return -1;

		if (n == 0)
			return 1;

		parser->nleft--;
		arr = parser->cur;
		if (n > 1)
		{
			arr->integer = depth;
			node = (struct __redis_read_record *)malloc(sizeof *node);
			if (!node)
				return -1;

			node->reply = arr;
			node->arr_size = n;
			node->cur_cap = cur_cap;
			list_add(&node->list, &parser->read_list);
		}

		child = __redis_array_add_element(arr);
		if (!child)
			return -1;

		child->integer = depth;
		parser->cur = child;
		parser->status = REDIS_GET_TYPE;
		return 0;
	}

	return -2;
}

static int __redis_parse_crlf(redis_parser_t *parser)
{
	char *buf = parser->msgbuf;

	for (; parser->findidx + 1 < parser->msgsize; parser->findidx++)
	{
		if (buf[parser->findidx] == '\r' && buf[parser->findidx + 1] == '\n')
			return __redis_parse_line(parser);
	}

	return 2;
}

static int __redis_parse_nchar(redis_parser_t *parser)
{
	if (parser->nchar <= parser->msgsize - parser->msgidx)
	{
		redis_reply_set_string((const char *)parser->msgidx, parser->nchar,
							   parser->cur);

		parser->msgidx += parser->nchar;
		parser->status = REDIS_GET_CR;
		return 0;
	}

	return 2;
}

//-1 error | 0 continue | 1 finish-one | 2 not-enough
static int __redis_parser_forward(redis_parser_t *parser)
{
	char *buf = parser->msgbuf;

	if (parser->msgidx >= parser->msgsize)
		return 2;

	switch (parser->status)
	{
	case REDIS_GET_TYPE:
		return __redis_parse_type(buf[parser->msgidx++], parser);

	case REDIS_GET_CR:
		return __redis_parse_cr(buf[parser->msgidx++], parser);

	case REDIS_GET_LF:
		return __redis_parse_lf(buf[parser->msgidx++], parser);

	case REDIS_UNTIL_CRLF:
		return __redis_parse_crlf(parser);

	case REDIS_GET_NCHAR:
		return __redis_parse_nchar(parser);
	}

	return -2;
}

void redis_parser_init(redis_parser_t *parser)
{
	redis_reply_init(&parser->reply);
	parser->parse_succ = 0;
	parser->msgbuf = NULL;
	parser->msgsize = 0;
	parser->bufsize = 0;
	parser->status = REDIS_GET_TYPE;
	parser->nleft = 1;
	parser->cur = &parser->reply;
	INIT_LIST_HEAD(&parser->read_list);
	parser->msgidx = 0;
	parser->type = '\0';
	parser->nchar = 0;
	parser->findidx = 0;
}

void redis_parser_deinit(redis_parser_t *parser)
{
	struct list_head *pos, *tmp;
	struct __redis_read_record *next;

	list_for_each_safe(pos, tmp, &parser->read_list)
	{
		next = list_entry(pos, struct __redis_read_record, list);
		list_del(pos);
		free(next);
	}

	redis_reply_deinit(&parser->reply);
	free(parser->msgbuf);
}

static void __redis_parse_done(redis_reply_t *reply, char *buf)
{
	size_t i;

	switch (reply->type)
	{
	case REDIS_REPLY_TYPE_INTEGER:
		break;

	case REDIS_REPLY_TYPE_ARRAY:
		for (i = 0; i < reply->elements; i++)
			__redis_parse_done(reply->element[i], buf);

		break;

	case REDIS_REPLY_TYPE_STATUS:
	case REDIS_REPLY_TYPE_ERROR:
	case REDIS_REPLY_TYPE_STRING:
		reply->str = buf + (size_t)reply->str;
		break;
	}
}

static int __redis_split_inline_command(redis_parser_t *parser)
{
	char *msg = parser->msgbuf;
	char *end = msg + parser->msgsize;
	size_t arr_size = 0;
	redis_reply_t **ele;
	char *cur;
	int ret;

	while (msg != end)
	{
		while (msg != end && isspace((unsigned char)*msg))
			msg++;

		if (msg == end)
			break;

		arr_size++;

		while (msg != end && !isspace((unsigned char)*msg))
			msg++;
	}

	if (arr_size == 0)
	{
		parser->msgsize = 0;
		parser->msgidx = 0;
		return 0;
	}

	ret = redis_reply_set_array(arr_size, &parser->reply);
	if (ret < 0)
		return ret;

	ele = parser->reply.element;
	msg = parser->msgbuf;

	while (msg != end)
	{
		while (msg != end && isspace((unsigned char)*msg))
			msg++;

		if (msg == end)
			break;

		cur = msg;
		while (cur != end && !isspace((unsigned char)*cur))
			cur++;

		redis_reply_set_string(msg, cur - msg, *ele);

		msg = cur;
		ele++;
	}

	parser->status = REDIS_PARSE_END;
	return 1;
}

int redis_parser_append_message(const void *buf, size_t *size,
								redis_parser_t *parser)
{
	size_t msgsize_bak = parser->msgsize;

	if (parser->status == REDIS_PARSE_END)
	{
		*size = 0;
		return 1;
	}

	if (parser->msgsize + *size > parser->bufsize)
	{
		size_t new_size = MAX(REDIS_MSGBUF_INIT_SIZE, 2 * parser->bufsize);
		void *new_base;

		while (new_size < parser->msgsize + *size)
			new_size *= 2;

		new_base = realloc(parser->msgbuf, new_size);
		if (!new_base)
			return -1;

		parser->msgbuf = (char *)new_base;
		parser->bufsize = new_size;
	}

	memcpy(parser->msgbuf + parser->msgsize, buf, *size);
	parser->msgsize += *size;
	if (parser->msgsize > 0 && (isalpha((unsigned char)*parser->msgbuf) ||
								isspace((unsigned char)*parser->msgbuf)))
	{
		while (parser->msgidx < parser->msgsize &&
			*(parser->msgbuf + parser->msgidx) != '\n')
		{
			parser->msgidx++;
		}

		if (parser->msgidx == parser->msgsize)
			return 0;

		parser->msgidx++;
		parser->msgsize = parser->msgidx;
		*size = parser->msgsize - msgsize_bak;

		return __redis_split_inline_command(parser);
	}

	do
	{
		int ret = __redis_parser_forward(parser);

		if (ret < 0)
			return ret;

		if (ret == 1)
		{
			struct list_head *lnext = parser->read_list.next;
			struct __redis_read_record *record;
			redis_reply_t *arr;
			redis_reply_t *child;

			parser->nleft--;
			if (lnext && lnext != &parser->read_list)
			{
				record = list_entry(lnext, struct __redis_read_record, list);

				arr = record->reply;
				if (arr->elements == record->cur_cap)
				{
					record->cur_cap *= 2;
					if (record->cur_cap > record->arr_size)
						record->cur_cap = record->arr_size;

					if (__redis_expand_array_lazy(record->cur_cap, arr) < 0)
						return -1;
				}

				child = __redis_array_add_element(arr);
				if (!child)
					return -1;

				child->integer = arr->integer;
				if (arr->elements == record->arr_size)
				{
					arr->integer = 0;
					list_del(lnext);
					free(record);
				}

				parser->cur = child;
			}

			if (parser->nleft > 0)
				parser->status = REDIS_GET_TYPE;
			else
			{
				parser->parse_succ = 1;
				parser->status = REDIS_PARSE_END;
			}
		}
		else if (ret == 2)
			return 0;

	} while (parser->status != REDIS_PARSE_END);

	*size = parser->msgidx - msgsize_bak;
	__redis_parse_done(&parser->reply, parser->msgbuf);
	return 1;
}

