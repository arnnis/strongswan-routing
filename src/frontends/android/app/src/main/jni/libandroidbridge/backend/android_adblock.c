/*
 * Copyright (C) 2026 strongSwan Android Contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

#include "android_adblock.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include <android/log.h>
#define ADBLOCK_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "charon-adblock", __VA_ARGS__)
#define ADBLOCK_LOGW(...) __android_log_print(ANDROID_LOG_WARN, "charon-adblock", __VA_ARGS__)
#else
#define ADBLOCK_LOGI(...) ((void)0)
#define ADBLOCK_LOGW(...) ((void)0)
#endif

/**
 * Global state protected by g_lock.
 * Uses a flat lowercase string arena (offset 0 = empty sentinel) and a
 * 32-bit offset open-addressed hash table (zero per-domain malloc).
 */
static pthread_rwlock_t g_lock = PTHREAD_RWLOCK_INITIALIZER;
static char *g_arena = NULL;
static size_t g_arena_used = 0;
static uint32_t *g_table = NULL;
static size_t g_table_cap = 0;
static size_t g_domain_count = 0;
static bool g_enabled = false;

static inline char ascii_tolower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline uint32_t fnv1a_hash(const char *s, size_t len)
{
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < len; i++)
	{
		h ^= (uint8_t)s[i];
		h *= 16777619u;
	}
	return h;
}

static size_t next_pow2(size_t n)
{
	size_t p = 16;
	while (p < n)
	{
		if (p > (SIZE_MAX >> 1))
		{
			return p;
		}
		p <<= 1;
	}
	return p;
}

static bool lookup_exact_locked(const char *s, size_t len)
{
	if (!g_table || g_table_cap == 0)
	{
		return false;
	}
	size_t mask = g_table_cap - 1;
	size_t idx = (size_t)fnv1a_hash(s, len) & mask;
	while (true)
	{
		uint32_t off = g_table[idx];
		if (off == 0)
		{
			return false;
		}
		const char *cand = g_arena + off;
		if (memcmp(cand, s, len) == 0 && cand[len] == '\0')
		{
			return true;
		}
		idx = (idx + 1) & mask;
	}
}

static void free_state_locked(void)
{
	free(g_arena);
	g_arena = NULL;
	g_arena_used = 0;
	free(g_table);
	g_table = NULL;
	g_table_cap = 0;
	g_domain_count = 0;
	g_enabled = false;
}

bool android_adblock_init_from_buffer(const char *data, size_t len)
{
	char *arena = NULL;
	uint32_t *table = NULL;
	size_t arena_used = 1;
	size_t raw_count = 0;
	size_t unique_count = 0;
	size_t table_cap = 0;

	if (!data && len > 0)
	{
		return false;
	}

	/* Offset 0 is reserved as the empty-slot sentinel. */
	arena = malloc(len + 2);
	if (!arena)
	{
		return false;
	}
	arena[0] = '\0';

	/* Pass 1: parse lines into flat lowercase arena. */
	size_t pos = 0;
	while (pos < len)
	{
		const char *line = data + pos;
		const char *nl = memchr(line, '\n', len - pos);
		size_t line_len = nl ? (size_t)(nl - line) : (len - pos);
		pos += nl ? (line_len + 1) : line_len;

		/* Strip '#' comments. */
		const char *hash = memchr(line, '#', line_len);
		if (hash)
		{
			line_len = (size_t)(hash - line);
		}

		/* Trim leading whitespace. */
		while (line_len > 0 && (*line == ' ' || *line == '\t' || *line == '\r' ||
								*line == '\v' || *line == '\f'))
		{
			line++;
			line_len--;
		}
		/* Trim trailing whitespace. */
		while (line_len > 0 && (line[line_len - 1] == ' ' || line[line_len - 1] == '\t' ||
								line[line_len - 1] == '\r' || line[line_len - 1] == '\v' ||
								line[line_len - 1] == '\f'))
		{
			line_len--;
		}
		if (line_len == 0)
		{
			continue;
		}

		/* Handle optional geosite prefixes if present. */
		if (line_len > 5 && memcmp(line, "full:", 5) == 0)
		{
			line += 5;
			line_len -= 5;
		}
		else if (line_len > 7 && memcmp(line, "domain:", 7) == 0)
		{
			line += 7;
			line_len -= 7;
		}
		else if ((line_len > 7 && memcmp(line, "regexp:", 7) == 0) ||
				 (line_len > 8 && memcmp(line, "keyword:", 8) == 0))
		{
			continue;
		}

		/* Strip trailing dot(s). */
		while (line_len > 0 && line[line_len - 1] == '.')
		{
			line_len--;
		}
		if (line_len == 0 || line_len >= 255)
		{
			continue;
		}

		/* Validate no internal whitespace/control chars and copy lowercased. */
		bool valid = true;
		char *dst = arena + arena_used;
		for (size_t i = 0; i < line_len; i++)
		{
			unsigned char ch = (unsigned char)line[i];
			if (ch <= ' ' || ch >= 0x7f)
			{
				valid = false;
				break;
			}
			dst[i] = ascii_tolower((char)ch);
		}
		if (!valid)
		{
			continue;
		}
		dst[line_len] = '\0';
		arena_used += line_len + 1;
		raw_count++;
	}

	if (raw_count > 0)
	{
		table_cap = next_pow2(raw_count * 2);
		table = calloc(table_cap, sizeof(uint32_t));
		if (!table)
		{
			free(arena);
			return false;
		}

		size_t mask = table_cap - 1;
		size_t off = 1;
		while (off < arena_used)
		{
			const char *s = arena + off;
			size_t slen = strlen(s);
			size_t idx = (size_t)fnv1a_hash(s, slen) & mask;
			while (true)
			{
				uint32_t cur = table[idx];
				if (cur == 0)
				{
					table[idx] = (uint32_t)off;
					unique_count++;
					break;
				}
				const char *cand = arena + cur;
				if (memcmp(cand, s, slen) == 0 && cand[slen] == '\0')
				{
					/* Duplicate domain; skip. */
					break;
				}
				idx = (idx + 1) & mask;
			}
			off += slen + 1;
		}
	}

	pthread_rwlock_wrlock(&g_lock);
	free_state_locked();
	g_arena = arena;
	g_arena_used = arena_used;
	g_table = table;
	g_table_cap = table_cap;
	g_domain_count = unique_count;
	g_enabled = true;
	pthread_rwlock_unlock(&g_lock);

	ADBLOCK_LOGI("loaded %zu ad domains (arena=%zu bytes, table=%zu slots)",
				 unique_count, arena_used, table_cap);
	return true;
}

#ifdef __ANDROID__
bool android_adblock_init_from_asset(AAssetManager *mgr, const char *asset_path)
{
	AAsset *asset;
	off64_t len64;
	size_t len;
	char *buf;
	int read_bytes;
	size_t total = 0;
	bool ok;

	if (!mgr || !asset_path)
	{
		return false;
	}
	asset = AAssetManager_open(mgr, asset_path, AASSET_MODE_STREAMING);
	if (!asset)
	{
		ADBLOCK_LOGW("failed to open asset: %s", asset_path);
		return false;
	}
	len64 = AAsset_getLength64(asset);
	if (len64 <= 0 || (uint64_t)len64 > (uint64_t)(SIZE_MAX - 2))
	{
		AAsset_close(asset);
		return false;
	}
	len = (size_t)len64;
	buf = malloc(len);
	if (!buf)
	{
		AAsset_close(asset);
		return false;
	}
	while (total < len)
	{
		read_bytes = AAsset_read(asset, buf + total, len - total);
		if (read_bytes <= 0)
		{
			break;
		}
		total += (size_t)read_bytes;
	}
	AAsset_close(asset);

	ok = android_adblock_init_from_buffer(buf, total);
	free(buf);
	return ok;
}
#endif

void android_adblock_destroy(void)
{
	pthread_rwlock_wrlock(&g_lock);
	free_state_locked();
	pthread_rwlock_unlock(&g_lock);
}

void android_adblock_set_enabled(bool enabled)
{
	pthread_rwlock_wrlock(&g_lock);
	g_enabled = enabled;
	pthread_rwlock_unlock(&g_lock);
}

bool android_adblock_is_enabled(void)
{
	bool enabled;
	pthread_rwlock_rdlock(&g_lock);
	enabled = g_enabled && g_table != NULL;
	pthread_rwlock_unlock(&g_lock);
	return enabled;
}

size_t android_adblock_domain_count(void)
{
	size_t count;
	pthread_rwlock_rdlock(&g_lock);
	count = g_domain_count;
	pthread_rwlock_unlock(&g_lock);
	return count;
}

bool android_adblock_match(const char *domain, size_t len)
{
	char buf[256];
	const char *p;
	size_t rem;
	bool matched = false;

	if (!domain)
	{
		return false;
	}
	while (len > 0 && domain[len - 1] == '.')
	{
		len--;
	}
	if (len == 0 || len >= sizeof(buf))
	{
		return false;
	}
	for (size_t i = 0; i < len; i++)
	{
		buf[i] = ascii_tolower(domain[i]);
	}
	buf[len] = '\0';

	pthread_rwlock_rdlock(&g_lock);
	if (g_enabled && g_table && g_table_cap > 0)
	{
		p = buf;
		rem = len;
		while (rem > 0)
		{
			if (lookup_exact_locked(p, rem))
			{
				matched = true;
				break;
			}
			const char *dot = memchr(p, '.', rem);
			if (!dot)
			{
				break;
			}
			size_t skip = (size_t)(dot - p) + 1;
			p += skip;
			rem -= skip;
		}
	}
	pthread_rwlock_unlock(&g_lock);
	return matched;
}

bool android_adblock_handle_dns_query(const uint8_t *dns, size_t dns_len,
									  uint8_t *resp_buf, size_t resp_cap,
									  size_t *resp_len)
{
	char qname[256];
	size_t qname_len = 0;
	size_t pos = 12;
	uint16_t qdcount, qtype, qclass;
	size_t q_end, rr_len;

	if (!dns || !resp_buf || !resp_len || dns_len < 12)
	{
		return false;
	}
	/* Must be a standard query (QR == 0, OPCODE == 0) with at least 1 question. */
	if ((dns[2] & 0xF8) != 0)
	{
		return false;
	}
	qdcount = (uint16_t)(((uint16_t)dns[4] << 8) | dns[5]);
	if (qdcount == 0)
	{
		return false;
	}

	/* Parse QNAME labels (reject compression pointers / malformed labels). */
	while (true)
	{
		uint8_t llen;
		if (pos >= dns_len)
		{
			return false;
		}
		llen = dns[pos++];
		if (llen == 0)
		{
			break;
		}
		if ((llen & 0xC0) != 0 || llen > 63 || pos + llen > dns_len)
		{
			return false;
		}
		if (qname_len > 0)
		{
			if (qname_len + 1 >= sizeof(qname))
			{
				return false;
			}
			qname[qname_len++] = '.';
		}
		if (qname_len + llen >= sizeof(qname))
		{
			return false;
		}
		memcpy(qname + qname_len, dns + pos, llen);
		qname_len += llen;
		pos += llen;
	}
	if (qname_len == 0 || pos + 4 > dns_len)
	{
		return false;
	}

	qtype = (uint16_t)(((uint16_t)dns[pos] << 8) | dns[pos + 1]);
	qclass = (uint16_t)(((uint16_t)dns[pos + 2] << 8) | dns[pos + 3]);
	if (qclass != 1)
	{
		return false;
	}
	q_end = pos + 4;

	if (!android_adblock_match(qname, qname_len))
	{
		return false;
	}

	rr_len = (qtype == 1) ? 16 : (qtype == 28 ? 28 : 0);
	if (q_end + rr_len > resp_cap)
	{
		return false;
	}

	/* Copy header + first question verbatim, then patch response flags & counts. */
	memcpy(resp_buf, dns, q_end);
	resp_buf[2] = (uint8_t)(0x80 | (dns[2] & 0x01)); /* QR=1, RD copied */
	resp_buf[3] = 0x80;                              /* RA=1, RCODE=0 (NOERROR) */
	resp_buf[4] = 0x00;
	resp_buf[5] = 0x01;                              /* QDCOUNT=1 */
	resp_buf[6] = 0x00;
	resp_buf[7] = (rr_len > 0) ? 0x01 : 0x00;        /* ANCOUNT=1 or 0 */
	resp_buf[8] = 0x00;
	resp_buf[9] = 0x00;                              /* NSCOUNT=0 */
	resp_buf[10] = 0x00;
	resp_buf[11] = 0x00;                             /* ARCOUNT=0 */

	if (rr_len > 0)
	{
		uint8_t *rr = resp_buf + q_end;
		rr[0] = 0xC0;
		rr[1] = 0x0C;                                /* Name pointer to offset 12 */
		rr[2] = (uint8_t)(qtype >> 8);
		rr[3] = (uint8_t)(qtype & 0xFF);
		rr[4] = 0x00;
		rr[5] = 0x01;                                /* CLASS=IN */
		rr[6] = 0x00;
		rr[7] = 0x00;
		rr[8] = 0x00;
		rr[9] = 0x3C;                                /* TTL=60s */
		if (qtype == 1)
		{
			rr[10] = 0x00;
			rr[11] = 0x04;                           /* RDLENGTH=4 (0.0.0.0) */
			memset(rr + 12, 0, 4);
		}
		else
		{
			rr[10] = 0x00;
			rr[11] = 0x10;                           /* RDLENGTH=16 (::) */
			memset(rr + 12, 0, 16);
		}
	}

	*resp_len = q_end + rr_len;
	return true;
}
