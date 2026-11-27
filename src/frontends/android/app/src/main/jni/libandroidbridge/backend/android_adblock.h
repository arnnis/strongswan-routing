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

/**
 * @defgroup android_adblock android_adblock
 * @{ @ingroup android_backend
 */

#ifndef ANDROID_ADBLOCK_H_
#define ANDROID_ADBLOCK_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __ANDROID__
#include <android/asset_manager.h>

/**
 * Initialize the ad-domain matcher from an Android AssetManager asset.
 *
 * @param mgr			AAssetManager instance
 * @param asset_path	asset path (e.g., "routing/geosite-category-ads-all.txt")
 * @return				true on success
 */
bool android_adblock_init_from_asset(AAssetManager *mgr, const char *asset_path);
#endif

/**
 * Initialize the ad-domain matcher from an in-memory text buffer.
 *
 * @param data			raw domain list bytes
 * @param len			length of data in bytes
 * @return				true on success
 */
bool android_adblock_init_from_buffer(const char *data, size_t len);

/**
 * Disable ad-blocking and free all allocated arena/hash-table memory.
 */
void android_adblock_destroy(void);

/**
 * Enable or disable ad-blocking without freeing the loaded table.
 *
 * @param enabled		true to enable, false to disable
 */
void android_adblock_set_enabled(bool enabled);

/**
 * Check whether ad-blocking is currently enabled.
 *
 * @return				true if enabled
 */
bool android_adblock_is_enabled(void);

/**
 * Return the number of unique domains loaded in the hash table.
 *
 * @return				domain count
 */
size_t android_adblock_domain_count(void);

/**
 * Check whether a domain (or any of its parent domains) is in the blocklist.
 *
 * @param domain		domain name (not necessarily NUL-terminated)
 * @param len			length of domain name
 * @return				true if matched
 */
bool android_adblock_match(const char *domain, size_t len);

/**
 * Inspect an outbound UDP/53 DNS query payload and, if the queried domain
 * matches the ad blocklist, synthesize a DNS response in resp_buf.
 *
 * @param dns			raw DNS payload (starting at the 12-byte DNS header)
 * @param dns_len		length of DNS payload
 * @param resp_buf		output buffer for synthesized DNS response (>= 512 bytes)
 * @param resp_cap		capacity of resp_buf
 * @param resp_len		[out] length of synthesized DNS response
 * @return				true if matched and resp_buf populated; false to pass through
 */
bool android_adblock_handle_dns_query(const uint8_t *dns, size_t dns_len,
									  uint8_t *resp_buf, size_t resp_cap,
									  size_t *resp_len);

#endif /** ANDROID_ADBLOCK_H_ @}*/
