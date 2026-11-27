/*
 * Copyright (C) 2026 strongSwan routing contributors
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

package org.strongswan.android.routing;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;
import org.strongswan.android.R;
import org.strongswan.android.utils.IPRange;
import org.strongswan.android.utils.IPRangeSet;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.net.Inet4Address;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import androidx.preference.PreferenceManager;

/**
 * v2ray-style routing for the strongSwan Android client.
 *
 * Holds the predefined geosite/geoip rules (block ads, bypass Iranian IPs and
 * sites, bypass private networks), persists the per-rule on/off switches and
 * merges the enabled IP rules into the subnets handed to
 * {@code VpnService.Builder}. Domain rules ({@code geosite:*}) cannot become
 * VPN routes on Android, they are enforced at the DNS layer via exportable
 * filter lists (see {@link RoutingAction} and ROUTING.md).
 *
 * All route-layer work is defensive: a missing or corrupt asset only disables
 * that single rule, it can never break tunnel establishment.
 */
public class RoutingManager
{
	private static final String TAG = RoutingManager.class.getSimpleName();

	/** Subdirectory of {@code assets/} holding the bundled databases. */
	public static final String ASSET_DIR = "routing";

	/** Master switch preference, default on. */
	public static final String PREF_MASTER_ENABLED = "routing_master_enabled";

	/** Prefix for the per-rule enable preferences. */
	public static final String PREF_RULE_PREFIX = "routing_rule_";

	/** Stable rule identifiers, also used as preference key suffixes. */
	public static final String RULE_BYPASS_PRIVATE = "bypass-private";
	public static final String RULE_BLOCK_ADS = "block-ads";
	public static final String RULE_BYPASS_IR_IP = "bypass-ir-ip";
	public static final String RULE_BYPASS_IR_DOMAINS = "bypass-ir-domains";

	/**
	 * Google Public DNS servers used when local ad-blocking is active and no
	 * custom profile DNS is configured. Ad/tracker domains in
	 * {@code geosite:category-ads-all} are sinkholed locally on-device, while
	 * all other queries resolve via Google DNS.
	 */
	public static final String ADBLOCK_DNS_SERVERS = "8.8.8.8 8.8.4.4";

	/**
	 * Google Public DNS IPv6 servers.
	 */
	public static final String ADBLOCK_DNS_SERVERS_V6 = "2001:4860:4860::8888 2001:4860:4860::8844";

	/**
	 * Route budget caps for {@code geoip:ir} so Android's ConnectivityService /
	 * Netd / SystemUI never freeze from thousands of LinkProperties RouteInfo
	 * objects over Binder IPC.
	 */
	public static final int MAX_IR_V4_NATIVE_EXCLUDE = 200;
	public static final int MAX_IR_V6_NATIVE_EXCLUDE = 48;
	public static final int MAX_IR_V4_LEGACY_SUBTRACT = 64;
	public static final int MAX_IR_V6_LEGACY_SUBTRACT = 16;

	private static final Map<String, IPRangeSet> mRangeCache = new HashMap<>();
	private static final Map<String, Integer> mDomainCountCache = new HashMap<>();
	private static volatile boolean sSourceCountsLoaded = false;
	private static volatile IPRangeSet sCachedBypassSet = null;
	private static volatile String sCachedBypassKey = null;

	private RoutingManager()
	{
	}

	/**
	 * The predefined rules, in the order they are shown (and, for route
	 * rules, evaluated, v2ray-style: first match conceptually wins, more
	 * specific bypasses such as private networks come first).
	 *
	 * @return rules with default (not persisted) enabled states
	 */
	public static List<RoutingRule> getPresetRules()
	{
		List<RoutingRule> rules = new ArrayList<>(4);
		rules.add(new RoutingRule(
			RULE_BYPASS_PRIVATE, "geoip:private",
			RoutingRule.SelectorKind.GEOIP, RoutingAction.BYPASS_VPN,
			"geoip-private.txt",
			"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/private.txt",
			true,
			R.string.routing_rule_bypass_private_title,
			R.string.routing_rule_bypass_private_desc));
		rules.add(new RoutingRule(
			RULE_BLOCK_ADS, "geosite:category-ads-all",
			RoutingRule.SelectorKind.GEOSITE, RoutingAction.BLOCK,
			"geosite-category-ads-all.txt",
			"https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt",
			true,
			R.string.routing_rule_block_ads_title,
			R.string.routing_rule_block_ads_desc));
		rules.add(new RoutingRule(
			RULE_BYPASS_IR_IP, "geoip:ir",
			RoutingRule.SelectorKind.GEOIP, RoutingAction.BYPASS_VPN,
			"geoip-ir.txt",
			"https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ir.txt",
			false,
			R.string.routing_rule_bypass_ir_ip_title,
			R.string.routing_rule_bypass_ir_ip_desc));
		rules.add(new RoutingRule(
			RULE_BYPASS_IR_DOMAINS, "geosite:ir",
			RoutingRule.SelectorKind.GEOSITE, RoutingAction.BYPASS_VPN,
			"geosite-ir.txt",
			"https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt",
			false,
			R.string.routing_rule_bypass_ir_domains_title,
			R.string.routing_rule_bypass_ir_domains_desc));
		return rules;
	}

	/**
	 * Preset rules with the persisted per-rule enabled states applied.
	 */
	public static List<RoutingRule> loadRules(Context context)
	{
		List<RoutingRule> rules = getPresetRules();
		for (RoutingRule rule : rules)
		{
			rule.setEnabled(isRuleEnabled(context, rule));
		}
		return rules;
	}

	public static boolean isMasterEnabled(Context context)
	{
		return prefs(context).getBoolean(PREF_MASTER_ENABLED, true);
	}

	public static void setMasterEnabled(Context context, boolean enabled)
	{
		prefs(context).edit().putBoolean(PREF_MASTER_ENABLED, enabled).apply();
	}

	public static boolean isRuleEnabled(Context context, RoutingRule rule)
	{
		return prefs(context).getBoolean(PREF_RULE_PREFIX + rule.getId(), rule.isDefaultEnabled());
	}

	public static void setRuleEnabled(Context context, String ruleId, boolean enabled)
	{
		prefs(context).edit().putBoolean(PREF_RULE_PREFIX + ruleId, enabled).apply();
	}

	/**
	 * Whether the block-ads rule is currently enabled (default on).
	 */
	public static boolean isBlockAdsEnabled(Context context)
	{
		return prefs(context).getBoolean(PREF_RULE_PREFIX + RULE_BLOCK_ADS, true);
	}

	/**
	 * Whether connections should resolve via the ad-blocking DNS servers.
	 * This is what makes the block-ads rule actually filter ads on-device:
	 * ad/tracker domains resolve to 0.0.0.0. An explicitly configured
	 * profile DNS always wins and disables this.
	 *
	 * @param profileHasCustomDns whether the active profile sets its own DNS servers
	 */
	public static boolean useAdblockDns(Context context, boolean profileHasCustomDns)
	{
		return useAdblockDns(isMasterEnabled(context), isBlockAdsEnabled(context),
			profileHasCustomDns);
	}

	/**
	 * Pure-logic variant of {@link #useAdblockDns(Context, boolean)}, safe to unit test.
	 */
	public static boolean useAdblockDns(boolean masterEnabled, boolean blockAdsEnabled,
										boolean profileHasCustomDns)
	{
		return masterEnabled && blockAdsEnabled && !profileHasCustomDns;
	}

	/**
	 * Return the Google DNS servers used alongside local ad-blocking,
	 * optionally including IPv6 servers.
	 */
	public static String getAdBlockDnsServers(boolean includeIpv6)
	{
		return includeIpv6 ? ADBLOCK_DNS_SERVERS + " " + ADBLOCK_DNS_SERVERS_V6 : ADBLOCK_DNS_SERVERS;
	}

	/**
	 * Alias for {@link #useAdblockDns(Context, boolean)}.
	 */
	public static boolean isAdBlockDnsActive(Context context, boolean profileHasCustomDns)
	{
		return useAdblockDns(context, profileHasCustomDns);
	}

	/**
	 * Return the effective DNS servers for a connection: {@link #ADBLOCK_DNS_SERVERS}
	 * when {@link #isAdBlockDnsActive(Context, boolean)} is true, otherwise the
	 * profile's configured DNS servers.
	 */
	public static String getEffectiveDnsServers(Context context, String profileDnsServers)
	{
		boolean hasCustom = profileDnsServers != null && !profileDnsServers.trim().isEmpty();
		if (isAdBlockDnsActive(context, hasCustom))
		{
			return ADBLOCK_DNS_SERVERS;
		}
		return profileDnsServers;
	}

	/**
	 * Merge all enabled route-enforced rules into the given subnet sets.
	 * Called while the tunnel is built, before any route is announced to
	 * {@code VpnService.Builder}, so bypassed ranges reliably stay outside
	 * the tunnel.
	 *
	 * @param includedV4 profile included subnets, IPv4 leg (may be added to)
	 * @param includedV6 profile included subnets, IPv6 leg (may be added to)
	 * @param excludedSubnets profile excluded subnets (may be added to)
	 * @return number of IP ranges contributed by routing rules
	 */
	public static synchronized int applyRoutingToSubnets(Context context, IPRangeSet includedV4,
											IPRangeSet includedV6, IPRangeSet excludedSubnets)
	{
		return applyRoutingToSubnets(context, includedV4, includedV6, excludedSubnets, true);
	}

	/**
	 * Merge all enabled route-enforced rules into the given subnet sets,
	 * capping large GeoIP sets (like {@code geoip:ir}) to keep Android's
	 * {@code LinkProperties} route count lightweight and prevent system-wide UI
	 * or Binder stalls.
	 *
	 * @param useNativeExclude true on Android 13+ (API 33+) where {@code excludeRoute}
	 *                         is 1:1, false on older APIs where complement subtraction
	 *                         expands each excluded CIDR
	 */
	public static synchronized int applyRoutingToSubnets(Context context, IPRangeSet includedV4,
											IPRangeSet includedV6, IPRangeSet excludedSubnets,
											boolean useNativeExclude)
	{
		if (!isMasterEnabled(context))
		{
			return 0;
		}
		StringBuilder keyBuilder = new StringBuilder();
		keyBuilder.append(useNativeExclude ? "native:" : "legacy:");
		List<RoutingRule> activeRules = new ArrayList<>();
		for (RoutingRule rule : loadRules(context))
		{
			if (rule.isEnabled() && rule.isRouteEnforced())
			{
				activeRules.add(rule);
				keyBuilder.append(rule.getId()).append(';');
			}
		}
		String currentKey = keyBuilder.toString();
		if (sCachedBypassSet != null && currentKey.equals(sCachedBypassKey))
		{
			excludedSubnets.add(sCachedBypassSet);
			return sCachedBypassSet.size();
		}

		IPRangeSet combinedBypass = new IPRangeSet();
		int applied = 0;
		for (RoutingRule rule : activeRules)
		{
			try
			{
				IPRangeSet ranges = loadGeoIpRanges(context, rule.getAssetFile());
				if (ranges == null || ranges.size() == 0)
				{
					continue;
				}
				if (RULE_BYPASS_IR_IP.equals(rule.getId()))
				{
					int maxV4 = useNativeExclude ? MAX_IR_V4_NATIVE_EXCLUDE : MAX_IR_V4_LEGACY_SUBTRACT;
					int maxV6 = useNativeExclude ? MAX_IR_V6_NATIVE_EXCLUDE : MAX_IR_V6_LEGACY_SUBTRACT;
					ranges = compactGeoIpRanges(ranges, maxV4, maxV6);
				}
				if (rule.getAction() == RoutingAction.BYPASS_VPN)
				{
					combinedBypass.add(ranges);
				}
				else if (rule.getAction() == RoutingAction.VIA_VPN)
				{
					for (IPRange range : ranges)
					{
						if (range.getFrom() instanceof Inet4Address)
						{
							includedV4.add(range);
						}
						else
						{
							includedV6.add(range);
						}
					}
				}
				applied += ranges.size();
			}
			catch (Exception e)
			{	/* a single bad rule must never break tunnel establishment */
				Log.w(TAG, "Skipping routing rule " + rule.getId(), e);
			}
		}
		sCachedBypassSet = combinedBypass;
		sCachedBypassKey = currentKey;
		excludedSubnets.add(combinedBypass);
		return applied;
	}

	/**
	 * Keep at most {@code maxV4} IPv4 and {@code maxV6} IPv6 ranges from a large
	 * GeoIP set, prioritizing the largest CIDR blocks (shortest prefix lengths)
	 * first so the majority of address space is covered without overloading
	 * Android's {@code VpnService.Builder} route table.
	 */
	public static IPRangeSet compactGeoIpRanges(IPRangeSet source, int maxV4, int maxV6)
	{
		if (source == null || source.size() <= maxV4 + maxV6)
		{
			return source;
		}
		List<IPRange> v4 = new ArrayList<>();
		List<IPRange> v6 = new ArrayList<>();
		for (IPRange r : source)
		{
			if (r.getFrom() instanceof Inet4Address)
			{
				v4.add(r);
			}
			else
			{
				v6.add(r);
			}
		}
		java.util.Comparator<IPRange> byPrefixAsc = (a, b) -> {
			int pa = a.getPrefix() != null ? a.getPrefix() : (a.getFrom() instanceof Inet4Address ? 32 : 128);
			int pb = b.getPrefix() != null ? b.getPrefix() : (b.getFrom() instanceof Inet4Address ? 32 : 128);
			return Integer.compare(pa, pb);
		};
		if (v4.size() > maxV4)
		{
			java.util.Collections.sort(v4, byPrefixAsc);
			v4 = v4.subList(0, maxV4);
		}
		if (v6.size() > maxV6)
		{
			java.util.Collections.sort(v6, byPrefixAsc);
			v6 = v6.subList(0, maxV6);
		}
		IPRangeSet compact = new IPRangeSet();
		compact.addAll(v4);
		compact.addAll(v6);
		return compact;
	}

	/**
	 * Load (and cache per process) the CIDR ranges of a bundled
	 * {@code geoip:*} database.
	 *
	 * @return ranges, or null if the asset is missing/unreadable
	 */
	public static synchronized IPRangeSet loadGeoIpRanges(Context context, String assetFile)
	{
		IPRangeSet cached = mRangeCache.get(assetFile);
		if (cached != null)
		{
			return cached;
		}
		IPRangeSet ranges;
		try
		{
			InputStream in = context.getAssets().open(ASSET_DIR + "/" + assetFile);
			try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)))
			{
				ranges = parseCidrReader(reader);
			}
		}
		catch (Exception e)
		{
			Log.w(TAG, "Could not load routing database " + assetFile, e);
			return null;
		}
		mRangeCache.put(assetFile, ranges);
		return ranges;
	}

	/**
	 * Stream CIDR/range lines directly from a {@link BufferedReader} into an {@link IPRangeSet}
	 * without buffering all lines into an intermediate list.
	 */
	public static IPRangeSet parseCidrReader(BufferedReader reader) throws java.io.IOException
	{
		IPRangeSet set = new IPRangeSet();
		String line;
		while ((line = reader.readLine()) != null)
		{
			parseCidrLine(line, set);
		}
		return set;
	}

	/**
	 * Parse CIDR/range lines into a set. Blank lines, {@code #} comments and
	 * invalid entries are skipped so a single bad line can never poison a
	 * whole database. Pure Java, safe to unit test.
	 */
	public static IPRangeSet parseCidrLines(Iterable<String> lines)
	{
		IPRangeSet set = new IPRangeSet();
		for (String raw : lines)
		{
			parseCidrLine(raw, set);
		}
		return set;
	}

	private static void parseCidrLine(String raw, IPRangeSet set)
	{
		if (raw == null)
		{
			return;
		}
		String line = raw.trim();
		if (line.isEmpty() || line.charAt(0) == '#')
		{
			return;
		}
		/* guard against trailing comments, e.g. "1.2.3.0/24 # comment" */
		int comment = line.indexOf('#');
		if (comment >= 0)
		{
			line = line.substring(0, comment).trim();
			if (line.isEmpty())
			{
				return;
			}
		}
		/* guard against inline whitespace garbage */
		for (int i = 0; i < line.length(); i++)
		{
			char c = line.charAt(i);
			if (c == ' ' || c == '\t')
			{
				return;
			}
		}
		IPRange range = parseFastCidr(line);
		if (range != null)
		{
			set.add(range);
		}
	}

	/**
	 * Fast numeric IPv4/IPv6 CIDR and range parser without regex or {@code InetAddress.getByName()}.
	 *
	 * @return parsed {@link IPRange}, or {@code null} if invalid
	 */
	public static IPRange parseFastCidr(String line)
	{
		if (line == null || line.isEmpty())
		{
			return null;
		}
		int dash = line.indexOf('-');
		if (dash >= 0)
		{
			if (line.indexOf('/') >= 0)
			{
				return null;
			}
			byte[] left = parseIpLiteral(line, 0, dash);
			byte[] right = parseIpLiteral(line, dash + 1, line.length());
			if (left == null || right == null || left.length != right.length)
			{
				return null;
			}
			return IPRange.fromRangeBytes(left, right);
		}
		int slash = line.indexOf('/');
		int addrEnd = (slash >= 0) ? slash : line.length();
		byte[] addr = parseIpLiteral(line, 0, addrEnd);
		if (addr == null)
		{
			return null;
		}
		int maxPrefix = addr.length * 8;
		int prefix;
		if (slash >= 0)
		{
			int pStart = slash + 1;
			if (pStart >= line.length())
			{
				return null;
			}
			int val = 0;
			for (int i = pStart; i < line.length(); i++)
			{
				char c = line.charAt(i);
				if (c < '0' || c > '9')
				{
					return null;
				}
				val = val * 10 + (c - '0');
				if (val > maxPrefix)
				{
					return null;
				}
			}
			prefix = val;
		}
		else
		{
			prefix = maxPrefix;
		}
		return IPRange.fromBytes(addr, prefix);
	}

	private static byte[] parseIpLiteral(String s, int start, int end)
	{
		if (start >= end)
		{
			return null;
		}
		for (int i = start; i < end; i++)
		{
			if (s.charAt(i) == ':')
			{
				return parseIPv6(s, start, end);
			}
		}
		return parseIPv4(s, start, end);
	}

	private static byte[] parseIPv4(String s, int start, int end)
	{
		byte[] out = new byte[4];
		int octetIdx = 0;
		int val = 0;
		int digits = 0;
		for (int i = start; i < end; i++)
		{
			char c = s.charAt(i);
			if (c == '.')
			{
				if (digits == 0 || octetIdx >= 3)
				{
					return null;
				}
				out[octetIdx++] = (byte)val;
				val = 0;
				digits = 0;
			}
			else if (c >= '0' && c <= '9')
			{
				if (digits >= 3)
				{
					return null;
				}
				val = val * 10 + (c - '0');
				if (val > 255)
				{
					return null;
				}
				digits++;
			}
			else
			{
				return null;
			}
		}
		if (digits == 0 || octetIdx != 3)
		{
			return null;
		}
		out[3] = (byte)val;
		return out;
	}

	private static int hexVal(char c)
	{
		if (c >= '0' && c <= '9') return c - '0';
		if (c >= 'a' && c <= 'f') return c - 'a' + 10;
		if (c >= 'A' && c <= 'F') return c - 'A' + 10;
		return -1;
	}

	private static byte[] parseIPv6(String s, int start, int end)
	{
		byte[] out = new byte[16];
		int[] head = new int[8];
		int headLen = 0;
		int[] tail = new int[8];
		int tailLen = 0;
		boolean seenDoubleColon = false;
		int i = start;

		if (s.charAt(i) == ':')
		{
			if (i + 1 >= end || s.charAt(i + 1) != ':')
			{
				return null;
			}
			seenDoubleColon = true;
			i += 2;
			if (i == end)
			{
				return out;
			}
		}

		while (i < end)
		{
			int groupStart = i;
			int val = 0;
			int digits = 0;
			boolean hasDot = false;
			while (i < end)
			{
				char c = s.charAt(i);
				if (c == ':')
				{
					break;
				}
				if (c == '.')
				{
					hasDot = true;
					break;
				}
				int hex = hexVal(c);
				if (hex < 0 || digits >= 4)
				{
					return null;
				}
				val = (val << 4) | hex;
				digits++;
				i++;
			}
			if (hasDot)
			{
				byte[] v4 = parseIPv4(s, groupStart, end);
				if (v4 == null)
				{
					return null;
				}
				int g1 = ((v4[0] & 0xff) << 8) | (v4[1] & 0xff);
				int g2 = ((v4[2] & 0xff) << 8) | (v4[3] & 0xff);
				if (headLen + tailLen + 2 > 8)
				{
					return null;
				}
				if (seenDoubleColon)
				{
					tail[tailLen++] = g1;
					tail[tailLen++] = g2;
				}
				else
				{
					head[headLen++] = g1;
					head[headLen++] = g2;
				}
				break;
			}
			if (digits == 0 || headLen + tailLen >= 8)
			{
				return null;
			}
			if (seenDoubleColon)
			{
				tail[tailLen++] = val;
			}
			else
			{
				head[headLen++] = val;
			}
			if (i == end)
			{
				break;
			}
			/* consume ':' */
			i++;
			if (i == end)
			{
				return null;
			}
			if (s.charAt(i) == ':')
			{
				if (seenDoubleColon)
				{
					return null;
				}
				seenDoubleColon = true;
				i++;
				if (i == end)
				{
					break;
				}
			}
		}

		if (seenDoubleColon)
		{
			if (headLen + tailLen >= 8)
			{
				return null;
			}
		}
		else if (headLen != 8)
		{
			return null;
		}

		for (int h = 0; h < headLen; h++)
		{
			out[h * 2] = (byte)(head[h] >> 8);
			out[h * 2 + 1] = (byte)(head[h] & 0xff);
		}
		int tailOffset = 16 - tailLen * 2;
		for (int t = 0; t < tailLen; t++)
		{
			out[tailOffset + t * 2] = (byte)(tail[t] >> 8);
			out[tailOffset + t * 2 + 1] = (byte)(tail[t] & 0xff);
		}
		return out;
	}

	/**
	 * Fast rule entry count lookup from {@code assets/routing/routing-sources.json},
	 * falling back to streaming line count if the metadata entry is missing.
	 *
	 * @return entry count, or -1 if the asset is missing/unreadable
	 */
	public static synchronized int getRuleEntryCount(Context context, String assetFile)
	{
		Integer cached = mDomainCountCache.get(assetFile);
		if (cached != null)
		{
			return cached;
		}
		if (!sSourceCountsLoaded)
		{
			sSourceCountsLoaded = true;
			try
			{
				InputStream in = context.getAssets().open(ASSET_DIR + "/routing-sources.json");
				StringBuilder json = new StringBuilder();
				try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)))
				{
					String line;
					while ((line = reader.readLine()) != null)
					{
						json.append(line);
					}
				}
				mDomainCountCache.putAll(parseSourceEntryCounts(json.toString()));
			}
			catch (Exception e)
			{
				Log.w(TAG, "Could not read entry counts from routing-sources.json", e);
			}
			cached = mDomainCountCache.get(assetFile);
			if (cached != null)
			{
				return cached;
			}
		}
		int count = countDomainsStreaming(context, assetFile);
		if (count >= 0)
		{
			mDomainCountCache.put(assetFile, count);
		}
		return count;
	}

	/**
	 * Parse per-file entry counts from {@code routing-sources.json} content.
	 * Pure Java (no {@code org.json} dependency), safe to unit test on JVM.
	 */
	public static Map<String, Integer> parseSourceEntryCounts(String jsonContent)
	{
		Map<String, Integer> counts = new HashMap<>();
		if (jsonContent == null || jsonContent.isEmpty())
		{
			return counts;
		}
		int dbIdx = jsonContent.indexOf("\"databases\"");
		if (dbIdx < 0)
		{
			return counts;
		}
		int arrStart = jsonContent.indexOf('[', dbIdx);
		if (arrStart < 0)
		{
			return counts;
		}
		int i = arrStart + 1;
		int len = jsonContent.length();
		while (i < len)
		{
			char c = jsonContent.charAt(i);
			if (c == ']')
			{
				break;
			}
			if (c == '{')
			{
				int objEnd = findMatchingBrace(jsonContent, i);
				if (objEnd < 0)
				{
					break;
				}
				String obj = jsonContent.substring(i, objEnd + 1);
				String file = extractJsonString(obj, "file");
				int entries = extractJsonInt(obj, "entries");
				if (file != null && !file.isEmpty() && entries >= 0)
				{
					counts.put(file, entries);
				}
				i = objEnd + 1;
			}
			else
			{
				i++;
			}
		}
		return counts;
	}

	private static int findMatchingBrace(String s, int openIdx)
	{
		int depth = 0;
		boolean inStr = false;
		for (int i = openIdx; i < s.length(); i++)
		{
			char c = s.charAt(i);
			if (inStr)
			{
				if (c == '\\')
				{
					i++;
				}
				else if (c == '"')
				{
					inStr = false;
				}
			}
			else
			{
				if (c == '"')
				{
					inStr = true;
				}
				else if (c == '{')
				{
					depth++;
				}
				else if (c == '}')
				{
					if (--depth == 0)
					{
						return i;
					}
				}
			}
		}
		return -1;
	}

	private static String extractJsonString(String obj, String key)
	{
		String pattern = "\"" + key + "\"";
		int idx = obj.indexOf(pattern);
		if (idx < 0) return null;
		int colon = obj.indexOf(':', idx + pattern.length());
		if (colon < 0) return null;
		int q1 = obj.indexOf('"', colon + 1);
		if (q1 < 0) return null;
		int q2 = obj.indexOf('"', q1 + 1);
		if (q2 < 0) return null;
		return obj.substring(q1 + 1, q2);
	}

	private static int extractJsonInt(String obj, String key)
	{
		String pattern = "\"" + key + "\"";
		int idx = obj.indexOf(pattern);
		if (idx < 0) return -1;
		int colon = obj.indexOf(':', idx + pattern.length());
		if (colon < 0) return -1;
		int i = colon + 1;
		while (i < obj.length() && Character.isWhitespace(obj.charAt(i)))
		{
			i++;
		}
		int val = 0;
		int digits = 0;
		while (i < obj.length())
		{
			char c = obj.charAt(i);
			if (c >= '0' && c <= '9')
			{
				val = val * 10 + (c - '0');
				digits++;
				i++;
			}
			else
			{
				break;
			}
		}
		return digits > 0 ? val : -1;
	}

	/**
	 * Count the domains in a bundled {@code geosite:*} database. Uses the
	 * cached {@code routing-sources.json} count when available and falls back
	 * to streaming the asset file.
	 *
	 * @return domain count, or -1 if the asset is missing/unreadable
	 */
	public static synchronized int countDomains(Context context, String assetFile)
	{
		return getRuleEntryCount(context, assetFile);
	}

	private static int countDomainsStreaming(Context context, String assetFile)
	{
		int count = 0;
		try
		{
			InputStream in = context.getAssets().open(ASSET_DIR + "/" + assetFile);
			try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)))
			{
				String line;
				while ((line = reader.readLine()) != null)
				{
					line = line.trim();
					if (!line.isEmpty() && !line.startsWith("#"))
					{
						count++;
					}
				}
			}
		}
		catch (Exception e)
		{
			Log.w(TAG, "Could not count routing database " + assetFile, e);
			return -1;
		}
		return count;
	}

	/**
	 * Stream a domain rule to the given output as an importable filter list:
	 * hosts format ({@code 0.0.0.0 domain}) for BLOCK rules, plain domain
	 * list for bypass rules (for split-DNS setups). Streams the asset so
	 * even the ~190k entry ad list exports without memory spikes.
	 *
	 * @return number of domains written
	 */
	public static long writeFilterList(Context context, RoutingRule rule, OutputStream out) throws Exception
	{
		long written = 0;
		boolean block = rule.getAction() == RoutingAction.BLOCK;
		InputStream in = context.getAssets().open(ASSET_DIR + "/" + rule.getAssetFile());
		try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
			 BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8)))
		{
			writer.write("# strongSwan routing export: " + rule.getTag());
			writer.newLine();
			writer.write("# source: " + rule.getSourceUrl());
			writer.newLine();
			if (block)
			{
				writer.write("# hosts format: point your DNS at a resolver using this file, or import it into AdGuard Home / Pi-hole");
				writer.newLine();
			}
			else
			{
				writer.write("# domain bypass list: resolve these via your direct (non-VPN) DNS / split-DNS setup");
				writer.newLine();
			}
			String line;
			while ((line = reader.readLine()) != null)
			{
				line = line.trim();
				if (line.isEmpty() || line.startsWith("#"))
				{
					continue;
				}
				if (block)
				{
					writer.write("0.0.0.0 ");
				}
				writer.write(line);
				writer.newLine();
				written++;
			}
			writer.flush();
		}
		return written;
	}

	/**
	 * One-line summary of the bundled databases for the routing screen
	 * footer, e.g. {@code "Databases 2026-09-10 - 321k entries"}.
	 */
	public static String getDatabaseInfo(Context context)
	{
		try
		{
			InputStream in = context.getAssets().open(ASSET_DIR + "/routing-sources.json");
			StringBuilder json = new StringBuilder();
			try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)))
			{
				String line;
				while ((line = reader.readLine()) != null)
				{
					json.append(line);
				}
			}
			JSONObject root = new JSONObject(json.toString());
			String generated = root.optString("generated", "");
			JSONArray databases = root.optJSONArray("databases");
			long total = 0;
			if (databases != null)
			{
				for (int i = 0; i < databases.length(); i++)
				{
					total += databases.optJSONObject(i).optLong("entries", 0);
				}
			}
			String amount = total >= 1000 ? (total / 1000) + "k" : String.valueOf(total);
			return generated.isEmpty()
				? context.getString(R.string.routing_db_info_unknown, amount)
				: context.getString(R.string.routing_db_info, generated, amount);
		}
		catch (Exception e)
		{
			Log.w(TAG, "Could not read routing-sources.json", e);
			return context.getString(R.string.routing_db_info_unknown, "?");
		}
	}

	private static SharedPreferences prefs(Context context)
	{
		return PreferenceManager.getDefaultSharedPreferences(context);
	}
}
