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
	 * Suggested ad-blocking DNS servers (AdGuard default, blocks ads/trackers).
	 * Space separated so the value can be pasted directly into the profile's
	 * DNS servers field. Offered as a one-tap copy helper on the routing
	 * screen because BLOCK rules over domain lists are DNS enforced.
	 */
	public static final String ADBLOCK_DNS_SERVERS = "94.140.14.14 94.140.15.15";

	private static final Map<String, IPRangeSet> mRangeCache = new HashMap<>();
	private static final Map<String, Integer> mDomainCountCache = new HashMap<>();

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
	public static int applyRoutingToSubnets(Context context, IPRangeSet includedV4,
											IPRangeSet includedV6, IPRangeSet excludedSubnets)
	{
		if (!isMasterEnabled(context))
		{
			return 0;
		}
		int applied = 0;
		for (RoutingRule rule : loadRules(context))
		{
			if (!rule.isEnabled() || !rule.isRouteEnforced())
			{
				continue;
			}
			try
			{
				IPRangeSet ranges = loadGeoIpRanges(context, rule.getAssetFile());
				if (ranges == null || ranges.size() == 0)
				{
					continue;
				}
				if (rule.getAction() == RoutingAction.BYPASS_VPN)
				{
					excludedSubnets.add(ranges);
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
				for (IPRange ignored : ranges)
				{
					applied++;
				}
			}
			catch (Exception e)
			{	/* a single bad rule must never break tunnel establishment */
				Log.w(TAG, "Skipping routing rule " + rule.getId(), e);
			}
		}
		return applied;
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
		IPRangeSet ranges = new IPRangeSet();
		try
		{
			InputStream in = context.getAssets().open(ASSET_DIR + "/" + assetFile);
			try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)))
			{
				List<String> lines = new ArrayList<>();
				String line;
				while ((line = reader.readLine()) != null)
				{
					lines.add(line);
				}
				ranges = parseCidrLines(lines);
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
	 * Parse CIDR/range lines into a set. Blank lines, {@code #} comments and
	 * invalid entries are skipped so a single bad line can never poison a
	 * whole database. Pure Java, safe to unit test.
	 */
	public static IPRangeSet parseCidrLines(Iterable<String> lines)
	{
		IPRangeSet set = new IPRangeSet();
		for (String raw : lines)
		{
			if (raw == null)
			{
				continue;
			}
			String line = raw.trim();
			if (line.isEmpty() || line.startsWith("#"))
			{
				continue;
			}
			/* guard against trailing comments, e.g. "1.2.3.0/24 # comment" */
			int comment = line.indexOf('#');
			if (comment >= 0)
			{
				line = line.substring(0, comment).trim();
			}
			/* guard against inline whitespace garbage */
			if (line.contains(" ") || line.contains("\t"))
			{
				continue;
			}
			try
			{
				set.add(new IPRange(line));
			}
			catch (Exception ignored)
			{	/* skip invalid entries */
			}
		}
		return set;
	}

	/**
	 * Count the domains in a bundled {@code geosite:*} database. The file is
	 * streamed, never fully loaded, and the result is cached per process.
	 *
	 * @return domain count, or -1 if the asset is missing/unreadable
	 */
	public static synchronized int countDomains(Context context, String assetFile)
	{
		Integer cached = mDomainCountCache.get(assetFile);
		if (cached != null)
		{
			return cached;
		}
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
		mDomainCountCache.put(assetFile, count);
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
