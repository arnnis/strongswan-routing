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

package org.strongswan.android.test;

import org.junit.Test;
import org.strongswan.android.routing.RoutingAction;
import org.strongswan.android.routing.RoutingManager;
import org.strongswan.android.routing.RoutingRule;
import org.strongswan.android.utils.IPRange;
import org.strongswan.android.utils.IPRangeSet;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class RoutingManagerTest
{
	private RoutingRule find(List<RoutingRule> rules, String id)
	{
		for (RoutingRule rule : rules)
		{
			if (rule.getId().equals(id))
			{
				return rule;
			}
		}
		throw new AssertionError("rule not found: " + id);
	}

	@Test
	public void presetsAreSane()
	{
		List<RoutingRule> rules = RoutingManager.getPresetRules();
		assertEquals("four predefined rules", 4, rules.size());

		Set<String> ids = new HashSet<>();
		Set<String> assets = new HashSet<>();
		for (RoutingRule rule : rules)
		{
			assertTrue("unique rule id " + rule.getId(), ids.add(rule.getId()));
			assertTrue("unique asset " + rule.getAssetFile(), assets.add(rule.getAssetFile()));
			assertTrue("v2ray-style tag " + rule.getTag(),
				rule.getTag().startsWith("geoip:") || rule.getTag().startsWith("geosite:"));
			assertFalse("source url present", rule.getSourceUrl().isEmpty());
		}
	}

	@Test
	public void adRuleIsBlockByDefault()
	{
		RoutingRule ads = find(RoutingManager.getPresetRules(), "block-ads");
		assertEquals(RoutingRule.SelectorKind.GEOSITE, ads.getKind());
		assertEquals(RoutingAction.BLOCK, ads.getAction());
		assertTrue(ads.isDefaultEnabled());
		assertTrue(ads.isEnabled());
		assertFalse("domain lists are DNS enforced, not route enforced", ads.isRouteEnforced());
	}

	@Test
	public void irIpRuleIsBypassByDefault()
	{
		RoutingRule ir = find(RoutingManager.getPresetRules(), "bypass-ir-ip");
		assertEquals(RoutingRule.SelectorKind.GEOIP, ir.getKind());
		assertEquals(RoutingAction.BYPASS_VPN, ir.getAction());
		assertFalse("IR bypass is opt-in", ir.isDefaultEnabled());
		assertTrue(ir.isRouteEnforced());
	}

	@Test
	public void privateBypassIsOnByDefault()
	{
		RoutingRule priv = find(RoutingManager.getPresetRules(), "bypass-private");
		assertEquals(RoutingAction.BYPASS_VPN, priv.getAction());
		assertTrue(priv.isDefaultEnabled());
		assertTrue(priv.isRouteEnforced());
	}

	@Test
	public void parseCidrLinesSkipsGarbage()
	{
		List<String> lines = Arrays.asList(
			"5.52.0.0/16",
			"  2.176.0.0/12  ",
			"",
			"   ",
			"# a comment",
			"2001:470:d:9bd::/64",
			"not-an-ip",
			"1.2.3.4/33",
			"10.0.0.1");
		IPRangeSet set = RoutingManager.parseCidrLines(lines);
		/* 5.52.0.0/16, 2.176.0.0/12, 2001:470:d:9bd::/64, 10.0.0.1/32 */
		assertEquals(4, set.size());
	}

	@Test
	public void parsedRangesMerge()
	{
		IPRangeSet set = RoutingManager.parseCidrLines(Arrays.asList(
			"10.0.0.0/9", "10.128.0.0/9"));
		assertEquals("adjacent ranges merge", 1, set.size());
		assertEquals("10.0.0.0/8", set.toString());
	}

	@Test
	public void excludedIrRangeLeavesHoleInFullRoute() throws Exception
	{
		IPRangeSet full = new IPRangeSet();
		full.add(new IPRange("0.0.0.0/0"));
		IPRangeSet ir = RoutingManager.parseCidrLines(Arrays.asList(
			"5.52.0.0/16", "2.176.0.0/12"));
		full.remove(ir);
		IPRange sample = new IPRange("5.52.0.1/32");
		for (IPRange remaining : full.subnets())
		{
			assertFalse("bypassed IR address must not stay in the tunnel route",
				remaining.contains(sample));
		}
		assertTrue("tunnel still carries everything else", full.size() > 0);
	}

	@Test
	public void privateRangesParse()
	{
		IPRangeSet priv = RoutingManager.parseCidrLines(Arrays.asList(
			"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"));
		assertEquals(4, priv.size());
	}

	@Test
	public void ruleIdConstantsMatchPresets()
	{
		List<RoutingRule> rules = RoutingManager.getPresetRules();
		assertEquals(RoutingManager.RULE_BLOCK_ADS, find(rules, "block-ads").getId());
		assertEquals(RoutingManager.RULE_BYPASS_IR_IP, find(rules, "bypass-ir-ip").getId());
		assertEquals(RoutingManager.RULE_BYPASS_PRIVATE, find(rules, "bypass-private").getId());
		assertEquals(RoutingManager.RULE_BYPASS_IR_DOMAINS, find(rules, "bypass-ir-domains").getId());
	}

	@Test
	public void adblockDnsNeedsMasterRuleAndNoCustomDns()
	{
		assertTrue(RoutingManager.useAdblockDns(true, true, false));
		assertFalse("master off disables everything", RoutingManager.useAdblockDns(false, true, false));
		assertFalse("rule off disables ad DNS", RoutingManager.useAdblockDns(true, false, false));
		assertFalse("explicit profile DNS always wins", RoutingManager.useAdblockDns(true, true, true));
		assertFalse("all off", RoutingManager.useAdblockDns(false, false, true));
	}

	@Test
	public void googleDnsConstantsAndHelper()
	{
		assertEquals("8.8.8.8 8.8.4.4", RoutingManager.ADBLOCK_DNS_SERVERS);
		assertEquals("2001:4860:4860::8888 2001:4860:4860::8844", RoutingManager.ADBLOCK_DNS_SERVERS_V6);
		assertEquals("8.8.8.8 8.8.4.4", RoutingManager.getAdBlockDnsServers(false));
		assertEquals("8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844",
			RoutingManager.getAdBlockDnsServers(true));
	}

	@Test
	public void fastCidrParserEdgeCases()
	{
		/* Valid IPv4 & IPv6 CIDRs, plain IPs, and ranges */
		assertNotNull(RoutingManager.parseFastCidr("0.0.0.0/0"));
		assertNotNull(RoutingManager.parseFastCidr("10.0.0.1/32"));
		assertNotNull(RoutingManager.parseFastCidr("10.0.0.1"));
		assertNotNull(RoutingManager.parseFastCidr("192.168.1.1-192.168.1.10"));
		assertNotNull(RoutingManager.parseFastCidr("::/0"));
		assertNotNull(RoutingManager.parseFastCidr("::1/128"));
		assertNotNull(RoutingManager.parseFastCidr("::1"));
		assertNotNull(RoutingManager.parseFastCidr("fe80::/10"));
		assertNotNull(RoutingManager.parseFastCidr("2001:0db8:85a3:0000:0000:8a2e:0370:7334/128"));
		assertNotNull(RoutingManager.parseFastCidr("::ffff:192.0.2.0/120"));

		/* Invalid entries must return null */
		String[] invalid = {
			null, "", "not-an-ip", "256.0.0.1/24", "1.2.3/24", "1.2.3.4.5/24",
			"1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/", "/24", "1.2.3.4/abc",
			":::/64", "2001::1::2/64", "2001:db8::/129", "1:2:3:4:5:6:7::8/64",
			"fe80::1%eth0/64", "10.0.0.1-2001:db8::1", "10.0.0.0/8-10.0.0.1"
		};
		for (String bad : invalid)
		{
			assertNull("expected null for invalid input: " + bad, RoutingManager.parseFastCidr(bad));
		}
	}

	@Test
	public void fastCidrReaderStreamingAndTiming() throws Exception
	{
		StringBuilder sb = new StringBuilder();
		sb.append("# header comment\n\n");
		for (int i = 0; i < 2100; i++)
		{
			int a = 1 + (i / 128);
			int b = (i % 128) * 2;
			sb.append(a).append('.').append(b).append(".0.0/24\n");
		}
		for (int i = 0; i < 700; i++)
		{
			sb.append("2a01:").append(Integer.toHexString(i)).append("::/48\n");
		}
		sb.append("45.52.0.0/16 # trailing comment\n");
		sb.append("bad line with spaces\n");

		long startNs = System.nanoTime();
		IPRangeSet parsed = RoutingManager.parseCidrReader(
			new BufferedReader(new StringReader(sb.toString())));
		long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
		System.out.println("BENCH RoutingManager.parseCidrReader(2801 CIDRs): " +
			elapsedMs + " ms, ranges=" + parsed.size());

		assertTrue("streaming CIDR parse should be fast (was " + elapsedMs + " ms)", elapsedMs < 500);
		assertEquals(2801, parsed.size());
	}

	@Test
	public void parseSourceEntryCountsHandlesJsonAndFallback()
	{
		String json = "{\"generated\":\"2026-09-10\",\"databases\":[" +
			"{\"file\":\"geosite-category-ads-all.txt\",\"entries\":186777}," +
			"{\"file\":\"geosite-ir.txt\",\"entries\":131652}" +
			"]}";
		Map<String, Integer> counts = RoutingManager.parseSourceEntryCounts(json);
		assertEquals(Integer.valueOf(186777), counts.get("geosite-category-ads-all.txt"));
		assertEquals(Integer.valueOf(131652), counts.get("geosite-ir.txt"));

		assertTrue(RoutingManager.parseSourceEntryCounts("not json").isEmpty());
		assertTrue(RoutingManager.parseSourceEntryCounts("").isEmpty());
	}

	@Test
	public void compactGeoIpRangesKeepsLargestPrefixesWithinBudget() throws Exception
	{
		StringBuilder sb = new StringBuilder();
		// 10 non-adjacent /24s and 2 /16s
		for (int i = 0; i < 10; i++)
		{
			sb.append("10.").append(i * 2).append(".0.0/24\n");
		}
		sb.append("5.0.0.0/16\n");
		sb.append("31.0.0.0/16\n");
		// 4 non-adjacent IPv6 /32s and 2 /48s
		sb.append("2a00:1450:4000::/48\n");
		sb.append("2a00:1450:4002::/48\n");
		for (int i = 0; i < 4; i++)
		{
			sb.append("2a01:5ec").append(i * 2).append("::/32\n");
		}
		IPRangeSet full = RoutingManager.parseCidrReader(new BufferedReader(new StringReader(sb.toString())));
		IPRangeSet compact = RoutingManager.compactGeoIpRanges(full, 4, 2);
		assertEquals(6, compact.size());
		String text = compact.toString();
		assertTrue(text.contains("5.0.0.0/16"));
		assertTrue(text.contains("31.0.0.0/16"));
	}
}
