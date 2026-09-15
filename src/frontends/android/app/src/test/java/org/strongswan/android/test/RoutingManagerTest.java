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

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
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
}
