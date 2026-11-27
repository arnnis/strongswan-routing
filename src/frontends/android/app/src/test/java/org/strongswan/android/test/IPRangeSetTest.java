/*
 * Copyright (C) 2017 Tobias Brunner
 *
 * Copyright (C) secunet Security Networks AG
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

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.strongswan.android.utils.IPRange;
import org.strongswan.android.utils.IPRangeSet;
import org.strongswan.android.utils.Utils;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;

public class IPRangeSetTest
{
	MockedStatic<Utils> mockedUtils;

	@Before
	public void initUtils() throws UnknownHostException
	{
		mockedUtils = Mockito.mockStatic(Utils.class);
		mockedUtils.when(() -> Utils.parseInetAddress(anyString())).thenAnswer(invocation -> InetAddress.getByName(invocation.getArgument(0)));
	}

	@After
	public void deinitUtils()
	{
		mockedUtils.close();
	}

	private void assertSubnets(IPRangeSet set, IPRange...exp)
	{
		Iterator<IPRange> subnets = set.subnets().iterator();
		if (exp.length == 0)
		{
			assertEquals("no subnets", false, subnets.hasNext());
			return;
		}
		for (IPRange e : exp)
		{
			assertEquals("has subnet", true, subnets.hasNext());
			assertEquals("range", e, subnets.next());
		}
		assertEquals("done", false, subnets.hasNext());
	}

	@Test
	public void testEmpty()
	{
		IPRangeSet set = new IPRangeSet();
		assertEquals("size", 0, set.size());
		assertSubnets(set);
	}

	@Test
	public void testAddDistinct() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		set.add(new IPRange("10.0.1.0/24"));
		assertEquals("size", 2, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/24"), new IPRange("192.168.1.0/24"));
	}

	@Test
	public void testAddAdjacent() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		set.add(new IPRange("192.168.2.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"), new IPRange("192.168.2.0/24"));
	}

	@Test
	public void testAddAdjacentJoin() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.add(new IPRange("192.168.3.0/24"));
		assertEquals("size", 2, set.size());
		set.add(new IPRange("192.168.2.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"), new IPRange("192.168.2.0/23"));
	}

	@Test
	public void testAddSame() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		set.add(new IPRange("192.168.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
	}

	@Test
	public void testAddLarger() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		set.add(new IPRange("192.168.0.0/16"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.0.0/16"));
		set.add(new IPRange("0.0.0.0/0"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("0.0.0.0/0"));
	}

	@Test
	public void testAddLargerMulti() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.add(new IPRange("10.0.1.0/24"));
		set.add(new IPRange("255.255.255.255/32"));
		assertEquals("size", 3, set.size());
		set.add(new IPRange("0.0.0.0/0"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("0.0.0.0/0"));
	}

	@Test
	public void testAddAll() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		List<IPRange> list = new ArrayList<>();
		list.add(new IPRange("192.168.1.0/24"));
		list.add(new IPRange("10.0.1.0/24"));
		list.add(new IPRange("255.255.255.255/32"));
		set.addAll(list);
		assertEquals("size", 3, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/24"), new IPRange("192.168.1.0/24"),
					  new IPRange("255.255.255.255/32"));
	}

	@Test
	public void testAddSet() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		IPRangeSet other = new IPRangeSet();
		other.add(new IPRange("192.168.1.0/24"));
		other.add(new IPRange("10.0.1.0/24"));
		other.add(new IPRange("255.255.255.255/32"));
		set.add(other);
		assertEquals("size", 3, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/24"), new IPRange("192.168.1.0/24"),
					  new IPRange("255.255.255.255/32"));
	}

	@Test
	public void testAddSetIdent() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.add(new IPRange("10.0.1.0/24"));
		set.add(new IPRange("255.255.255.255/32"));
		set.add(set);
		assertEquals("size", 3, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/24"), new IPRange("192.168.1.0/24"),
					  new IPRange("255.255.255.255/32"));
	}

	@Test
	public void testRemoveNothing() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.remove(new IPRange("192.168.2.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		set.remove(new IPRange("10.0.1.0/24"));
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
	}

	@Test
	public void testRemoveAll() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.remove(new IPRange("192.168.0.0/16"));
		assertEquals("size", 0, set.size());
		assertSubnets(set);
		set.add(new IPRange("192.168.1.0/24"));
		set.add(new IPRange("10.0.1.0/24"));
		set.add(new IPRange("255.255.255.255/32"));
		assertEquals("size", 3, set.size());
		set.remove(new IPRange("0.0.0.0/0"));
		assertEquals("size", 0, set.size());
		assertSubnets(set);
	}

	@Test
	public void testRemoveOverlap() throws UnknownHostException
	{
		IPRangeSet set = new IPRangeSet();
		set.add(new IPRange("192.168.1.0/24"));
		set.add(new IPRange("192.168.2.0/24"));
		set.remove(new IPRange("192.168.1.128", "192.168.2.127"));
		assertEquals("size", 2, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/25"), new IPRange("192.168.2.128/25"));
	}

	@Test
	public void testRemoveRangesIdent() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24 192.168.4.0/24");
		set.remove(set);
		assertEquals("size", 0, set.size());
		assertSubnets(set);
	}

	@Test
	public void testRemoveRanges() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.0.0/16");
		IPRangeSet remove = IPRangeSet.fromString("192.168.1.0/24 192.168.3.0/24 192.168.16.0-192.168.255.255");
		set.remove(remove);
		assertEquals("size", 3, set.size());
		assertSubnets(set, new IPRange("192.168.0.0/24"), new IPRange("192.168.2.0/24"),
					  new IPRange("192.168.4.0/22"), new IPRange("192.168.8.0/21"));
	}

	@Test
	public void testFromStringSingle() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24");
		assertEquals("size", 1, set.size());
		assertSubnets(set, new IPRange("192.168.1.0/24"));
	}

	@Test
	public void testFromString() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24 fec1::/64	10.0.1.0/24 255.255.255.255");
		assertEquals("size", 4, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/24"), new IPRange("192.168.1.0/24"),
					  new IPRange("255.255.255.255/32"), new IPRange("fec1::/64"));
	}

	@Test
	public void testFromStringRange() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24 10.0.1.0-10.0.1.16");
		assertEquals("size", 2, set.size());
		assertSubnets(set, new IPRange("10.0.1.0/28"), new IPRange("10.0.1.16/32"),
					  new IPRange("192.168.1.0/24"));
	}

	@Test
	public void testFromStringInvalidPrefix() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/65");
		assertEquals("failed", null, set);
	}

	@Test
	public void testFromStringInvalidRange() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.1 - 192.168.1.10");
		assertEquals("failed", null, set);
	}

	@Test
	public void testIteratorRanges() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24 192.168.2.0/24");
		assertSubnets(set, new IPRange("192.168.1.0/24"), new IPRange("192.168.2.0/24"));
		Iterator<IPRange> iterator = set.iterator();
		assertEquals("hasNext", true, iterator.hasNext());
		assertEquals("next", new IPRange("192.168.1.0-192.168.2.255"), iterator.next());
		assertEquals("hasNext", false, iterator.hasNext());
	}

	@Test
	public void testIteratorRemove() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24");
		assertSubnets(set, new IPRange("192.168.1.0/24"));
		Iterator<IPRange> iterator = set.iterator();
		assertEquals("next", new IPRange("192.168.1.0/24"), iterator.next());
		iterator.remove();
		assertEquals("hasNext", false, iterator.hasNext());
		assertEquals("size", 0, set.size());
	}

	@Test(expected = UnsupportedOperationException.class)
	public void testIteratorSubnetRemove() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.1.0/24");
		Iterator<IPRange> iterator = set.subnets().iterator();
		assertEquals("hasNext", true, iterator.hasNext());
		assertEquals("next", new IPRange("192.168.1.0/24"), iterator.next());
		iterator.remove();
	}

	@Test
	public void testToString() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("192.168.3.10/24 192.168.1.0/24 192.168.1.1-192.168.1.10");
		assertEquals("string", "192.168.1.0/24 192.168.3.0/24", set.toString());
	}

	@Test
	public void testRemoveMixedIpv4AndIpv6EdgeCases() throws UnknownHostException
	{
		IPRangeSet set = IPRangeSet.fromString("0.0.0.0/0 ::/0");
		IPRangeSet remove = IPRangeSet.fromString(
			"0.0.0.0/32 255.255.255.255/32 10.0.0.0/8 192.168.0.0/16 " +
			"::/128 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 2001:db8::/32");
		set.remove(remove);

		/* Verify boundary addresses and excluded ranges are absent, while non-excluded remain */
		IPRange[] excludedSamples = {
			new IPRange("0.0.0.0/32"),
			new IPRange("255.255.255.255/32"),
			new IPRange("10.1.2.3/32"),
			new IPRange("192.168.1.1/32"),
			new IPRange("::/128"),
			new IPRange("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
			new IPRange("2001:db8::1/128")
		};
		IPRange[] keptSamples = {
			new IPRange("0.0.0.1/32"),
			new IPRange("8.8.8.8/32"),
			new IPRange("255.255.255.254/32"),
			new IPRange("::1/128"),
			new IPRange("2001:4860:4860::8888/128")
		};
		for (IPRange r : set)
		{
			for (IPRange ex : excludedSamples)
			{
				assertFalse("excluded range must not remain: " + ex, r.overlaps(ex));
			}
		}
		for (IPRange kept : keptSamples)
		{
			boolean found = false;
			for (IPRange r : set)
			{
				if (r.contains(kept))
				{
					found = true;
					break;
				}
			}
			assertTrue("non-excluded address must remain: " + kept, found);
		}
	}

	@Test
	public void testRemoveLargeSetCorrectnessAndTiming() throws UnknownHostException
	{
		IPRangeSet full = new IPRangeSet();
		full.add(new IPRange("0.0.0.0/0"));
		full.add(new IPRange("::/0"));

		IPRangeSet excluded = new IPRangeSet();
		/* Build ~2,800 disjoint/adjacent IPv4 + IPv6 CIDRs similar to geoip:ir + geoip:private */
		for (int i = 0; i < 2100; i++)
		{
			int a = 1 + (i / 128);
			int b = (i % 128) * 2;
			byte[] v4 = new byte[] { (byte)a, (byte)b, 0, 0 };
			excluded.add(IPRange.fromBytes(v4, 24));
		}
		for (int i = 0; i < 700; i++)
		{
			byte[] v6 = new byte[16];
			v6[0] = 0x2a;
			v6[1] = 0x01;
			v6[2] = (byte)((i >> 8) & 0xff);
			v6[3] = (byte)(i & 0xff);
			v6[4] = (byte)(i * 2);
			excluded.add(IPRange.fromBytes(v6, 48));
		}

		long startNs = System.nanoTime();
		full.remove(excluded);
		long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
		System.out.println("BENCH IPRangeSet.remove(2800 ranges from 0.0.0.0/0 + ::/0): " +
			elapsedMs + " ms, resulting ranges=" + full.size());

		assertTrue("O(N+M) sweep should complete well under 500 ms (was " + elapsedMs + " ms)",
			elapsedMs < 500);
		assertTrue("complement should be non-empty", full.size() > 2000);

		/* Verify no remaining range overlaps any excluded sample */
		IPRange sampleV4 = IPRange.fromBytes(new byte[] { 1, 0, 0, 42 }, 32);
		IPRange sampleV6 = new IPRange("2a01:0:0::1/128");
		IPRange sampleKept = new IPRange("8.8.8.8/32");
		boolean keptFound = false;
		for (IPRange r : full)
		{
			assertFalse("excluded IPv4 must be removed", r.overlaps(sampleV4));
			assertFalse("excluded IPv6 must be removed", r.overlaps(sampleV6));
			if (r.contains(sampleKept))
			{
				keptFound = true;
			}
		}
		assertTrue("8.8.8.8 must remain in complement", keptFound);
	}
}
