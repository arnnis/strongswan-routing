/*
 * Copyright (C) 2012-2017 Tobias Brunner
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

package org.strongswan.android.utils;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Iterator;
import java.util.List;
import java.util.TreeSet;

/**
 * Class that represents a set of IP address ranges (not necessarily proper subnets) and allows
 * modifying the set and enumerating the resulting subnets.
 */
public class IPRangeSet implements Iterable<IPRange>
{
	private TreeSet<IPRange> mRanges = new TreeSet<>();

	/**
	 * Parse the given string (space separated ranges in CIDR or range notation) and return the
	 * resulting set or {@code null} if the string was invalid. An empty set is returned if the given string
	 * is {@code null}.
	 */
	public static IPRangeSet fromString(String ranges)
	{
		IPRangeSet set = new IPRangeSet();
		if (ranges != null)
		{
			for (String range : ranges.split("\\s+"))
			{
				try
				{
					set.add(new IPRange(range));
				}
				catch (Exception unused)
				{	/* besides due to invalid strings exceptions might get thrown if the string
					 * contains a hostname (NetworkOnMainThreadException) */
					return null;
				}
			}
		}
		return set;
	}

	/**
	 * Add a range to this set. Automatically gets merged with existing ranges.
	 */
	public void add(IPRange range)
	{
		if (mRanges.contains(range))
		{
			return;
		}
		IPRange floor = mRanges.floor(range);
		if (floor != null)
		{
			IPRange replacement = floor.merge(range);
			if (replacement != null)
			{
				mRanges.remove(floor);
				range = replacement;
			}
		}
		while (true)
		{
			IPRange higher = mRanges.higher(range);
			if (higher == null)
			{
				break;
			}
			IPRange replacement = higher.merge(range);
			if (replacement == null)
			{
				break;
			}
			mRanges.remove(higher);
			range = replacement;
		}
		mRanges.add(range);
	}

	/**
	 * Add all ranges from the given set.
	 */
	public void add(IPRangeSet ranges)
	{
		if (ranges == this)
		{
			return;
		}
		if (mRanges.isEmpty())
		{
			mRanges.addAll(ranges.mRanges);
			return;
		}
		for (IPRange range : ranges.mRanges)
		{
			add(range);
		}
	}

	/**
	 * Add all ranges from the given collection to this set.
	 */
	public void addAll(Collection<? extends IPRange> coll)
	{
		for (IPRange range : coll)
		{
			add(range);
		}
	}

	/**
	 * Remove the given range from this set. Existing ranges are automatically adjusted.
	 */
	public void remove(IPRange range)
	{
		ArrayList <IPRange> additions = new ArrayList<>();
		Iterator<IPRange> iterator = mRanges.iterator();
		while (iterator.hasNext())
		{
			IPRange existing = iterator.next();
			List<IPRange> result = existing.remove(range);
			if (result.size() == 0)
			{
				iterator.remove();
			}
			else if (!result.get(0).equals(existing))
			{
				iterator.remove();
				additions.addAll(result);
			}
		}
		mRanges.addAll(additions);
	}

	/**
	 * Remove the given ranges from ranges in this set using an O(N + M) sorted-interval sweep.
	 */
	public void remove(IPRangeSet ranges)
	{
		if (ranges == null || ranges.mRanges.isEmpty() || mRanges.isEmpty())
		{
			return;
		}
		if (ranges == this)
		{
			mRanges.clear();
			return;
		}
		ArrayList<IPRange> result = new ArrayList<>(mRanges.size());
		Iterator<IPRange> itA = mRanges.iterator();
		Iterator<IPRange> itB = ranges.mRanges.iterator();
		IPRange cur = itA.hasNext() ? itA.next() : null;
		IPRange b = itB.hasNext() ? itB.next() : null;
		while (cur != null && b != null)
		{
			byte[] curFrom = cur.getFromBytes();
			byte[] curTo = cur.getToBytes();
			byte[] bFrom = b.getFromBytes();
			byte[] bTo = b.getToBytes();

			if (IPRange.compareAddr(bTo, curFrom) < 0)
			{
				b = itB.hasNext() ? itB.next() : null;
			}
			else if (IPRange.compareAddr(curTo, bFrom) < 0)
			{
				result.add(cur);
				cur = itA.hasNext() ? itA.next() : null;
			}
			else
			{
				if (IPRange.compareAddr(curFrom, bFrom) < 0)
				{
					result.add(new IPRange(curFrom, IPRange.dec(bFrom.clone())));
				}
				if (IPRange.compareAddr(bTo, curTo) < 0)
				{
					cur = new IPRange(IPRange.inc(bTo.clone()), curTo);
					b = itB.hasNext() ? itB.next() : null;
				}
				else
				{
					cur = itA.hasNext() ? itA.next() : null;
				}
			}
		}
		while (cur != null)
		{
			result.add(cur);
			cur = itA.hasNext() ? itA.next() : null;
		}
		mRanges.clear();
		mRanges.addAll(result);
	}

	/**
	 * Get all the subnets derived from all the ranges in this set.
	 */
	public Iterable<IPRange> subnets()
	{
		return new Iterable<IPRange>()
		{
			@Override
			public Iterator<IPRange> iterator()
			{
				return new Iterator<IPRange>()
				{
					private Iterator<IPRange> mIterator = mRanges.iterator();
					private List<IPRange> mSubnets;

					@Override
					public boolean hasNext()
					{
						return (mSubnets != null && mSubnets.size() > 0) || mIterator.hasNext();
					}

					@Override
					public IPRange next()
					{
						if (mSubnets == null || mSubnets.size() == 0)
						{
							IPRange range = mIterator.next();
							mSubnets = range.toSubnets();
						}
						return mSubnets.remove(0);
					}

					@Override
					public void remove()
					{
						throw new UnsupportedOperationException();
					}
				};
			}
		};
	}

	@Override
	public Iterator<IPRange> iterator()
	{
		return mRanges.iterator();
	}

	/**
	 * Create a coarsened copy of this set where no IPv4 subnet has a prefix longer than maxPrefixV4
	 * and no IPv6 subnet has a prefix longer than maxPrefixV6. Small subnets are expanded to their
	 * enclosing supernets, merging nearby ranges and dramatically reducing fragmentation when
	 * subtracting from default routes on Android versions prior to API 33.
	 */
	public IPRangeSet coarsen(int maxPrefixV4, int maxPrefixV6)
	{
		IPRangeSet result = new IPRangeSet();
		for (IPRange range : subnets())
		{
			java.net.InetAddress from = range.getFrom();
			if (from == null)
			{
				continue;
			}
			int len = from.getAddress().length;
			int maxPrefix = (len == 4) ? maxPrefixV4 : maxPrefixV6;
			Integer prefix = range.getPrefix();
			if (prefix != null && prefix > maxPrefix)
			{
				result.add(new IPRange(from, maxPrefix));
			}
			else
			{
				result.add(range);
			}
		}
		return result;
	}

	/**
	 * Returns the number of ranges, not subnets.
	 */
	public int size()
	{
		return mRanges.size();
	}

	@Override
	public String toString()
	{	/* we could use TextUtils, but that causes the unit tests to fail */
		StringBuilder sb = new StringBuilder();
		for (IPRange range : mRanges)
		{
			if (sb.length() > 0)
			{
				sb.append(" ");
			}
			sb.append(range.toString());
		}
		return sb.toString();
	}
}
