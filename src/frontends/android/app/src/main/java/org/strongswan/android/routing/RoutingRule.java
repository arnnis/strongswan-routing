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

/**
 * A single v2ray-style routing rule backed by a bundled geosite/geoip database.
 *
 * A rule matches either IP ranges ({@code geoip:*}, enforced in the VPN
 * routes, reliable) or domains ({@code geosite:*}, enforced at the DNS
 * layer, see {@link RoutingAction}). The user can enable/disable every rule
 * individually from the routing screen; the state is persisted by
 * {@link RoutingManager}.
 */
public class RoutingRule
{
	/**
	 * Whether the rule matches IP ranges or domain names.
	 */
	public enum SelectorKind
	{
		/** Matches destination IPs, e.g. {@code geoip:ir} (route layer). */
		GEOIP,
		/** Matches domain names, e.g. {@code geosite:category-ads-all} (DNS layer). */
		GEOSITE,
	}

	private final String mId;
	private final String mTag;
	private final SelectorKind mKind;
	private final RoutingAction mAction;
	private final String mAssetFile;
	private final String mSourceUrl;
	private final boolean mDefaultEnabled;
	private final int mTitleRes;
	private final int mDescriptionRes;
	private boolean mEnabled;

	/**
	 * Create a rule descriptor. The initial enabled state is the default;
	 * use {@link #setEnabled} to apply the persisted user choice.
	 */
	public RoutingRule(String id, String tag, SelectorKind kind, RoutingAction action,
					   String assetFile, String sourceUrl, boolean defaultEnabled,
					   int titleRes, int descriptionRes)
	{
		mId = id;
		mTag = tag;
		mKind = kind;
		mAction = action;
		mAssetFile = assetFile;
		mSourceUrl = sourceUrl;
		mDefaultEnabled = defaultEnabled;
		mTitleRes = titleRes;
		mDescriptionRes = descriptionRes;
		mEnabled = defaultEnabled;
	}

	/** Stable identifier, also used as part of the preference key. */
	public String getId()
	{
		return mId;
	}

	/** v2ray-style selector, e.g. {@code geoip:ir} or {@code geosite:category-ads-all}. */
	public String getTag()
	{
		return mTag;
	}

	public SelectorKind getKind()
	{
		return mKind;
	}

	public RoutingAction getAction()
	{
		return mAction;
	}

	/** Bundled database file under {@code assets/routing/}. */
	public String getAssetFile()
	{
		return mAssetFile;
	}

	/** Where the bundled database can be refreshed from. */
	public String getSourceUrl()
	{
		return mSourceUrl;
	}

	public boolean isDefaultEnabled()
	{
		return mDefaultEnabled;
	}

	/** String resource for the short title shown in the routing screen. */
	public int getTitleRes()
	{
		return mTitleRes;
	}

	/** String resource for the longer explanation shown in the routing screen. */
	public int getDescriptionRes()
	{
		return mDescriptionRes;
	}

	public boolean isEnabled()
	{
		return mEnabled;
	}

	public void setEnabled(boolean enabled)
	{
		mEnabled = enabled;
	}

	/**
	 * Whether this rule is enforced in the VPN routes (as opposed to the DNS layer).
	 * Only IP rules with a route disposition qualify; domain lists can never
	 * become {@code VpnService} routes.
	 */
	public boolean isRouteEnforced()
	{
		return mKind == SelectorKind.GEOIP &&
			(mAction == RoutingAction.BYPASS_VPN || mAction == RoutingAction.VIA_VPN);
	}
}
