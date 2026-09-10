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
 * What should happen to traffic matched by a routing rule.
 *
 * Mirrors the three v2rayNG/v2ray outbound dispositions, mapped onto what an
 * IKEv2/IPsec client on Android can actually enforce:
 * <ul>
 * <li>{@code BYPASS_VPN} ("direct" in v2ray terms): the destination is kept
 * outside the tunnel by adding it to the excluded subnets of the
 * {@code VpnService.Builder}. Fully enforced at connect time.</li>
 * <li>{@code VIA_VPN} ("proxy" in v2ray terms): the destination is forced
 * into the tunnel via the included subnets. Fully enforced at connect time.
 * With a full-tunnel profile this is a no-op, it matters for split-tunnel
 * setups.</li>
 * <li>{@code BLOCK} ("block" in v2ray terms): Android's
 * {@code VpnService.Builder} has no blackhole route, so IPsec cannot drop
 * destinations at the route layer. Block rules over domain lists
 * ({@code geosite:*}) are therefore enforced at the DNS layer: the app ships
 * the list as an exportable DNS filter (hosts format) and the routing screen
 * offers a one-tap ad-blocking DNS helper. See ROUTING.md.</li>
 * </ul>
 */
public enum RoutingAction
{
	/** Keep matched traffic outside the VPN tunnel (v2ray "direct"). */
	BYPASS_VPN,
	/** Force matched traffic into the VPN tunnel (v2ray "proxy"). */
	VIA_VPN,
	/** Drop matched traffic (v2ray "block"), enforced via DNS filter list. */
	BLOCK,
}
