# v2ray-style routing in the strongSwan Android client

This adds a **Routing** screen (main menu → *Routing*), v2rayNG-style: one
on/off switch per geosite/geoip rule, a master switch, bundled databases and
predefined rules for **ad blocking** and **Iran bypass**.

## v2ray → strongSwan mapping

| v2ray / v2rayNG concept | This project |
|---|---|
| `routing.rules[]` with `domain: [geosite:…]` / `ip: [geoip:…]` | `RoutingRule` presets in `routing/RoutingManager.java` |
| `outboundTag: direct` (bypass) | `RoutingAction.BYPASS_VPN` → range added to the profile's *excluded* subnets, traffic goes direct |
| `outboundTag: proxy` | `RoutingAction.VIA_VPN` → range added to the profile's *included* subnets (matters for split-tunnel profiles) |
| `outboundTag: block` | `RoutingAction.BLOCK` → DNS filter list (see below) |
| `geoip.dat` / `geosite.dat` | Plain-text CIDR/domain files under `app/src/main/assets/routing/` |
| Routing settings screen with per-rule toggles | `ui/RoutingActivity.java` + `res/layout/routing_activity.xml` |

Rules apply to **every profile** (like v2rayNG's global routing) and take
effect on the next (re)connect — the app shows a reminder toast on every
change.

## Why domain rules are DNS enforced

`VpnService.Builder` only understands *include these subnets in the tunnel* /
*exclude these subnets*. There is no "blackhole route", so an IPsec client
cannot drop destinations at the route layer the way v2ray's `blackhole`
outbound does, and a 190k domain list cannot be resolved to IPs at connect
time either. Therefore, honestly split by layer:

- **IP rules (`geoip:ir`, `geoip:private`) — route layer, fully reliable.**
  `CharonVpnService.BuilderCache` calls
  `RoutingManager.applyRoutingToSubnets()` *before* any route is announced,
  so bypassed ranges reliably stay outside the tunnel. Failures only skip
  that rule, never the connection.
- **Domain rules (`geosite:category-ads-all`, `geosite:ir`) — DNS layer.**
  When *Block ads* is on, `libandroidbridge` (`backend/android_adblock.c`)
  loads `routing/geosite-category-ads-all.txt` into an in-memory lowercase
  string arena and 32-bit offset open-addressed hash table, and
  `android_service.c:handle_plain()` intercepts outbound UDP/53 DNS queries on
  the TUN device. Matching ad/tracker domains (with suffix matching) are
  sinkholed locally on-device (`0.0.0.0` for `A`, `::` for `AAAA`, NOERROR with
  0 answers for other types, TTL 60s) without sending ESP traffic over the
  network. Non-matching queries pass through the tunnel normally; when the
  active profile sets no custom DNS servers, the tunnel uses Google DNS
  (`8.8.8.8`, `8.8.4.4`, and `2001:4860:4860::8888`, `2001:4860:4860::8844`
  when IPv6 is active) instead of server-pushed DNS. An explicitly configured
  profile DNS always wins for upstream resolution (while local UDP/53 sinkhole
  still blocks matching ad domains; note that Android Private DNS / DoT on
  TCP/853 bypasses UDP/53).
  The screen also shows entry counts, exports each list (hosts format for
  the ad block list, plain list for bypass) for AdGuard Home / Pi-hole /
  split-DNS setups, and offers a one-tap copy of the Google DNS pair.
  Note: third-party ad/tracker domains get blocked; ads served from the
  app's own (first-party) domains cannot be DNS-blocked. In practice the
  `geoip:ir` route rule already bypasses Iranian services hosted on
  Iranian IPs; the domain list covers split-DNS edge cases.

## Bundled databases (`app/src/main/assets/routing/`)

| File | Tag | Entries | Source (refresh URL) | License |
|---|---|---|---|---|
| `geoip-ir.txt` | `geoip:ir` | 2,784 CIDRs (v4+v6) | [Loyalsoldier/geoip `text/ir.txt`](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ir.txt) (MaxMind GeoLite2 + RIR/whois) | aggregation GPL-3.0; GeoLite2 needs [MaxMind attribution](https://www.maxmind.com) |
| `geoip-private.txt` | `geoip:private` | 18 CIDRs | [Loyalsoldier/geoip `text/private.txt`](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/private.txt) | GPL-3.0 |
| `geosite-category-ads-all.txt` | `geosite:category-ads-all` | ~187k domains | [Loyalsoldier/v2ray-rules-dat `reject-list.txt`](https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt) (EasyList + EasyList China + AdGuard DNS filter + Peter Lowe + Dan Pollock) | GPL-3.0 (see upstream for component licenses) |
| `geosite-ir.txt` | `geosite:ir` | ~132k domains | [bootmortis/iran-hosted-domains `domains.txt`](https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt) | MIT |

Metadata (version date, counts, URLs) lives in `routing-sources.json` and is
shown in the screen footer. The `.dat` protobuf format was deliberately
*not* bundled: without a v2ray core the client cannot evaluate it, while
plain CIDR/domain text is directly usable, auditable and diff-friendly.

### Updating the databases

```sh
cd app/src/main/assets/routing
curl -L -o geoip-ir.txt https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/ir.txt
curl -L -o geoip-private.txt https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/private.txt
curl -L -o geosite-category-ads-all.txt https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt
curl -L https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/domains.txt -o geosite-ir.txt
# then update "generated" and "entries" in routing-sources.json
```

Databases are independent data files under their own licenses (see table),
not part of the GPL-2.0+ program code.

## Predefined rules and defaults

| Rule | Selector | Action | Default | Why |
|---|---|---|---|---|
| Bypass local & private networks | `geoip:private` | direct | **on** | LAN/loopback must never enter the tunnel |
| Block ads & trackers | `geosite:category-ads-all` | block (DNS) | **on** | ad filtering via exported DNS list / ad-blocking DNS |
| Bypass Iranian IPs | `geoip:ir` | direct | off | opt-in: faster local services while abroad |
| Bypass Iranian sites | `geosite:ir` | direct (DNS) | off | opt-in split-DNS companion to the IP rule |

State is stored in the default `SharedPreferences`
(`routing_master_enabled`, `routing_rule_<id>`), so no database migration
was needed.

## Code map

- `…/routing/RoutingAction.java` — BYPASS_VPN / VIA_VPN / BLOCK semantics
- `…/routing/RoutingRule.java` — rule descriptor (id, tag, kind, action, asset, default)
- `…/routing/RoutingManager.java` — presets, prefs, asset parsing/caching, route merge, DNS export
- `…/ui/RoutingActivity.java` — the screen (switches, counts, SAF export, DNS copy)
- `…/logic/CharonVpnService.java` — `BuilderCache` consults the manager before building routes
- `…/test/…/RoutingManagerTest.java` — unit tests (presets, CIDR parsing, bypass-hole semantics)

## Verification (built and tested in WSL)

Full `assembleDebug` build verified on Ubuntu 24.04 (WSL): Java 17,
Android SDK (platform + build-tools 36), NDK 27.3.13750724, plus the
README.ndk prerequisites prepared from the repo itself:

```sh
./autogen.sh && ./configure --disable-openssl && make && make distclean
# (host prep only generates derived files; the app uses its own OpenSSL)
ANDROID_NDK_ROOT=$ANDROID_HOME/ndk/27.3.13750724 OPENSSL_SRC=~/openssl-3.0.16 \
  NO_DOCKER=1 ABIS="arm64-v8a armeabi-v7a x86_64 x86" \
  src/frontends/android/openssl/build.sh
cd src/frontends/android && ./gradlew :app:testDebugUnitTest :app:assembleDebug
```

Result: `BUILD SUCCESSFUL`, 91 unit tests pass (8 new `RoutingManagerTest`
tests covering presets, CIDR parsing and bypass-hole semantics), and
`app-debug.apk` contains all four ABI lib sets, the `assets/routing/`
databases, the routing classes and the `RoutingActivity` manifest entry.
