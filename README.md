# LuCI Mobile

<div align="center">
  <a href="https://play.google.com/store/apps/details?id=com.cogwheel.LuCIMobile">
    <img src="store-badges/google.webp" alt="Get LuCI Mobile on Google Play" height="56"/>
  </a>
  <a href="https://apps.apple.com/app/luci-mobile/id6749455847">
    <img src="store-badges/apple.webp" alt="Download LuCI Mobile on the App Store" height="56"/>
  </a>
  <a href="https://apt.izzysoft.de/fdroid/index/apk/com.cogwheel.LuCIMobile">
    <img src="store-badges/izzyondroid.webp" alt="Get LuCI Mobile on IzzyOnDroid" height="56"/>
  </a>
  <br><br>

  <img src="https://shields.rbtlog.dev/simple/com.cogwheel.LuCIMobile" alt="Latest LuCI Mobile release"/>
  <img src="https://img.shields.io/github/downloads/cogwheel0/luci-mobile/total?style=flat-square&amp;label=Downloads&amp;logo=github&amp;color=0A84FF" alt="Total GitHub downloads"/>
  <br><br>

  <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_01.png" alt="LuCI Mobile dashboard on Android" width="320"/>
</div>

LuCI Mobile is an open-source Flutter client for OpenWrt routers. It talks to LuCI RPC so you can check router health, inspect clients and interfaces, scan Wi-Fi networks, and handle common admin tasks from a phone.

## What it does

- Saves multiple router profiles and switches between them. A profile can include a fallback address for access from another network.
- Shows throughput, CPU load, memory use, uptime, wireless signal, and interface status on one dashboard.
- Lists clients for every saved router or only the selected router. Search by hostname, IP address, MAC address, or vendor.
- Shows wired and wireless interface details, traffic totals, addresses, radio state, and channel information.
- Scans nearby Wi-Fi networks and can connect a router radio as a station.
- Edits wireless networks and radios: SSID, security, channel, width and country code.
- Reserves a DHCP address for a client, or blocks one with a firewall rule.
- Wakes a sleeping device over the network.
- Manages port forwards, traffic rules, zones and static routes.
- Edits the hostname, timezone and description, and changes the router password.
- Starts, stops and restarts services, and configures SQM, adblock, UPnP and DDNS.
- Runs ping, traceroute and nslookup from the router, and reads its system and kernel logs.
- Keeps an activity feed of what changed, and on Android can notify about it in the background.
- Shows traffic history per client where the router records it.
- Reboots a router after confirmation.
- Follows the system theme or uses a selected light or dark theme.

Where the router allows it, configuration changes go through its own
apply-with-rollback protocol: if the phone cannot confirm a change in time,
the router puts the previous configuration back by itself. Some routers do
not grant the permission that makes this work, and there the change is
committed immediately; the app says so while it is going in, rather than
letting you rely on a safety net that is not there.

Credentials and router profiles are stored through `flutter_secure_storage`. The app asks before trusting a self-signed HTTPS certificate. It does not include analytics, tracking, or advertising SDKs.

## Screenshots

| Dashboard | Login | Clients | Client details |
| --- | --- | --- | --- |
| <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_01.png" alt="Router dashboard" width="200"/> | <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_02.png" alt="Router login" width="200"/> | <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_03.png" alt="Connected clients" width="200"/> | <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_04.png" alt="Expanded client details" width="200"/> |

| Interfaces | Interface details |
| --- | --- |
| <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_05.png" alt="Router interfaces" width="200"/> | <img src="fastlane/metadata/android/en-US/images/phoneScreenshots/flutter_06.png" alt="Expanded interface details" width="200"/> |

## Install

Use [Google Play](https://play.google.com/store/apps/details?id=com.cogwheel.LuCIMobile), the [Apple App Store](https://apps.apple.com/app/luci-mobile/id6749455847), or [IzzyOnDroid](https://apt.izzysoft.de/fdroid/index/apk/com.cogwheel.LuCIMobile).

To run the source, install Flutter with Dart 3.8.1 or newer, then run:

```bash
git clone https://github.com/cogwheel0/luci-mobile.git
cd luci-mobile
flutter pub get
flutter run
```

Useful checks:

```bash
flutter analyze
flutter test
```

## Router setup

The router must run OpenWrt with LuCI enabled. LuCI Mobile also needs the LuCI RPC and wireless information modules:

```sh
# OpenWrt using opkg
opkg update
opkg install rpcd-mod-luci rpcd-mod-iwinfo

# OpenWrt using apk
apk update
apk add rpcd-mod-luci rpcd-mod-iwinfo

/etc/init.d/rpcd restart
```

Check that the RPC object is available:

```sh
ubus list luci-rpc
ubus call luci-rpc getNetworkDevices '{}'
```

### WireGuard

Browsing existing WireGuard tunnels and peers needs the LuCI WireGuard module and WireGuard tools on the router (kernel module `kmod-wireguard` is pulled in as a dependency on most targets). Creating tunnels and managing clients also needs the `uci` write permissions granted by the stock LuCI admin ACL.

```sh
# OpenWrt using opkg
opkg update
opkg install luci-proto-wireguard wireguard-tools

# OpenWrt using apk (OpenWrt 24.10+)
apk update
apk add luci-proto-wireguard wireguard-tools

/etc/init.d/rpcd restart
```

Check that the RPC object is available:

```sh
ubus list luci.wireguard
ubus call luci.wireguard getWgInstances '{}'
```

If `luci.wireguard` is missing, the WireGuard screen offers an in-app install action; on logins whose ACL blocks package management it shows the exact install command instead.

**Activation after apply (verified on OpenWrt 25.12.7):** `uci.apply` does not reload `wireguard_<iface>` peer sections on its own. After a confirmed change the app first calls `ubus call network.interface.<iface> renew`; when renew is unavailable or denied it uses `/sbin/ifup <iface>` (or `/sbin/ifdown <iface>` when disabling/deleting). On OpenWrt 25.12.7 `renew` can return success **without** applying peer/tunnel disable/enable, peer removal or changed AllowedIPs — the kernel stays stale. The app therefore always verifies live state via `luci.wireguard.getWgInstances` and, if the expected state is not observed after renew, falls back to an explicit restart: `/sbin/ifdown <iface>` followed by `/sbin/ifup <iface>` for an active interface, or `/sbin/ifdown <iface>` when it should be inactive, then verifies again. It never restarts the whole network. If live state still does not match, the change is reported as saved but not active with a Retry activation action.

**AllowedIPs on endpoint-less peers:** `luci.wireguard.getWgInstances` on OpenWrt 25.12 returns `allowed_ips: []` for peers whose live endpoint is `(none)` (typically a server-side peer that has never connected) even though the kernel/UCI have the configured AllowedIPs. Activation verification does not treat that API quirk as a mismatch: it still requires the peer to be present and verifies AllowedIPs for peers with an endpoint (or with non-empty live AllowedIPs). This is an API-only check; the app does not run `wg` over a shell.

**Firewall zones and access:** a WireGuard tunnel is not reachable through the router's firewall until its interface is assigned to a firewall zone. When creating a tunnel, pick an existing zone or let the app create a dedicated zone named `luci_mobile_wg_<tunnel>` (input/output/forward `ACCEPT`, masq enabled, matching a stock LuCI WireGuard zone). Creating a dedicated zone does **not** add forwarding rules to or from other zones; add those in the app's Firewall screen if the VPN needs LAN or internet access. If you add the tunnel to an existing zone, the app only appends the interface to that zone's `network` list — the zone's policy and rules are not changed. Allow the tunnel's listen port (UDP) from the WAN side if clients connect over the internet. Deleting a tunnel removes its peers, its interface and its membership from zones, deletes an app-owned `luci_mobile_wg_*` zone when it served only that tunnel, and never deletes user-owned zones or rules. App-owned zones are marked in a separate `config luci_mobile_owned` sidecar section (`option section '<zone>'`) rather than an inline zone option, so fw4 does not log `specifies unknown option 'luci_mobile_owned'` warnings on reload; zones created by earlier builds with the inline option are still recognized and cleaned up. After a confirmed change that touched firewall config the app makes a best-effort `rc.init firewall reload`; stock ACLs may deny `rc.init` on restricted logins, and on 25.12 deleting an owned zone can leave empty nft chains until `/etc/init.d/firewall reload` or a firewall restart (LuCI Firewall → Restart, or `fw4 reload` over SSH) is run. On a full administrator login (which includes the system-config ACL) the app triggers the reload automatically.

**Safety:** creating or deleting a tunnel writes both `/etc/config/network` and `/etc/config/firewall`. Before changing firewall or network settings from a phone, back up the router (`sysupgrade -b` or a copy of `/etc/config/network` and `/etc/config/firewall`) and keep an out-of-band way to reach it. If the router's ACL denies `uci.rollback`, an unconfirmed apply stays committed — the app warns about this while applying; if you are changing the path you are connected through, test from a connection that does not depend on the change. On OpenWrt 25.12.7 stock routers `uci.rollback` is not granted in the default ACL set; the capability check reports it as unchecked and the apply is committed immediately rather than promising a rollback that will not happen.

## Troubleshooting

- If the app cannot connect, open the same router address in a browser and check the scheme, port, firewall, and VPN route.
- If login fails, verify the username, password, and administrator permissions in LuCI.
- If the dashboard is empty, install the RPC modules above, restart `rpcd`, and run the two `ubus` checks.
- If WireGuard tunnels are listed but cannot be edited or created, install `luci-proto-wireguard` and `wireguard-tools` as described above, restart `rpcd`, and check `ubus list luci.wireguard`.
- If a WireGuard client cannot connect, confirm the tunnel is assigned to a firewall zone, the listen port is allowed for UDP, and any needed zone forwarding rules exist (the app does not create cross-zone forwards).
- If login or the dashboard times out even though LuCI works in a browser, the router's LuCI may stall on parallel requests ([openwrt/luci#9091](https://github.com/openwrt/luci/issues/9091)). Limit uhttpd to one request at a time:

  ```sh
  uci set uhttpd.main.max_requests=1
  uci commit uhttpd
  /etc/init.d/uhttpd restart
  ```
- Accept a self-signed certificate only after checking that its fingerprint belongs to your router.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow. Bug reports and focused pull requests are welcome.

## License

LuCI Mobile is licensed under [GPL-3.0](LICENSE). It is an independent project and is not affiliated with OpenWrt.

Thanks to the OpenWrt and Flutter communities, the project contributors and testers, and [OpenWrtManager](https://github.com/hagaygo/OpenWrtManager) for early inspiration.
