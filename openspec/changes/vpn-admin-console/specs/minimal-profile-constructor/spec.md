# Spec Delta

## ADDED Requirements

### Requirement: OpenWrt `media-router` profile bundle for `media` upstreams
For `media-router` accounts bound to a `media` upstream, the system SHALL generate an OpenWrt router bundle (`openwrt-outbound.json` for `podkop`, `openwrt-singbox.json` `tproxy` media-selective config, and `bundle-manifest.json`), omitting `links.txt`, raw URIs, and desktop/mobile `tun` configs, with `fp=firefox`, manual `selector`, and all unconditional anti-leak blocks.

#### Scenario: `media-router` bundle generates router-only configs without raw links
- **WHEN** `user add mather --upstream exit-media-1 --profile media-router --kind router` completes
- **THEN** `/root/vpn-credentials/users/mather/` contains `openwrt-outbound.json`, `openwrt-singbox.json`, and `bundle-manifest.json`
- **AND** `links.txt` and desktop/mobile `tun` profiles are absent

#### Scenario: `openwrt-singbox.json` for `media-router` avoids `fw4`/`dnsmasq` conflicts
- **WHEN** `openwrt-singbox.json` is generated for `media-router`
- **THEN** it uses `tproxy-in` (no `tun` `auto_route`), routes media and blocked AI domains via `proxy` with `route.final: "direct"` and `dns.final: "dns-local"`, uses `fp=firefox` and `selector` (zero `urltest`), and enforces unconditional `UDP 443/3478/19302` (`quic`/`stun`), `BitTorrent`, `::/0`, `query_type: "HTTPS"` DNS, and telemetry blocks

## MODIFIED Requirements

### Requirement: Multi-OS admin profile suite for `ai-owner`
For the single `ai-owner` user bound to an `ai-isolated` exit, the system SHALL generate hardened profiles across all six admin platforms: Android (SFA), iOS (`sing-box MT` / SFI Local import without Android-only fields or heavy `.srs`), Windows 11 (Throne), macOS (`macos-singbox.json` and `macos-singbox-selective.json`), Linux (`sing-box` + `xray-client`), and OpenWrt (`openwrt-singbox.json` + `openwrt-outbound.json`).

#### Scenario: Admin bundle contains validated profiles for all five target platforms
- **WHEN** profiles are generated for the `ai-owner` user
- **THEN** `/root/vpn-credentials/users/<owner>/` contains schema-compliant profiles for Android (Full & AI-Selective), iOS (Full & AI-Selective without `package_name`/`override_android_vpn`/`interface_name`), Windows 11 Throne (Full & AI-Selective), Linux (`linux-singbox.json`, `linux-singbox-selective.json`, `xray-client.json`), and OpenWrt (router-safe `openwrt-singbox.json` with `tproxy`/Selective LAN handling and standalone `openwrt-outbound.json` for `podkop`), all pointing to the bridge `:443` with `fp=firefox`, zero `urltest`, and full AI anti-drift protection

#### Scenario: Admin bundle includes hardened macOS Full and AI-Selective profiles
- **WHEN** profiles are generated for the `ai-owner` user
- **THEN** `/root/vpn-credentials/users/<owner>/` also contains `macos-singbox.json` and `macos-singbox-selective.json` using `tun` (omitting `interface_name`, `override_android_vpn`, and `package_name`) plus `mixed-in` on `127.0.0.1:2080`, `fp=firefox`, zero `urltest`, and all unconditional blocks

### Requirement: Hardened Linux `sing-box` Selective + `mixed-in` profile for `ai-user`
For users with profile `ai-user`, the system SHALL generate `linux-ai-user.json` and `macos-ai-user.json` (omitting `links.txt`) using hybrid `Selective TUN` (excluding RFC1918 LAN/Docker subnets), local `mixed-in` (`127.0.0.1:2080`), `fp=firefox`, manual `selector`, unconditional `::/0`/QUIC/STUN/BitTorrent/HTTPS-DNS/telemetry blocks, all 7 `podkop` rule-sets, and AI/Dev suffixes.

#### Scenario: `ai-user` credential bundle generates `linux-ai-user.json` with AI/Dev, `podkop`, and SD-card protections
- **WHEN** `user add <user> --upstream <exit-ai> --profile ai-user` completes
- **THEN** `/root/vpn-credentials/users/<user>/` contains `linux-ai-user.json` and `bundle-manifest.json` (and omits `links.txt`), `linux-ai-user.json` includes `tun` with `route_exclude_address` for `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`, `mixed-in` on `127.0.0.1:2080` routed to `proxy`, all 7 `podkop` rule-sets (`google_ai`, `google_play`, `russia_inside`, `telegram`, `discord`, `twitter`, `meta` via `proxy-http`, with `google_ai`/`google_play`/`russia_inside` in `dns.rules`), `TELEGRAM_DC_CIDRS`, AI/Dev suffixes (OpenAI/ChatGPT, Anthropic/Claude Code, Gemini, OpenRouter, Grok/x.ai, HuggingFace, GitHub, Databricks/Okta/Auth0, Microsoft/Azure/Copilot, PyPI/npm/Docker/crates/Go, AI IDEs; `gvt1.com`/`gvt2.com` allowed), `experimental.cache_file.path: "/run/sing-box/cache.db"`, and `log.level: "warn"`

#### Scenario: `ai-user` credential bundle generates `macos-ai-user.json` without Linux-only paths
- **WHEN** `user add <user> --upstream <exit-ai> --profile ai-user` completes
- **THEN** `/root/vpn-credentials/users/<user>/` also contains `macos-ai-user.json` with `tun` (omitting `interface_name` and excluding `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), `mixed-in` on `127.0.0.1:2080`, `experimental.cache_file.path: "cache.db"`, all 7 `podkop` rule-sets, AI/Dev suffixes, and `log.level: "warn"`

#### Scenario: Domestic `.ru` traffic and LAN/SSHFS traffic bypass the VPN tunnel
- **WHEN** a process on an `ai-user` host resolves `.ru`/`.su`/`.рф` domains or connects to private LAN/`sshfs` subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- **THEN** `sing-box` routes DNS to `dns-local` and traffic to `direct`, never sending domestic or LAN/SSHFS traffic through `exit-ai`
