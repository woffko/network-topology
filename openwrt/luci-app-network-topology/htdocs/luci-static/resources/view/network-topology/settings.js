'use strict';
'require view';
'require form';

/* SPDX-License-Identifier: Apache-2.0 */

return view.extend({
	render: function () {
		var m, s, o;

		m = new form.Map(
			'network-topology',
			_('Network topology settings'),
			_('Configure gentle active ARP discovery, rate limits, excluded networks, optional passive sources, and opt-in host identification. WAN firewall zones and VRRP VIP addresses are never probed.')
		);

		s = m.section(form.NamedSection, 'main', 'global');
		s.anonymous = false;
		s.addremove = false;

		s.tab('discovery', _('Discovery & active probing'));
		s.tab('sources', _('Optional passive sources'));

		o = s.taboption('discovery', form.Flag, 'enabled', _('Enable active ARP discovery'),
			_('When disabled, the daemon collects topology purely passively from netlink, netifd, and DHCP leases.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('discovery', form.Value, 'interval', _('ARP scan interval (seconds)'),
			_('Minimum 600 s (10 min), maximum 86400 s (24 h). Default: 1800 s (30 min).'));
		o.datatype = 'range(600, 86400)';
		o.default = '1800';
		o.placeholder = '1800';

		o = s.taboption('discovery', form.Value, 'rate', _('Per-interface rate (packets/s)'),
			_('Gentle ARP probe rate per interface (hard limit 50 pps). Default: 10.'));
		o.datatype = 'range(1, 50)';
		o.default = '10';
		o.placeholder = '10';

		o = s.taboption('discovery', form.Value, 'total_rate', _('Global rate limit (packets/s)'),
			_('Combined ARP and ICMP rate across all interfaces (hard limit 50 pps). Default: 20.'));
		o.datatype = 'range(1, 50)';
		o.default = '20';
		o.placeholder = '20';

		o = s.taboption('discovery', form.DynamicList, 'exclude', _('Excluded networks, zones, or interfaces'),
			_('Firewall zone names, interface names, or CIDRs excluded from active probing (e.g. guest, 198.51.100.0/24). WAN zones are always excluded automatically.'));
		o.placeholder = 'guest';

		o = s.taboption('discovery', form.Flag, 'ipv6_probe', _('Link-local IPv6 probe (ff02::1)'),
			_('Send one ICMPv6 echo to ff02::1 per eligible interface per cycle to refresh NDP neighbors.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('discovery', form.Value, 'load_limit', _('System load limit (1-min loadavg)'),
			_('Defer active cycles when 1-minute loadavg exceeds this value. 0 means automatic (2 x CPU count).'));
		o.datatype = 'ufloat';
		o.default = '0';
		o.placeholder = '0';

		o = s.taboption('discovery', form.Flag, 'fingerprint', _('Enable host fingerprinting (opt-in)'),
			_('Disabled by default. Queries local PTR (127.0.0.1:53), SSH banner (22), HTTP title (80), and TLS certificate CN (443) for alive LAN hosts at most once per 24 hours (max 2 concurrent, 1 s timeout, 4 KiB read cap).'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_hostapd', _('Local Wi-Fi (hostapd)'),
			_('Discover local hostapd.* access points and subscribe to client events over ubus.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_apcontroller', _('Remote access points (apcontroller)'),
			_('Poll apcontroller status at most once every 2 minutes when installed. Credentials and key paths are never read or exposed.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_mwan3', _('Multi-WAN status (mwan3)'),
			_('Enrich WAN uplinks with mwan3 interface status at most once per minute when installed.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_wireguard', _('WireGuard peers (public metadata only)'),
			_('Display WireGuard interfaces, allowed IPs, peer descriptions, and handshake timestamps without reading keys or exposing external endpoints.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_lldp', _('LLDP neighbors (passive 802.1AB)'),
			_('Passively listen for IEEE 802.1AB LLDP frames to map adjacent switches and ports.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('sources', form.Flag, 'source_oui', _('MAC vendor lookup (arp-scan-database)'),
			_('Resolve IEEE hardware vendor names from /usr/share/arp-scan/ieee-oui.txt when installed. Locally administered (random) MACs are never mapped to a vendor.'));
		o.default = '1';
		o.rmempty = false;

		return m.render();
	}
});
