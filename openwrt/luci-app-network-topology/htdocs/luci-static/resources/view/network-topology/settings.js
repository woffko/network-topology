'use strict';
'require view';
'require form';

/* SPDX-License-Identifier: Apache-2.0 */

// Keep native LuCI parsing, validation, UCI access checks and Save/Apply.
// Form labels and the global tab renderer normally accept HTML strings.
function text(tag, attrs, value) {
	const node = E(tag, attrs);
	node.textContent = value;
	return node;
}

function safeField(field) {
	const renderFrame = field.renderFrame;
	field.renderFrame = function (sid, table, index, widget) {
		const title = this.title, description = this.description;
		const label = text('label', { 'class': 'cbi-value-title' }, title);
		const body = E('div', { 'class': 'cbi-value-field' }, [widget]);
		const control = body.querySelector('input:not([type=hidden]), select, textarea');
		if (control) {
			control.id = control.id || 'nt-setting-' + this.option;
			label.htmlFor = control.id;
		}
		if (description)
			body.appendChild(text('div', { 'class': 'cbi-value-description' }, description));
		try {
			this.title = this.description = '';
			return renderFrame.call(this, sid, table, index, E([label, body]));
		} finally {
			this.title = title;
			this.description = description;
		}
	};
}

function renderSettings(sid) {
	return this.renderOptions(null, sid).then(nodes => {
		const box = E('div'), menu = E('div', { 'class': 'cbi-section', style: 'display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px' });
		const panes = [E('div'), E('div')];
		for (const node of Array.from(nodes.children))
			panes[node.dataset.name.startsWith('source_') ? 1 : 0].appendChild(node);
		const choose = i => {
			this.activePane = i;
			panes.forEach((pane, j) => {
				pane.hidden = i !== j;
				menu.children[j].setAttribute('aria-pressed', String(i === j));
				menu.children[j].classList.toggle('cbi-button-action', i === j);
			});
		};
		[_('Discovery & active probing'), _('Optional passive sources')].forEach((label, i) =>
			menu.appendChild(text('button', { type: 'button', 'class': 'btn', click: () => choose(i) }, label)));
		box.append(menu, ...panes);
		choose(this.activePane || 0);
		return box;
	});
}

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

		m.title = text('span', {}, m.title);
		m.description = text('span', {}, m.description);
		s.renderUCISection = renderSettings;

		o = s.option(form.Flag, 'enabled', _('Enable active ARP discovery'),
			_('When disabled, the daemon collects topology purely passively from netlink, netifd, and DHCP leases.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'interval', _('ARP scan interval (seconds)'),
			_('Minimum 600 s (10 min), maximum 86400 s (24 h). Default: 1800 s (30 min).'));
		o.datatype = 'range(600, 86400)';
		o.default = '1800';
		o.placeholder = '1800';

		o = s.option(form.Value, 'rate', _('Per-interface rate (packets/s)'),
			_('Gentle ARP probe rate per interface (hard limit 50 pps). Default: 10.'));
		o.datatype = 'range(1, 50)';
		o.default = '10';
		o.placeholder = '10';

		o = s.option(form.Value, 'total_rate', _('Global rate limit (packets/s)'),
			_('Combined ARP and ICMP rate across all interfaces (hard limit 50 pps). Default: 20.'));
		o.datatype = 'range(1, 50)';
		o.default = '20';
		o.placeholder = '20';

		o = s.option(form.TextValue, 'exclude', _('Excluded networks, zones, or interfaces'),
			_('Firewall zone names, interface names, or CIDRs excluded from active probing (e.g. guest, 198.51.100.0/24). WAN zones are always excluded automatically.'));
		o.rows = 3;
		o.placeholder = _('One exclusion per line');
		o.load = function (sid) {
			return L.toArray(this.map.data.get(this.map.config, sid, this.option)).join('\n');
		};
		o.write = function (sid, value) {
			const entries = value.split(/\r?\n/).map(v => v.trim()).filter(Boolean);
			if (entries.length)
				this.map.data.set(this.map.config, sid, this.option, entries);
			else
				this.map.data.unset(this.map.config, sid, this.option);
		};

		o = s.option(form.Flag, 'ipv6_probe', _('Link-local IPv6 probe (ff02::1)'),
			_('Send one ICMPv6 echo to ff02::1 per eligible interface per cycle to refresh NDP neighbors.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'load_limit', _('System load limit (1-min loadavg)'),
			_('Defer active cycles when 1-minute loadavg exceeds this value. 0 means automatic (2 x CPU count).'));
		o.datatype = 'ufloat';
		o.default = '0';
		o.placeholder = '0';

		o = s.option(form.Flag, 'fingerprint', _('Enable host fingerprinting (opt-in)'),
			_('Disabled by default. Queries local PTR (127.0.0.1:53), SSH banner (22), HTTP title (80), and TLS certificate CN (443) for alive LAN hosts at most once per 24 hours (max 2 concurrent, 1 s timeout, 4 KiB read cap).'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.Flag, 'ha_state_sync', _('HA inventory sync (owsync)'),
			_('When ha-cluster is enabled, automatically export discovered LAN inventory and fingerprints from MASTER to /etc/config/network-topology_state for owsync replication and merge it on BACKUP. Inactive on standalone routers.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'ha_state_sync_interval', _('HA sync interval (seconds)'),
			_('Minimum interval between MASTER exports to /etc/config/network-topology_state when inventory changes (300 to 86400 s). Default: 1800 s (30 min). Zero flash writes when inventory is unchanged.'));
		o.datatype = 'range(300, 86400)';
		o.default = '1800';
		o.placeholder = '1800';
		o.depends('ha_state_sync', '1');

		o = s.option(form.Flag, 'source_hostapd', _('Local Wi-Fi (hostapd)'),
			_('Discover local hostapd.* access points and subscribe to client events over ubus.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'source_apcontroller', _('Remote access points (apcontroller)'),
			_('Poll apcontroller status at most once every 2 minutes when installed. Credentials and key paths are excluded from topology data.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'source_mwan3', _('Multi-WAN status (mwan3)'),
			_('Enrich WAN uplinks with mwan3 interface status at most once per minute when installed.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'source_wireguard', _('WireGuard peers (public metadata only)'),
			_('Display WireGuard interfaces, allowed IPs, peer descriptions, and handshake timestamps without displaying keys or external endpoints.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'source_lldp', _('LLDP neighbors (passive 802.1AB)'),
			_('Passively listen for IEEE 802.1AB LLDP frames to map adjacent switches and ports.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Flag, 'source_oui', _('MAC vendor lookup (arp-scan-database)'),
			_('Use the installed OUI file or the built-in subset for globally assigned MAC addresses.'));
		o.default = '1';
		o.rmempty = false;

		s.children.forEach(safeField);
		return m.render();
	}
});
