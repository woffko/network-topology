'use strict';
'require baseclass';

/* SPDX-License-Identifier: Apache-2.0 */

function facts(rows) {
	const list = E('dl', { 'class': 'nt-facts' });
	for (let [name, value] of rows) {
		if (Array.isArray(value)) value = value.join(', ');
		if (value == null || value === '') continue;
		const dt = E('dt'), dd = E('dd');
		dt.textContent = name;
		dd.textContent = String(value);
		list.append(dt, dd);
	}
	return list;
}

function up(value) {
	return value == null ? _('Unknown') : value ? _('Online') : _('Offline');
}

function nodeInfo(n, age) {
	const d = n.raw;
	switch (n.type) {
	case 'internet':
		return facts([
			[_('Active traffic flow'), _('Internet → WAN → Active router → LAN → AP')],
			[_('Active router'), d.active_router],
			[_('Active uplinks'), d.active_uplinks && d.active_uplinks.length ? d.active_uplinks : _('Offline')],
			[_('Switches'), d.switches || null],
			[_('LAN segments'), d.lan_segments],
			[_('Access points'), d.access_points]
		]);
	case 'switch':
		return facts([
			[_('Status'), up(d.up)],
			['IP', d.ips && d.ips.length ? d.ips : null],
			['MAC', d.mac],
			[_('Vendor'), d.vendor],
			[_('Ports'), d.ports > 0
				? d.attached_count + ' / ' + d.ports + (d.all_ports_filled ? ' (' + _('all occupied') + ')' : '')
				: d.attached_count],
			[_('Device filter'), d.strict_members
				? (d.sealed ? _('Linked devices only (nothing else connected)') : _('Linked devices only (all ports occupied)'))
				: _('All subnet devices (open ports)')],
			[_('Upstream'), d.upstream && d.upstream.length ? d.upstream : null],
			[_('Subnets'), d.subnets && d.subnets.length ? d.subnets : null],
			[_('Linked nodes'), d.linked_labels && d.linked_labels.length ? d.linked_labels : null]
		]);
	case 'uplink':
		return facts([
			[_('Interface'), d.interface], [_('Device'), d.device], [_('Zone'), d.zone],
			[_('Status'), up(d.up)], [_('Protocol'), d.proto], [_('Metric'), d.metric],
			[_('HA role'), d.ha_role], [_('HA mode'), d.ha_mode], [_('HA state'), d.ha_state],
			['VRRP', d.ha_vrrp_instance],
			[_('Gateway'), [d.gateway_v4, d.gateway_v6].filter(Boolean)],
			...n.subnets.map(s => [s.cidr, [s.router_ip, s.device, ...(s.bridge_ports || [])].filter(Boolean)]),
			[_('WAN neighbours'), n.addresses],
			['mwan3', d.mwan3_status], [_('Tracking'), d.mwan3_tracking], [_('Score'), d.mwan3_score],
			[_('Uptime (s)'), d.mwan3_uptime], [_('Online (s)'), d.mwan3_online_sec],
			[_('Peer status'), d.peer_up != null ? (d.peer_mwan3_status ? up(d.peer_up) + ' (mwan3: ' + d.peer_mwan3_status + ')' : up(d.peer_up)) : null],
			[_('Peer device'), d.peer_device],
			[_('Peer gateway'), [d.peer_gateway_v4, d.peer_gateway_v6].filter(Boolean)],
			[_('Peer subnets'), d.peer_cidrs && d.peer_cidrs.length ? d.peer_cidrs : null]
		]);
	case 'router': {
		const vrrp = d.vrrp_instances && Object.keys(d.vrrp_instances).length
			? Object.entries(d.vrrp_instances).map(([k, v]) => k + ': ' + v)
			: null;
		const rows = [
			[_('Role'), d.role === 'unknown' ? _('Unknown') : (d.role || '').toUpperCase()], [_('Status'), up(d.online)],
			[_('Addresses'), d.addresses], ['VIP', d.vips],
			[_('HA state'), d.ha_state],
			['VRRP', vrrp],
			[_('Config sync'), d.config_last_sync ? age(d.config_last_sync) : null]
		];
		if (d.role && d.role !== 'standalone' && !d.ha_state && !d.config_last_sync)
			rows.push([_('HA sync'), _('Unknown')]);
		return facts(rows);
	}
	case 'segment':
		return facts([
			[_('Interface'), d.interface], [_('Device'), d.device], [_('Zone'), d.zone],
			[_('Status'), up(d.oper_up)], [_('Router'), d.router_ip], ['VLAN', d.vlan_id],
			[_('Parent'), d.parent_device], [_('Bridge ports'), d.bridge_ports], ['Bond', d.bond_slaves],
			[_('Discovery'), d.probe_eligible ? _('Eligible') : d.probe_skip_reason || _('Disabled')]
		]);
	case 'access_point':
		return facts([
			[_('Status'), up(d.online)], [_('Model'), d.model], [_('Firmware'), d.software],
			[_('Uptime (s)'), d.uptime_sec], ['IP', d.ip], ['MAC', d.mac],
			[_('Management MAC'), n.mgmtMac], ['SSID', d.ssid],
			[_('Interface'), d.interface], [_('Source'), d.source], [_('Radio'), n.bands],
			[_('Reported clients'), d.client_count], [_('Matched clients'), n.members.size],
			[_('Connection'), n.mismatch ? _('Management MAC differs') : n.unlinked ? _('Connection unknown') : null]
		]);
	case 'wireguard': {
		const rows = [[_('Interface'), d.interface], [_('Listen port'), d.listen_port],
			[_('Peers'), d.peers.length]];
		if (d.runtime_available !== true) rows.push([_('Status'), _('Configuration only')]);
		d.peers.forEach((p, i) => {
			rows.push([_('Peer %d').format(i + 1), p.description || '—'], [_('Allowed IPs'), p.allowed_ips]);
			if (d.runtime_available === true || p.last_handshake_epoch)
				rows.push([_('Handshake'), age(p.last_handshake_epoch)], ['RX / TX', p.rx_bytes + ' / ' + p.tx_bytes + ' B']);
		});
		return facts(rows);
	}
	case 'lldp':
		return facts([
			[_('Interface'), d.local_interface], ['Chassis', d.chassis_id], [_('Port'), d.port_id],
			[_('Description'), d.port_desc], [_('System'), d.sys_desc], ['IP', d.mgmt_ip],
			[_('Capabilities'), d.capabilities], ['TTL', d.ttl_sec], [_('Last seen'), age(d.last_seen)]
		]);
	}
}

function presence(d) {
	if (d.wifi || d.addresses.some(a => a.neigh_state === 'reachable' ||
	    ((a.arp_seen || a.ping_ok) && Date.now() / 1000 - a.last_seen < 300))) return 'online';
	if (d.addresses.some(a => a.arp_seen || ['stale', 'delay', 'probe'].includes(a.neigh_state))) return 'seen';
	return 'unknown';
}

function deviceInfo(d, kindLabel, date) {
	const confidence = new Map([['high', _('High')], ['medium', _('Medium')], ['low', _('Low')]]);
	const rows = [
		['MAC', d.mac], [_('Hostname'), d.hostname], [_('Vendor'), d.vendor],
		[_('Vendor source'), d.vendor_source], [_('Device type'), kindLabel(d.kind || d.inferred_kind)],
		[_('Type source'), d.kind ? _('Manual') : d.kind_source],
		[_('Confidence'), confidence.get(d.kind_confidence)], [_('Sources'), d.sources],
		[_('First seen'), date(d.first_seen)], [_('Last seen'), date(d.last_seen)]
	];
	for (const a of d.addresses) {
		rows.push([a.ip, [a.segment_id, a.device, a.neigh_state, a.static_lease && _('Static DHCP'),
			a.arp_seen && 'ARP', a.ping_ok == null ? null : a.ping_ok ? 'ICMP ✓' : _('Silent on ICMP (ARP only)'),
			date(a.last_seen)].filter(Boolean)]);
	}
	if (d.wifi)
		rows.push([_('Access point'), d.wifi.ap], ['SSID', d.wifi.ssid], ['GHz', d.wifi.band], ['dBm', d.wifi.signal_dbm]);
	if (d.lldp)
		rows.push(['LLDP', [d.lldp.local_interface, d.lldp.sys_name, d.lldp.port_id, d.lldp.port_desc].filter(Boolean)]);
	if (d.fingerprint) {
		const fp = d.fingerprint;
		rows.push(['PTR', fp.ptr], ['SSH', fp.ssh_banner], ['HTTP', fp.http_title], ['Server', fp.http_server],
			['TLS CN', fp.https_cn], [_('Last identification'), date(fp.updated_at)]);
	}
	return facts(rows);
}

return baseclass.extend({ nodeInfo, deviceInfo, presence });
