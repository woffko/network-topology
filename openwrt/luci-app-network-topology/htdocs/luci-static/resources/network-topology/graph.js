'use strict';
'require baseclass';

/* SPDX-License-Identifier: Apache-2.0 */

function svg(tag, attrs, text) {
	const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
	for (const [k, v] of Object.entries(attrs))
		el.setAttribute(k, String(v));
	if (text != null)
		el.textContent = text;
	return el;
}

function join(parts) {
	return parts.filter(v => v != null && v !== '').join(' · ');
}

function status(up) {
	return up == null ? _('Unknown') : up ? _('Online') : _('Offline');
}

function key(type, id) {
	return JSON.stringify([type, id]);
}

function addMember(index, id, mac) {
	if (!index.has(id))
		index.set(id, new Set());
	index.get(id).add(mac);
}

function radios(ap, clients) {
	const bands = new Map();
	if (ap.band)
		bands.set(ap.band, ap.channel);
	for (const [band, channels] of [['2.4', ap.channels_2g], ['5', ap.channels_5g], ['6', ap.channels_6g]])
		if (channels)
			bands.set(band, channels);
	const counts = new Map();
	for (const dev of clients) {
		const band = dev.wifi.band && dev.wifi.band !== 'unknown' ? dev.wifi.band : '?';
		if (!bands.has(band))
			bands.set(band, null);
		counts.set(band, (counts.get(band) || 0) + 1);
	}
	return Array.from(bands).sort().map(([band, ch]) => join([
		band === '?' ? _('Unknown band') : band + ' GHz',
		ch && _('Channel %s').format(ch), _('Clients %d').format(counts.get(band) || 0)
	]));
}

function build(snap) {
	const segments = snap.segments.filter(s => !s.is_wan);
	const lan = new Set(segments.map(s => s.id));
	const wan = new Set(snap.segments.filter(s => s.is_wan).map(s => s.id));
	const devices = new Map(), bySegment = new Map(), byAp = new Map(), byIp = new Map();
	const nodes = new Map(), columns = [[], [], []], edges = [];
	const unmapped = new Set(), problems = new Map(), uplinkOnly = new Set();
	const wanAddresses = new Map();
	const interfaces = new Map(snap.segments.filter(s => s.is_wan).map(s => [s.id, s.interface]));

	for (const d of snap.devices) {
		const addresses = d.addresses || [];
		for (const a of addresses) {
			if (interfaces.has(a.segment_id))
				addMember(wanAddresses, interfaces.get(a.segment_id), a.ip);
		}
		if (!d.wifi && addresses.some(a => wan.has(a.segment_id)) &&
		    !addresses.some(a => lan.has(a.segment_id))) {
			uplinkOnly.add(d.mac);
			continue;
		}
		devices.set(d.mac, d);
		if (d.wifi)
			addMember(byAp, d.wifi.ap_id, d.mac);
		let matched = false;
		for (const a of addresses) {
			addMember(byIp, a.ip, d.mac);
			if (lan.has(a.segment_id)) {
				matched = true;
				addMember(bySegment, a.segment_id, d.mac);
			}
		}
		if (!matched)
			unmapped.add(d.mac);
	}
	for (const f of snap.findings)
		for (const mac of [f.mac, f.expected_mac])
			if (mac) addMember(problems, mac, f.kind);

	function add(col, type, id, raw, title, lines, members, up) {
		const n = { type, id, raw, title, lines: lines.filter(Boolean), members, up, key: key(type, id) };
		nodes.set(n.key, n);
		columns[col].push(n);
		return n;
	}

	const local = snap.nodes.find(r => r.is_local);
	function connectLocal(node) {
		if (local)
			edges.push([key('router', local.id), node.key, false]);
	}

	for (const r of snap.nodes) {
		const node = add(0, 'router', r.id, r, r.hostname || _('Router'), [
			join([r.role === 'unknown' ? _('Unknown') : (r.role || '').toUpperCase(), status(r.online)]),
			...(r.vips || []).map(ip => 'VIP: ' + ip)
		], null, r.online);
		if (!r.is_local) connectLocal(node);
	}

	for (const u of snap.uplinks) {
		const subnets = snap.segments.filter(s => s.is_wan && s.interface === u.interface);
		const node = add(0, 'uplink', u.interface, u, u.interface, [
			join([u.proto, status(u.up), u.device]),
			u.mwan3_status && 'mwan3: ' + u.mwan3_status,
			...subnets.map(s => join([s.cidr, s.vlan_id != null ? 'VLAN ' + s.vlan_id : null]))
		], null, u.up);
		node.subnets = subnets;
		node.addresses = Array.from(wanAddresses.get(u.interface) || []);
		connectLocal(node);
	}

	for (const wg of snap.wireguard || [])
		connectLocal(add(0, 'wireguard', wg.interface, wg, 'WireGuard · ' + wg.interface, [
			_('Peers %d').format(wg.peers.length),
			wg.runtime_available === false ? _('Configuration only') : null
		], null));

	for (const s of segments) {
		const members = bySegment.get(s.id) || new Set();
		connectLocal(add(1, 'segment', s.id, s, s.cidr, [
			join([s.interface, s.device, s.vlan_id != null ? 'VLAN ' + s.vlan_id : null]),
			join([status(s.oper_up), _('%d devices').format(members.size)])
		], members, s.oper_up));
	}

	for (const ap of snap.access_points || []) {
		const members = byAp.get(ap.id) || new Set();
		const bands = radios(ap, Array.from(members, m => devices.get(m)));
		const n = add(2, 'access_point', ap.id, ap, ap.name, [
			join([status(ap.online), _('%d Wi-Fi').format(members.size)]),
			join([ap.model, ap.ip]), ...bands
		], members, ap.online);
		n.bands = bands;
		const candidates = byIp.get(ap.ip);
		const owner = candidates && candidates.size === 1 ? devices.get(candidates.values().next().value) : null;
		n.mismatch = !!(owner && ap.mac && ap.mac !== owner.mac);
		if (ap.source === 'hostapd') {
			connectLocal(n);
		} else if (owner) {
			const management = owner.addresses.find(a => a.ip === ap.ip && lan.has(a.segment_id));
			if (management)
				edges.push([key('segment', management.segment_id), n.key, !ap.mac || n.mismatch]);
		}
		n.unlinked = !edges.some(edge => edge[1] === n.key);
		if (n.unlinked) n.lines.push(_('Connection unknown'));
		if (n.mismatch) n.lines.push(_('Management MAC differs'));
	}

	for (const n of snap.lldp_neighbors || []) {
		const id = [n.local_interface, n.chassis_id, n.port_id];
		const members = devices.has(n.chassis_mac) ? new Set([n.chassis_mac]) : null;
		const node = add(2, 'lldp', id, n, n.sys_name || n.chassis_id,
			['LLDP · ' + n.local_interface + ' → ' + n.port_id, n.port_desc], members);
		const ports = segments.filter(s => s.device === n.local_interface || (s.bridge_ports || []).includes(n.local_interface));
		if (ports.length === 1)
			edges.push([key('segment', ports[0].id), node.key, false]);
		else
			connectLocal(node);
	}
	return { nodes, columns, edges, devices, bySegment, byAp, problems, unmapped, uplinkOnly };
}

function mark(root, selected, hover) {
	root.querySelectorAll('[data-nt-key]').forEach(el => {
		const active = el.dataset.ntKey === selected;
		el.setAttribute('aria-pressed', String(active));
		el.classList.toggle('nt-related', el.dataset.ntKey === hover);
	});
	root.querySelectorAll('.nt-link').forEach(path => {
		const ends = [path.dataset.from, path.dataset.to];
		path.classList.toggle('nt-related', ends.includes(selected) || ends.includes(hover));
	});
}

// Use measured text, including long IPv6 literals and unbroken names. No clipping.
function wrap(ctx, text, width) {
	const lines = [];
	let current = '';
	for (const c of String(text)) {
		if (current && ctx.measureText(current + c).width > width) {
			lines.push(current);
			current = '';
		}
		current += c;
	}
	if (current) lines.push(current);
	return lines;
}

function render(root, model, selected, select, width) {
	const labels = [_('Router and links'), _('LAN segments'), _('AP and LLDP')];
	const scrollTop = root.scrollTop;
	const old = root.contains(document.activeElement) && document.activeElement.dataset.ntKey;
	const mobile = width < 750;
	const diagram = mobile ? E('div', { 'class': 'nt-branches' }) :
		svg('svg', { 'class': 'ntopo-svg', role: 'group', 'aria-label': _('Network topology') });
	const links = svg('g', { 'aria-hidden': 'true', 'pointer-events': 'none' });
	const ctx = document.createElement('canvas').getContext('2d');
	const gap = 34, size = Math.floor((width - gap * 2 - 20) / 3);
	let height = 0, restore;
	if (!mobile) diagram.appendChild(links);
	model.columns.forEach((column, i) => {
		if (!column.length) return;
		const x = 10 + i * (size + gap);
		let y = 36;
		const label = mobile ? E('h4') : svg('text', { x, y: 19, 'class': 'nt-lane' });
		label.textContent = labels[i] + ' · ' + column.length;
		diagram.appendChild(label);
		for (const node of column) {
			const text = [node.title, ...node.lines];
			const el = mobile ? E('button', { type: 'button' }) :
				svg('g', { tabindex: 0, role: 'button', transform: 'translate(' + x + ' ' + y + ')' });
			el.setAttribute('class', 'nt-node');
			el.setAttribute('data-nt-key', node.key);
			el.setAttribute('data-type', node.type);
			el.setAttribute('aria-label', text.join(', '));
			el.setAttribute('aria-controls', 'nt-details nt-results');
			if (node.up === false) el.classList.add('nt-offline');
			if (mobile) {
				text.forEach((line, j) => {
					const p = E(j ? 'span' : 'strong');
					p.textContent = line;
					el.appendChild(p);
				});
			} else {
				const rect = svg('rect', { width: size, rx: 9 });
				el.appendChild(rect);
				let dy = 23;
				text.forEach((line, j) => {
					ctx.font = j ? '13px sans-serif' : 'bold 14px sans-serif';
					for (const part of wrap(ctx, line, size - 34)) {
						el.appendChild(svg('text', { x: 16, y: dy, 'class': j ? 'nt-sub' : 'nt-title' }, part));
						dy += j ? 18 : 21;
					}
				});
				rect.setAttribute('height', dy - 3);
				node.pos = { x, y: y + (dy - 3) / 2 };
				y += dy + 8;
			}
			el.addEventListener('click', () => select(node.key));
			if (!mobile) el.addEventListener('keydown', ev => {
				if (ev.key === 'Enter' || ev.key === ' ') {
					ev.preventDefault();
					if (!ev.repeat) select(node.key);
				}
			});
			for (const event of ['mouseenter','focus'])
				el.addEventListener(event, () => mark(root, root.selected, node.key));
			for (const event of ['mouseleave','blur'])
				el.addEventListener(event, () => mark(root, root.selected));
			diagram.appendChild(el);
			if (old === node.key) restore = el;
		}
		height = Math.max(height, y);
	});
	if (!mobile) {
		diagram.setAttribute('viewBox', '0 0 ' + width + ' ' + height);
		diagram.setAttribute('height', height);
		for (const [from, to, inferred] of model.edges) {
			const a = model.nodes.get(from).pos, b = model.nodes.get(to).pos;
			const same = a.x === b.x;
			const start = same ? a.x : a.x + size, middle = same ? a.x - 7 : start + gap / 2;
			let d = 'M ' + start + ' ' + a.y + ' H ' + middle;
			if (b.x > a.x + size + gap) {
				// Cross the middle lane in its header gap, outside the cards.
				d += ' V 28 H ' + (b.x - gap / 2);
			}
			d += ' V ' + b.y + ' H ' + b.x;
			links.appendChild(svg('path', { d, 'data-from': from, 'data-to': to,
				'class': 'nt-link' + (inferred ? ' nt-inferred' : '') }));
		}
	}
	root.replaceChildren(diagram);
	root.scrollTop = scrollTop;
	root.selected = selected;
	mark(root, selected);
	if (restore) restore.focus({ preventScroll: true });
}

return baseclass.extend({ build, render, mark });
