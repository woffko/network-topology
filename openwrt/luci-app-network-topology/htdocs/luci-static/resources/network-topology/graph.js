'use strict';
'require baseclass';

/* SPDX-License-Identifier: Apache-2.0 */

function svg(tag, attrs, text) {
	const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
	for (const [k, v] of Object.entries(attrs))
		if (v != null) el.setAttribute(k, String(v));
	if (text != null)
		el.textContent = text;
	return el;
}

function isValidIpv4(ip) {
	if (typeof ip !== 'string' || !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) return false;
	return ip.split('.').every(p => Number(p) <= 255);
}

function isPrivateIpv4(ip) {
	if (!isValidIpv4(ip)) return false;
	const p = ip.split('.').map(Number);
	return p[0] === 10 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168);
}

function webLinksFor(ip, fp) {
	if (!isValidIpv4(ip) || !fp) return [];
	const hasHttps = !!(fp.https_ok || fp.https_cn);
	const hasHttp = !!(fp.http_ok || fp.http_title || fp.http_server);
	const out = [];
	if (hasHttps) out.push({ label: 'HTTPS', proto: 'https', url: 'https://' + ip + '/' });
	if (hasHttp) out.push({ label: 'HTTP', proto: 'http', url: 'http://' + ip + '/' });
	return out;
}

function deviceWebLinks(dev) {
	if (!dev || !dev.fingerprint) return [];
	const v4 = (dev.addresses || []).find(a => isValidIpv4(a.ip));
	return v4 ? webLinksFor(v4.ip, dev.fingerprint) : [];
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

function roleLabel(role) {
	switch (role) {
	case 'master': return 'MASTER';
	case 'backup': return 'BACKUP';
	case 'standalone': return _('Standalone');
	default: return _('Unknown');
	}
}

function uplinkActiveLocal(u) {
	return !!(u.up && u.mwan3_status !== 'offline' && u.mwan3_status !== 'disabled');
}

function uplinkActivePeer(u) {
	return !!(u.peer_up && u.peer_mwan3_status !== 'offline' && u.peer_mwan3_status !== 'disabled');
}

function parseLinkTarget(raw) {
	const s = String(raw || '');
	const m = s.match(/^(.*)@p(\d+)$/);
	if (m) {
		const p = Number(m[2]);
		if (Number.isInteger(p) && p >= 1 && p <= 256)
			return { raw: s, base: m[1], port: p };
	}
	return { raw: s, base: s, port: null };
}

function parseMac(s) {
	if (!s || typeof s !== 'string') return null;
	const parts = s.trim().split(':');
	if (parts.length !== 6) return null;
	const bytes = parts.map(p => (/^[0-9a-f]{2}$/i.test(p) ? parseInt(p, 16) : -1));
	return bytes.every(b => b >= 0) ? bytes : null;
}

// OpenWrt apcontroller-agent reports the factory label MAC (get_mac_label), while
// the AP management bridge (br-lan / ethX) on multi-port boards often uses an adjacent
// globally-administered address from the same factory MAC block (offset <= 15).
function sameChassisMac(a, b) {
	if (!a || !b) return false;
	if (a.toLowerCase() === b.toLowerCase()) return true;
	const ab = parseMac(a), bb = parseMac(b);
	if (!ab || !bb) return false;
	if ((ab[0] & 0x03) !== 0 || (bb[0] & 0x03) !== 0) return false;
	if (ab[0] !== bb[0] || ab[1] !== bb[1] || ab[2] !== bb[2]) return false;
	const anic = (ab[3] << 16) | (ab[4] << 8) | ab[5];
	const bnic = (bb[3] << 16) | (bb[4] << 8) | bb[5];
	return Math.abs(anic - bnic) <= 15;
}

function ipv4ToInt(ip) {
	const parts = String(ip).split('.');
	if (parts.length !== 4) return null;
	let out = 0;
	for (const p of parts) {
		if (!/^\d{1,3}$/.test(p)) return null;
		const n = Number(p);
		if (n < 0 || n > 255) return null;
		out = ((out << 8) | n) >>> 0;
	}
	return out;
}

function ipv6ToBigInt(ip) {
	const s = String(ip).split('%')[0];
	if (!s.includes(':')) return null;
	const sides = s.split('::');
	if (sides.length > 2) return null;
	const left = sides[0] ? sides[0].split(':') : [];
	const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
	const missing = 8 - (left.length + right.length);
	if ((sides.length === 1 && missing !== 0) || missing < 0) return null;
	const groups = [...left, ...Array(missing).fill('0'), ...right];
	let out = 0n;
	for (const g of groups) {
		if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
		out = (out << 16n) | BigInt(parseInt(g, 16));
	}
	return out;
}

function cidrContainsIp(cidr, ip) {
	const slash = String(cidr || '').indexOf('/');
	if (slash < 0 || !ip) return false;
	const net = cidr.slice(0, slash), prefix = Number(cidr.slice(slash + 1));
	if (!Number.isInteger(prefix) || prefix < 0) return false;
	if (net.includes('.') && String(ip).includes('.')) {
		if (prefix > 32) return false;
		const a = ipv4ToInt(net), b = ipv4ToInt(ip);
		if (a == null || b == null) return false;
		if (prefix === 0) return true;
		const mask = (0xffffffff << (32 - prefix)) >>> 0;
		return ((a & mask) >>> 0) === ((b & mask) >>> 0);
	}
	if (net.includes(':') && String(ip).includes(':')) {
		if (prefix > 128) return false;
		const a = ipv6ToBigInt(net), b = ipv6ToBigInt(ip);
		if (a == null || b == null) return false;
		if (prefix === 0) return true;
		const shift = BigInt(128 - prefix);
		return (a >> shift) === (b >> shift);
	}
	return false;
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
	const devices = new Map(), allDevices = new Map(), bySegment = new Map(), byAp = new Map(), byIp = new Map();
	const nodes = new Map(), edges = [];
	const unmapped = new Set(), problems = new Map(), uplinkOnly = new Set();
	const wanAddresses = new Map();
	const interfaces = new Map(snap.segments.filter(s => s.is_wan).map(s => [s.id, s.interface]));

	// Tiers top-to-bottom: 0 = WAN uplinks, 1 = HA Router nodes, 2 = Switches (when linked),
	// 3 = LAN segments & WireGuard, 4 = AP & LLDP.
	const columns = [[], [], [], [], []];

	for (const d of snap.devices) {
		allDevices.set(d.mac, d);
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

	function add(tier, type, id, raw, title, lines, members, up, tone) {
		const n = { type, id, raw, title, lines: lines.filter(Boolean), members, up, tone: tone || 'neutral', key: key(type, id) };
		nodes.set(n.key, n);
		columns[tier].push(n);
		return n;
	}

	// Sort router nodes so active MASTER (or local standalone) sits on the left.
	const rawNodes = (snap.nodes || []).slice().sort((a, b) => {
		const pa = a.role === 'master' || (a.is_local && a.role === 'standalone') ? 0 : (a.is_local ? 1 : 2);
		const pb = b.role === 'master' || (b.is_local && b.role === 'standalone') ? 0 : (b.is_local ? 1 : 2);
		return pa - pb;
	});
	const routerNodes = [];
	let haHealth = null;
	for (const r of rawNodes) {
		const isPrimary = r.role === 'master' || (r.is_local && r.role === 'standalone');
		if (r.ha_state) haHealth = r.ha_state;
		const nonLl = (r.addresses || []).filter(a => !a.startsWith('fe80:'));
		const tone = r.online === false ? 'warn' : (isPrimary ? 'hot' : 'neutral');
		const sub = r.is_local
			? (r.role === 'master' ? _('Local router · Active path') : r.role === 'backup' ? _('Local router · Standby') : _('Local router'))
			: (r.online ? (r.role === 'master' ? _('HA peer · Active path') : _('HA peer (online)')) : _('HA peer (offline)'));
		const node = add(1, 'router', r.id, r, (r.hostname || _('Router')) + ' · ' + roleLabel(r.role), [
			sub,
			nonLl.length ? _('IP: %s').format(nonLl.slice(0, 3).join(', ')) : null,
			(r.vips && r.vips.length) ? 'VIP: ' + r.vips.slice(0, 3).join(', ') : null,
			r.ha_state ? 'HA: ' + r.ha_state : null
		], null, r.online, tone);
		node.isPrimary = isPrimary;
		routerNodes.push(node);
	}
	const primaryRouter = routerNodes.find(r => r.isPrimary) || routerNodes[0] || null;
	const routerPortByMac = new Map();
	for (const r of routerNodes) {
		const rawPorts = (r.raw && r.raw.ports) || [];
		let lanIp = null;
		let matchedFp = null;
		for (const p of rawPorts) {
			if (!p || !p.mac) continue;
			const mac = String(p.mac).toLowerCase();
			if (!routerPortByMac.has(mac)) {
				routerPortByMac.set(mac, {
					mac,
					interface: p.interface || p.device || '',
					device: p.device || '',
					ips: Array.isArray(p.ips) ? p.ips : [],
					is_wan: !!p.is_wan,
					routerNode: r,
					hostname: (r.raw && r.raw.hostname) || r.title,
					role: r.raw && r.raw.role,
					online: r.raw ? r.raw.online !== false : true
				});
			}
			if (!p.is_wan) {
				const v4 = (p.ips || []).find(isValidIpv4);
				if (v4 && (!lanIp || (p.interface === 'lan' && !lanIp))) lanIp = v4;
				const devRec = allDevices.get(mac);
				if (devRec && devRec.fingerprint && !matchedFp) matchedFp = devRec.fingerprint;
			}
		}
		if (!lanIp) lanIp = (r.raw && r.raw.addresses || []).find(isValidIpv4) || null;
		if (!matchedFp && lanIp && byIp.has(lanIp)) {
			for (const m of byIp.get(lanIp)) {
				const devRec = allDevices.get(m);
				if (devRec && devRec.fingerprint) {
					matchedFp = devRec.fingerprint;
					break;
				}
			}
		}
		r.webLinks = matchedFp && lanIp ? webLinksFor(lanIp, matchedFp) : [];
		if (!r.webLinks.length && r.raw && r.raw.is_local && isValidIpv4(lanIp) &&
			typeof window !== 'undefined' && window.location &&
			(window.location.protocol === 'https:' || window.location.protocol === 'http:')) {
			const isHttps = window.location.protocol === 'https:';
			r.webLinks = [{
				label: isHttps ? 'HTTPS' : 'HTTP',
				proto: isHttps ? 'https' : 'http',
				url: (isHttps ? 'https://' : 'http://') + lanIp + '/'
			}];
		}
	}

	// Avoid duplicating a WireGuard interface in the WAN tier when already rendered as a WireGuard node.
	const wgIfaces = new Set((snap.wireguard || []).map(w => w.interface));
	const uplinkNodes = [];
	for (const u of snap.uplinks || []) {
		if (u.proto === 'wireguard' && wgIfaces.has(u.interface))
			continue;
		const subnets = snap.segments.filter(s => s.is_wan && s.interface === u.interface);
		const active = uplinkActiveLocal(u);
		const peerActive = uplinkActivePeer(u);
		const remoteMasterActive = !active && u.ha_mode === 'master' && peerActive;
		const isHaStandby = !active && !remoteMasterActive && (u.ha_role === 'BACKUP' || u.mwan3_status === 'disabled');
		const tone = (active || remoteMasterActive) ? 'ok' : (isHaStandby ? 'standby' : 'warn');
		const devName = active ? u.device : (u.peer_device || u.device);
		const title = devName && devName !== u.interface ? u.interface + ' (' + devName + ')' : u.interface;
		const stLine = remoteMasterActive
			? (u.peer_mwan3_status
				? _('MASTER: %s').format(u.peer_mwan3_status) + (u.peer_metric != null ? ' · m' + u.peer_metric : '')
				: _('MASTER: %s').format(_('Online')))
			: (u.mwan3_status
				? 'mwan3: ' + u.mwan3_status + (u.metric != null ? ' · m' + u.metric : '')
				: join([u.proto, status(u.up)]));
		let haLine = null;
		if (u.ha_role) {
			const modeText = u.ha_mode === 'master'
				? (u.ha_role === 'MASTER' ? _('active on MASTER') : _('standby (MASTER only)'))
				: (u.ha_mode === 'vrrp' ? 'VRRP' : u.ha_mode);
			haLine = join(['HA: ' + u.ha_role, modeText]);
		}
		const gw = u.gateway_v4 || u.gateway_v6 || (remoteMasterActive ? (u.peer_gateway_v4 || u.peer_gateway_v6) : null);
		const cidrLines = subnets.length
			? subnets.slice(0, 1).map(s => join([s.cidr, s.vlan_id != null ? 'VLAN ' + s.vlan_id : null]))
			: (remoteMasterActive && u.peer_cidrs && u.peer_cidrs.length ? u.peer_cidrs.slice(0, 1) : []);
		const node = add(0, 'uplink', u.interface, u, title, [
			stLine,
			haLine,
			gw ? 'GW: ' + gw : null,
			...cidrLines
		], null, active || remoteMasterActive, tone);
		node.subnets = subnets;
		node.addresses = Array.from(wanAddresses.get(u.interface) || []);
		node.activeLocal = active;
		node.activeOnMaster = false;
		const gwV4 = u.gateway_v4 || (remoteMasterActive ? u.peer_gateway_v4 : null);
		node.webLinks = isPrivateIpv4(gwV4)
			? webLinksFor(gwV4, {
				http_ok: !!u.gateway_http_ok,
				https_ok: !!u.gateway_https_ok,
				http_title: u.gateway_http_title,
				https_cn: u.gateway_https_cn
			})
			: [];
		uplinkNodes.push(node);

		for (const r of routerNodes) {
			let kind = 'dashed';
			if (r.raw.is_local) {
				if (active && r.isPrimary) kind = 'active';
				else if (active) kind = 'standby-up';
			} else if (r.raw.online) {
				if (u.peer_up != null) {
					if (r.isPrimary && peerActive) kind = 'active';
					else if (!r.isPrimary && peerActive) kind = 'standby-up';
				} else {
					if (r.isPrimary && (u.ha_mode === 'master' || active)) kind = 'active';
					else if (!r.isPrimary && u.ha_mode === 'vrrp') kind = 'standby-up';
				}
			}
			if (kind === 'active') node.activeOnMaster = true;
			edges.push({ from: node.key, to: r.key, kind });
		}
	}

	// Tier 2 (optional): Switches with manual topology links (`list link_to`).
	// Placed between Router/HA and LAN & VPN; subnets are inferred from linked devices & APs.
	const peerIps = routerNodes
		.filter(r => !r.raw.is_local)
		.flatMap(r => r.raw.addresses || []);
	const haSyncNodes = [];
	const regularSegments = [];
	const regularLanIds = new Set();
	for (const s of segments) {
		const members = bySegment.get(s.id) || new Set();
		const isHaSync = routerNodes.length >= 2 && members.size === 0 &&
			peerIps.some(ip => cidrContainsIp(s.cidr, ip));
		if (isHaSync) {
			const tone = s.oper_up === false ? 'warn' : (s.oper_up === true ? 'ok' : 'neutral');
			const n = {
				type: 'segment', id: s.id, raw: s, title: s.cidr,
				lines: [join([s.interface, s.device, s.vlan_id != null ? 'VLAN ' + s.vlan_id : null])].filter(Boolean),
				members, up: s.oper_up, tone, key: key('segment', s.id), isHaSync: true
			};
			nodes.set(n.key, n);
			haSyncNodes.push(n);
		} else {
			regularSegments.push(s);
			regularLanIds.add(s.id);
		}
	}

	const apById = new Map((snap.access_points || []).map(a => [a.id, a]));
	const groupsById = new Map();
	const groupByMac = new Map();
	for (const g of snap.groups || []) {
		if (!g || !g.id) continue;
		groupsById.set(g.id, g);
		for (const mac of g.members || [])
			groupByMac.set(String(mac).toLowerCase(), g);
	}
	const wiredSwitches = Array.from(devices.values())
		.filter(d => (d.kind || d.inferred_kind) === 'switch' && Array.isArray(d.links) && d.links.length > 0)
		.sort((a, b) => (a.alias || a.hostname || a.mac).localeCompare(b.alias || b.hostname || b.mac) || a.mac.localeCompare(b.mac));
	const switchRecs = new Map();
	for (const d of wiredSwitches) {
		switchRecs.set(d.mac.toLowerCase(), {
			dev: d,
			linkedRouters: [],
			linkedSwitchMacs: [],
			linkedApIds: [],
			directDeviceMacs: new Set(),
			directSegIds: new Set(),
			portBindings: [],
			devicePort: new Map(),
			groupPort: new Map(),
			usedPorts: new Set(),
			parentSwitch: null,
			childSwitches: [],
			depth: -1
		});
	}

	const segById = new Map(regularSegments.map(s => [s.id, s]));
	const routedViaSwitch = new Set();
	const apLinkedViaSwitch = new Map();

	for (const rec of switchRecs.values()) {
		const d = rec.dev;
		const onlyLinked = !!(d.switch_only_linked || d.switch_sealed);
		const seenRouterKeys = new Set();
		const addPort = (map, k, p) => {
			if (p == null) return;
			if (!map.has(k)) map.set(k, new Set());
			map.get(k).add(p);
		};
		for (const rawTarget of d.links || []) {
			const parsed = parseLinkTarget(rawTarget);
			const target = parsed.base;
			const port = parsed.port;
			if (onlyLinked && port == null) continue;
			if (port != null) rec.usedPorts.add(port);

			if (target.startsWith('router:')) {
				const rName = target.slice(7).toLowerCase();
				const matched = routerNodes.filter(r =>
					(r.raw.hostname || '').toLowerCase() === rName ||
					(routerNodes.length === 1 && r.raw.is_local && rName === 'local'));
				for (const r of matched) {
					if (!seenRouterKeys.has(r.key)) {
						seenRouterKeys.add(r.key);
						rec.linkedRouters.push(r);
					}
					const rIp = (r.raw.addresses || []).find(a => !a.startsWith('fe80:'));
					rec.portBindings.push({
						port, kind: 'router', label: r.title, sub: rIp || '',
						key: r.key, online: r.raw.online !== false
					});
				}
				if (!matched.length) {
					rec.portBindings.push({
						port, kind: 'router', label: target.slice(7), sub: _('Offline'), online: false
					});
				}
			} else if (target.startsWith('ap:')) {
				const apId = target.slice(3);
				if (!rec.linkedApIds.includes(apId))
					rec.linkedApIds.push(apId);
				const ap = apById.get(apId);
				if (ap) {
					const cands = byIp.get(ap.ip);
					const owner = cands && cands.size === 1 ? devices.get(cands.values().next().value) : null;
					if (owner) {
						rec.directDeviceMacs.add(owner.mac);
						addPort(rec.devicePort, owner.mac, port);
						for (const a of owner.addresses || [])
							if (regularLanIds.has(a.segment_id)) rec.directSegIds.add(a.segment_id);
					}
					if (ap.ip) {
						for (const s of regularSegments)
							if (cidrContainsIp(s.cidr, ap.ip)) rec.directSegIds.add(s.id);
					}
					rec.portBindings.push({
						port, kind: 'ap', label: ap.name, sub: join([ap.model, ap.ip]),
						mac: owner ? owner.mac : null, key: key('access_point', apId),
						online: ap.online !== false
					});
				} else {
					rec.portBindings.push({
						port, kind: 'ap', label: apId, sub: _('Offline'), online: false
					});
				}
			} else if (target.startsWith('group:')) {
				const gid = target.slice(6);
				const grp = groupsById.get(gid);
				if (grp) {
					addPort(rec.groupPort, gid, port);
					const memberMacs = [];
					let anyOnline = false;
					let primaryIp = '';
					for (const rawMac of grp.members || []) {
						const mac = String(rawMac).toLowerCase();
						if (mac === d.mac.toLowerCase()) continue;
						const ld = devices.get(mac) || allDevices.get(mac);
						const rp = routerPortByMac.get(mac);
						if (ld) {
							memberMacs.push(ld.mac);
							if (devices.has(ld.mac)) rec.directDeviceMacs.add(ld.mac);
							addPort(rec.devicePort, ld.mac, port);
							if ((ld.addresses || []).some(a => a.neigh_state === 'reachable' || a.arp_seen || a.ping_ok))
								anyOnline = true;
							if (!primaryIp || (grp.primary_mac && mac === grp.primary_mac.toLowerCase())) {
								const firstIp = (ld.addresses || []).find(a => !a.ip.startsWith('fe80:'));
								if (firstIp) primaryIp = firstIp.ip;
							}
							for (const a of ld.addresses || [])
								if (regularLanIds.has(a.segment_id)) rec.directSegIds.add(a.segment_id);
						}
						if (rp) {
							if (!ld) memberMacs.push(rp.mac);
							addPort(rec.devicePort, rp.mac, port);
							if (rp.online) anyOnline = true;
							if (!primaryIp || (grp.primary_mac && mac === grp.primary_mac.toLowerCase())) {
								if (rp.ips.length) primaryIp = rp.ips[0];
							}
							if (rp.routerNode && !seenRouterKeys.has(rp.routerNode.key)) {
								seenRouterKeys.add(rp.routerNode.key);
								rec.linkedRouters.push(rp.routerNode);
							}
							if (!rp.is_wan) {
								for (const ip of rp.ips)
									for (const s of regularSegments)
										if (cidrContainsIp(s.cidr, ip)) rec.directSegIds.add(s.id);
							}
						}
					}
					rec.portBindings.push({
						port, kind: 'group', groupId: gid, label: grp.name,
						sub: join([primaryIp, _('%d devices').format((grp.members || []).length)]),
						macs: memberMacs, online: anyOnline
					});
				} else {
					rec.portBindings.push({
						port, kind: 'group', groupId: gid, label: gid, sub: _('Offline'), macs: [], online: false
					});
				}
			} else if (target.startsWith('dev:')) {
				const mac = target.slice(4).toLowerCase();
				if (mac === d.mac.toLowerCase()) continue;
				if (switchRecs.has(mac)) {
					if (!rec.linkedSwitchMacs.includes(mac))
						rec.linkedSwitchMacs.push(mac);
					const peerSw = switchRecs.get(mac).dev;
					addPort(rec.devicePort, peerSw.mac, port);
					const firstIp = (peerSw.addresses || []).find(a => !a.ip.startsWith('fe80:'));
					rec.portBindings.push({
						port, kind: 'switch', label: peerSw.alias || peerSw.hostname || peerSw.mac,
						sub: firstIp ? firstIp.ip : peerSw.mac, mac: peerSw.mac,
						key: key('switch', peerSw.mac),
						online: (peerSw.addresses || []).some(a => a.neigh_state === 'reachable' || a.arp_seen || a.ping_ok)
					});
				} else if (devices.has(mac)) {
					const ld = devices.get(mac);
					rec.directDeviceMacs.add(ld.mac);
					addPort(rec.devicePort, ld.mac, port);
					const firstIp = (ld.addresses || []).find(a => !a.ip.startsWith('fe80:'));
					rec.portBindings.push({
						port, kind: 'device', label: ld.alias || ld.hostname || ld.mac,
						sub: firstIp ? firstIp.ip : ld.mac, mac: ld.mac,
						online: (ld.addresses || []).some(a => a.neigh_state === 'reachable' || a.arp_seen || a.ping_ok)
					});
					for (const a of ld.addresses || [])
						if (regularLanIds.has(a.segment_id)) rec.directSegIds.add(a.segment_id);
				} else if (routerPortByMac.has(mac)) {
					const rp = routerPortByMac.get(mac);
					addPort(rec.devicePort, rp.mac, port);
					if (rp.routerNode && !seenRouterKeys.has(rp.routerNode.key)) {
						seenRouterKeys.add(rp.routerNode.key);
						rec.linkedRouters.push(rp.routerNode);
					}
					if (!rp.is_wan) {
						for (const ip of rp.ips)
							for (const s of regularSegments)
								if (cidrContainsIp(s.cidr, ip)) rec.directSegIds.add(s.id);
					}
					rec.portBindings.push({
						port, kind: 'router_port',
						label: rp.hostname + ' · ' + (rp.interface || rp.device),
						sub: join([rp.device !== rp.interface ? rp.device : null, rp.ips[0]]),
						mac: rp.mac, key: rp.routerNode && rp.routerNode.key, online: rp.online
					});
				} else if (allDevices.has(mac)) {
					const ld = allDevices.get(mac);
					addPort(rec.devicePort, ld.mac, port);
					const firstIp = (ld.addresses || []).find(a => !a.ip.startsWith('fe80:'));
					rec.portBindings.push({
						port, kind: 'device', label: ld.alias || ld.hostname || ld.mac,
						sub: firstIp ? firstIp.ip : ld.mac, mac: ld.mac,
						online: (ld.addresses || []).some(a => a.neigh_state === 'reachable' || a.arp_seen || a.ping_ok)
					});
				} else {
					rec.portBindings.push({
						port, kind: 'device', label: mac, sub: _('Offline'), mac, online: false
					});
				}
			}
		}
		rec.portBindings.sort((a, b) =>
			(a.port == null ? 9999 : a.port) - (b.port == null ? 9999 : b.port) ||
			a.label.localeCompare(b.label));
	}

	// Symmetrize switch-to-switch links so BFS finds parent -> child regardless of which switch saved the link.
	for (const rec of switchRecs.values()) {
		const selfMac = rec.dev.mac.toLowerCase();
		for (const nextMac of rec.linkedSwitchMacs) {
			const other = switchRecs.get(nextMac);
			if (other && !other.linkedSwitchMacs.includes(selfMac))
				other.linkedSwitchMacs.push(selfMac);
		}
	}

	// Assign switch hierarchy depths (depth 0 = router-attached, depth 1+ = daisy-chained).
	const swQueue = [];
	for (const rec of switchRecs.values()) {
		if (rec.linkedRouters.length > 0) {
			rec.depth = 0;
			swQueue.push(rec);
		}
	}
	for (let qi = 0; qi < swQueue.length; qi++) {
		const cur = swQueue[qi];
		for (const nextMac of cur.linkedSwitchMacs) {
			const child = switchRecs.get(nextMac);
			if (child && child.depth < 0) {
				child.depth = cur.depth + 1;
				child.parentSwitch = cur;
				cur.childSwitches.push(child);
				swQueue.push(child);
			}
		}
	}
	for (const rec of switchRecs.values()) {
		if (rec.depth < 0) {
			rec.depth = 0;
			swQueue.push(rec);
			for (let qi = swQueue.length - 1; qi < swQueue.length; qi++) {
				const cur = swQueue[qi];
				for (const nextMac of cur.linkedSwitchMacs) {
					const child = switchRecs.get(nextMac);
					if (child && child.depth < 0) {
						child.depth = cur.depth + 1;
						child.parentSwitch = cur;
						cur.childSwitches.push(child);
						swQueue.push(child);
					}
				}
			}
		}
	}

	function collectDerivedSegments(rec, visited) {
		const out = new Set(rec.directSegIds);
		visited.add(rec.dev.mac);
		for (const ch of rec.childSwitches) {
			if (!visited.has(ch.dev.mac)) {
				for (const sid of collectDerivedSegments(ch, visited))
					out.add(sid);
			}
		}
		return out;
	}

	// Build Switch nodes in Tier 2.
	const switchList = Array.from(switchRecs.values()).sort((a, b) => a.depth - b.depth);
	for (const rec of switchList) {
		const d = rec.dev;
		rec.derivedSegIds = collectDerivedSegments(rec, new Set());
		const childOwnedSegs = new Set();
		for (const ch of rec.childSwitches)
			for (const sid of collectDerivedSegments(ch, new Set()))
				childOwnedSegs.add(sid);
		rec.edgeSegIds = new Set(Array.from(rec.directSegIds).filter(sid => !childOwnedSegs.has(sid)));

		const ports = Number(d.switch_ports) || 0;
		const onlyLinked = !!(d.switch_only_linked || d.switch_sealed);
		const attachedCount = onlyLinked ? rec.portBindings.length : (d.links || []).length;
		const usedPorts = rec.usedPorts.size;
		const freePorts = [];
		if (ports > 0) {
			for (let p = 1; p <= ports; p++)
				if (!rec.usedPorts.has(p)) freePorts.push(p);
		}

		const members = new Set([d.mac]);
		for (const mac of rec.directDeviceMacs) members.add(mac);
		for (const ch of rec.childSwitches) members.add(ch.dev.mac);
		if (!onlyLinked) {
			for (const sid of rec.derivedSegIds) {
				const segMembers = bySegment.get(sid);
				if (segMembers)
					for (const mac of segMembers) members.add(mac);
			}
		}

		const nonLlIps = (d.addresses || []).map(a => a.ip).filter(ip => !ip.startsWith('fe80:'));
		const isOnline = (d.addresses || []).some(a => a.neigh_state === 'reachable' || a.arp_seen || a.ping_ok);
		const up = isOnline ? true : null;
		const tone = isOnline ? 'ok' : 'neutral';
		const rawName = d.alias || d.hostname || d.mac;
		const title = /switch|коммутатор|свитч/i.test(rawName) ? rawName : rawName + ' · ' + _('Switch');
		const portLine = ports > 0
			? join([_('Ports: %d/%d').format(usedPorts, ports), _('%d linked').format(attachedCount)])
			: _('Linked: %d').format(attachedCount);
		const countLine = onlyLinked
			? join([_('Connected only'), _('%d devices').format(members.size)])
			: (rec.derivedSegIds.size
				? join([_('%d subnets').format(rec.derivedSegIds.size), _('%d devices').format(members.size)])
				: _('%d devices').format(members.size));

		const onActivePath = rec.linkedRouters.length > 0
			? rec.linkedRouters.some(r => r.isPrimary)
			: (rec.parentSwitch ? !!rec.parentSwitch.onActivePath : !!primaryRouter);
		rec.onActivePath = onActivePath;

		const upstreamLabels = rec.linkedRouters.length > 0
			? rec.linkedRouters.map(r => r.title)
			: (rec.parentSwitch ? [rec.parentSwitch.node.title] : []);
		const subnetLabels = Array.from(rec.derivedSegIds)
			.map(sid => segById.get(sid) ? segById.get(sid).cidr : sid)
			.sort();

		const node = add(2, 'switch', d.mac, {
			mac: d.mac,
			ips: nonLlIps,
			vendor: d.vendor,
			up,
			ports,
			used_ports: usedPorts,
			free_ports: freePorts,
			attached_count: attachedCount,
			only_linked: onlyLinked,
			upstream: upstreamLabels,
			subnets: subnetLabels,
			port_bindings: rec.portBindings
		}, title, [
			join([nonLlIps[0], d.vendor]),
			portLine,
			countLine
		], members, up, tone);
		node._depth = rec.depth;
		node.onFlowPath = !!(onActivePath && up !== false);
		node.onlyLinked = onlyLinked;
		node.portBindings = rec.portBindings;
		node.devicePort = rec.devicePort;
		node.groupPort = rec.groupPort;
		node.switchPorts = ports;
		node.webLinks = deviceWebLinks(d);
		rec.node = node;

		if (rec.linkedRouters.length > 0) {
			for (const r of rec.linkedRouters)
				edges.push({ from: r.key, to: node.key, kind: r.isPrimary ? 'active' : 'dashed' });
		} else if (rec.parentSwitch && rec.parentSwitch.node) {
			edges.push({ from: rec.parentSwitch.node.key, to: node.key, kind: rec.parentSwitch.onActivePath ? 'active' : 'ok' });
		} else if (primaryRouter) {
			edges.push({ from: primaryRouter.key, to: node.key, kind: 'inferred' });
		}

		for (const sid of rec.edgeSegIds) {
			routedViaSwitch.add(sid);
			edges.push({ from: node.key, to: key('segment', sid), kind: onActivePath ? 'active' : 'ok' });
		}
		for (const apId of rec.linkedApIds) {
			if (!apLinkedViaSwitch.has(apId))
				apLinkedViaSwitch.set(apId, rec);
		}
	}

	// Tier 3: LAN segments + WireGuard tunnels.
	for (const s of regularSegments) {
		const members = bySegment.get(s.id) || new Set();
		const tone = s.oper_up === false ? 'warn' : (s.oper_up === true ? 'ok' : 'neutral');
		const node = add(3, 'segment', s.id, s, s.cidr, [
			join([s.interface, s.device, s.vlan_id != null ? 'VLAN ' + s.vlan_id : null]),
			join([status(s.oper_up), _('%d devices').format(members.size)])
		], members, s.oper_up, tone);
		if (!routedViaSwitch.has(s.id)) {
			for (const r of routerNodes)
				edges.push({ from: r.key, to: node.key, kind: r.isPrimary ? 'active' : 'dashed' });
		}
	}

	for (const wg of snap.wireguard || []) {
		const activePeers = (wg.peers || []).filter(p => p.active).length;
		const wgTone = wg.runtime_available === true && activePeers > 0 ? 'ok' : 'neutral';
		const node = add(3, 'wireguard', wg.interface, wg, 'WireGuard · ' + wg.interface, [
			wg.runtime_available === true
				? _('%d/%d active').format(activePeers, wg.peers.length)
				: _('Peers %d').format(wg.peers.length),
			wg.runtime_available === false ? _('Configuration only') : null
		], null, null, wgTone);
		for (const r of routerNodes)
			edges.push({ from: r.key, to: node.key, kind: r.isPrimary ? 'active' : 'dashed' });
	}

	// Tier 4: Access points (every AP individually) + LLDP neighbors.
	for (const ap of snap.access_points || []) {
		const members = byAp.get(ap.id) || new Set();
		const bands = radios(ap, Array.from(members, m => devices.get(m)));
		const n = add(4, 'access_point', ap.id, ap, ap.name, [
			join([status(ap.online), _('%d Wi-Fi').format(members.size)]),
			join([ap.model, ap.ip]), ...bands
		], members, ap.online, ap.online === false ? 'warn' : 'ok');
		n.bands = bands;
		const candidates = byIp.get(ap.ip);
		const owner = candidates && candidates.size === 1 ? devices.get(candidates.values().next().value) : null;
		n.webLinks = owner ? webLinksFor(ap.ip, owner.fingerprint) : [];
		const sameChassis = !!(owner && ap.mac && sameChassisMac(ap.mac, owner.mac));
		n.mismatch = !!(owner && ap.mac && !sameChassis);
		n.mgmtMac = (owner && ap.mac && sameChassis && ap.mac.toLowerCase() !== owner.mac.toLowerCase()) ? owner.mac : null;
		let linked = false;
		if (ap.source === 'hostapd') {
			if (primaryRouter) {
				edges.push({ from: primaryRouter.key, to: n.key, kind: 'active' });
				linked = true;
			}
		} else if (owner) {
			const management = owner.addresses.find(a => a.ip === ap.ip && lan.has(a.segment_id));
			if (management) {
				edges.push({ from: key('segment', management.segment_id), to: n.key, kind: (!ap.mac || n.mismatch) ? 'inferred' : 'ok' });
				linked = true;
			}
		}
		if (!linked && apLinkedViaSwitch.has(ap.id)) {
			const swRec = apLinkedViaSwitch.get(ap.id);
			edges.push({ from: swRec.node.key, to: n.key, kind: swRec.onActivePath ? 'active' : 'ok' });
			linked = true;
		}
		if (!linked) {
			n.unlinked = true;
			n.lines.push(_('Connection unknown'));
			if (primaryRouter)
				edges.push({ from: primaryRouter.key, to: n.key, kind: 'inferred' });
		}
		if (n.mismatch) n.lines.push(_('Management MAC differs'));
	}

	for (const n of snap.lldp_neighbors || []) {
		const id = [n.local_interface, n.chassis_id, n.port_id];
		const members = devices.has(n.chassis_mac) ? new Set([n.chassis_mac]) : null;
		const node = add(4, 'lldp', id, n, n.sys_name || n.chassis_id,
			['LLDP · ' + n.local_interface + ' → ' + n.port_id, n.port_desc], members, true, 'neutral');
		if (n.mgmt_ip && byIp.has(n.mgmt_ip)) {
			for (const m of byIp.get(n.mgmt_ip)) {
				const ld = allDevices.get(m);
				if (ld && ld.fingerprint) {
					node.webLinks = webLinksFor(n.mgmt_ip, ld.fingerprint);
					break;
				}
			}
		}
		const ports = segments.filter(s => s.device === n.local_interface || (s.bridge_ports || []).includes(n.local_interface));
		if (ports.length === 1)
			edges.push({ from: key('segment', ports[0].id), to: node.key, kind: 'ok' });
		else if (primaryRouter)
			edges.push({ from: primaryRouter.key, to: node.key, kind: 'ok' });
	}

	const internetKey = key('internet', 'flow');
	if (uplinkNodes.length) {
		for (const u of uplinkNodes)
			u.onFlowPath = routerNodes.length ? !!u.activeOnMaster : !!u.activeLocal;
		if (primaryRouter) primaryRouter.onFlowPath = true;
		for (const n of columns[3])
			n.onFlowPath = (n.type === 'segment' && n.up !== false) || (n.type === 'wireguard' && n.tone === 'ok');
		for (const n of columns[4])
			n.onFlowPath = (n.type === 'access_point' || n.type === 'lldp') && n.up !== false;

		const activeUplinks = uplinkNodes.filter(u => u.onFlowPath);
		const activeSwitches = columns[2].filter(n => n.onFlowPath);
		const activeSegments = columns[3].filter(n => n.type === 'segment' && n.onFlowPath);
		const onlineAps = columns[4].filter(n => n.type === 'access_point' && n.onFlowPath);
		nodes.set(internetKey, {
			type: 'internet',
			id: 'flow',
			key: internetKey,
			title: _('Internet'),
			lines: [],
			members: null,
			up: activeUplinks.length > 0,
			tone: 'neutral',
			onFlowPath: true,
			raw: {
				active_router: primaryRouter ? primaryRouter.title : null,
				active_uplinks: activeUplinks.map(u => u.title),
				switches: activeSwitches.length,
				lan_segments: activeSegments.length,
				access_points: onlineAps.length
			}
		});
	}

	return { nodes, columns, edges, routerNodes, uplinkNodes, haSyncNodes, haHealth, internetKey, devices, allDevices, routerPortByMac, groupsById, groupByMac, bySegment, byAp, problems, unmapped, uplinkOnly };
}

function mark(root, selected, hover) {
	const internetKey = key('internet', 'flow');
	const flowMode = selected === internetKey;
	root.classList.toggle('nt-flow-active', flowMode);
	const focusKey = hover || selected;
	root.querySelectorAll('[data-nt-key]').forEach(el => {
		const active = el.dataset.ntKey === selected;
		el.setAttribute('aria-pressed', String(active));
		el.classList.toggle('nt-related', el.dataset.ntKey === hover);
		const onFlow = el.dataset.ntFlow === '1';
		el.classList.toggle('nt-flow-node', flowMode && onFlow);
		el.classList.toggle('nt-node-dim', flowMode && !onFlow);
	});
	// Keep every edge's semantic color (blue = active route, green = online, dashed = standby);
	// only emphasize opacity/stroke weight for connected paths and dim unrelated ones.
	root.querySelectorAll('.nt-link').forEach(path => {
		if (flowMode) {
			const hit = path.dataset.flow === '1';
			path.classList.toggle('nt-related', hit);
			path.classList.toggle('nt-dim', !hit);
			return;
		}
		const ends = [path.dataset.from, path.dataset.to, path.dataset.via].filter(Boolean);
		const hit = (selected && ends.includes(selected)) || (hover && ends.includes(hover));
		path.classList.toggle('nt-related', !!hit);
		path.classList.toggle('nt-dim', !!(focusKey && !hit));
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

function vBezier(x1, y1, x2, y2) {
	const dy = Math.max(22, Math.abs(y2 - y1) * 0.52);
	return 'M ' + x1 + ' ' + y1 + ' C ' + x1 + ' ' + (y1 + dy) + ', ' + x2 + ' ' + (y2 - dy) + ', ' + x2 + ' ' + y2;
}

function chunk(items, maxPerRow) {
	const rows = [];
	for (let i = 0; i < items.length; i += maxPerRow)
		rows.push(items.slice(i, i + maxPerRow));
	return rows;
}

function applyZoom(root, zoom, width) {
	const el = root && root.querySelector('.ntopo-svg');
	if (!el) return { fitScale: 1, scale: 1, zoomed: false };
	const svgW = Number(el.dataset.svgW) || 760;
	const svgH = Number(el.dataset.svgH) || 200;
	const boxW = Math.max(1, width || root.clientWidth || svgW);
	const fitScale = Math.min(1, boxW / svgW);
	if (!zoom || zoom === 'fit' || Number(zoom) <= fitScale * 1.02) {
		el.style.width = '100%';
		el.style.height = 'auto';
		root.classList.remove('nt-zoomed');
		return { fitScale, scale: fitScale, zoomed: false };
	}
	const scale = Math.max(fitScale, Math.min(2.5, Number(zoom)));
	el.style.width = Math.round(svgW * scale) + 'px';
	el.style.height = Math.round(svgH * scale) + 'px';
	root.classList.add('nt-zoomed');
	return { fitScale, scale, zoomed: true };
}

function render(root, model, selected, select, width, opts) {
	const options = opts || {};
	const labels = [_('WAN uplinks'), _('Router / HA'), _('Switches'), _('LAN & VPN'), _('AP and LLDP')];
	const scrollLeft = root.scrollLeft;
	const scrollTop = root.scrollTop;
	const old = root.contains(document.activeElement) && document.activeElement.dataset.ntKey;
	const cardsMode = options.viewMode === 'cards';
	const compact = width < 750;
	const diagram = cardsMode ? E('div', { 'class': 'nt-branches' }) :
		svg('svg', {
			'class': compact ? 'ntopo-svg ntopo-svg-compact' : 'ntopo-svg',
			role: 'group',
			'aria-label': _('Network topology')
		});
	let restore;

	if (cardsMode) {
		if (model.uplinkNodes.length && model.internetKey) {
			const inet = model.nodes.get(model.internetKey);
			const inetEl = E('div', { role: 'button', tabindex: 0, 'class': 'nt-node nt-tone-hot nt-branches-inet' });
			inetEl.setAttribute('data-nt-key', model.internetKey);
			inetEl.setAttribute('data-type', 'internet');
			inetEl.setAttribute('data-nt-flow', '1');
			inetEl.setAttribute('aria-label', _('Internet') + ' — ' + _('Active traffic flow'));
			inetEl.setAttribute('aria-controls', 'nt-details nt-results');
			const activeCount = inet && inet.raw && inet.raw.active_uplinks ? inet.raw.active_uplinks.length : 0;
			const inetTitle = E('strong');
			inetTitle.textContent = _('Internet');
			const inetSub = E('span');
			inetSub.textContent = activeCount > 0
				? _('Active traffic flow') + ' · ' + inet.raw.active_uplinks.join(', ')
				: _('Offline');
			inetEl.append(inetTitle, inetSub);
			inetEl.addEventListener('click', () => select(model.internetKey));
			inetEl.addEventListener('keydown', ev => {
				if (ev.key === 'Enter' || ev.key === ' ') {
					ev.preventDefault();
					if (!ev.repeat) select(model.internetKey);
				}
			});
			diagram.appendChild(inetEl);
			if (old === model.internetKey) restore = inetEl;
		}
		model.columns.forEach((column, i) => {
			const list = i === 1 && model.haSyncNodes.length ? [...column, ...model.haSyncNodes] : column;
			if (!list.length) return;
			const h = E('h4');
			h.textContent = labels[i] + ' · ' + list.length;
			diagram.appendChild(h);
			if (i === 1 && model.routerNodes.length >= 2) {
				const healthy = model.haHealth && model.haHealth.toUpperCase() === 'HEALTHY' &&
					model.routerNodes[1].raw.online !== false;
				const badge = E('div', { 'class': 'nt-branches-ha-pill' + (healthy ? ' ok' : '') });
				badge.textContent = model.haHealth ? 'HA VRRP · ' + model.haHealth : _('HA VRRP / sync');
				diagram.appendChild(badge);
			}
			for (const node of list) {
				const text = [node.title, ...node.lines];
				const el = E('div', { role: 'button', tabindex: 0, 'class': 'nt-node nt-tone-' + node.tone });
				el.setAttribute('data-nt-key', node.key);
				el.setAttribute('data-type', node.type);
				if (node.onFlowPath) el.setAttribute('data-nt-flow', '1');
				el.setAttribute('aria-label', text.join(', '));
				el.setAttribute('aria-controls', 'nt-details nt-results');
				if (node.up === false) el.classList.add('nt-offline');
				text.forEach((line, j) => {
					const p = E(j ? 'span' : 'strong');
					p.textContent = line;
					el.appendChild(p);
				});
				if (node.webLinks && node.webLinks.length) {
					const row = E('div', { 'class': 'nt-web-btn-row' });
					for (const wl of node.webLinks) {
						const a = E('a', {
							href: wl.url,
							target: '_blank',
							rel: 'noopener noreferrer',
							'class': 'nt-web-btn',
							'aria-label': _('Open web interface') + ' (' + wl.url + ')'
						});
						a.textContent = wl.label + ' ↗';
						a.addEventListener('click', ev => ev.stopPropagation());
						a.addEventListener('keydown', ev => ev.stopPropagation());
						row.appendChild(a);
					}
					el.appendChild(row);
				}
				el.addEventListener('click', () => select(node.key));
				el.addEventListener('keydown', ev => {
					if (ev.key === 'Enter' || ev.key === ' ') {
						ev.preventDefault();
						if (!ev.repeat) select(node.key);
					}
				});
				diagram.appendChild(el);
				if (old === node.key) restore = el;
			}
		});
		root.classList.remove('nt-zoomed');
		root.replaceChildren(diagram);
		root.scrollLeft = 0;
		root.scrollTop = scrollTop;
		root.selected = selected;
		mark(root, selected);
		if (restore) restore.focus({ preventScroll: true });
		return { fitScale: 1, scale: 1, zoomed: false };
	}

	// Responsive SVG: clean top-down vertical HA topology tree (scales smoothly on desktop and mobile)
	// Internet -> WAN Uplinks -> HA Router Pair (MASTER <-> BACKUP) -> Switches -> LAN & VPN -> AP & LLDP.
	const defs = svg('defs', {});
	for (const [id, cls] of [['nt-arrow-active', 'nt-arrow-active'], ['nt-arrow-ok', 'nt-arrow-ok']]) {
		const m = svg('marker', { id, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
		m.appendChild(svg('path', { d: 'M 0 1 L 10 5 L 0 9 z', 'class': cls }));
		defs.appendChild(m);
	}
	diagram.appendChild(defs);

	const links = svg('g', { 'aria-hidden': 'true', 'pointer-events': 'none' });
	const flowLayer = svg('g', { 'class': 'nt-flow-layer', 'aria-hidden': 'true', 'pointer-events': 'none' });
	const boxes = svg('g', {});
	diagram.appendChild(links);
	diagram.appendChild(flowLayer);
	diagram.appendChild(boxes);

	const svgW = compact ? 640 : Math.max(760, width);
	const padX = compact ? 12 : 18;
	const innerW = svgW - padX * 2;
	const ctx = document.createElement('canvas').getContext('2d');
	const tierGapY = compact ? 44 : 54;
	const rowGapY = compact ? 14 : 18;
	const cardGapX = compact ? 12 : 16;
	const hasSyncSeg = model.routerNodes.length >= 2 && model.haSyncNodes.length > 0;
	const routerGapX = compact
		? (hasSyncSeg ? 166 : 128)
		: (hasSyncSeg
			? (svgW >= 1000 ? 208 : 172)
			: (svgW >= 1000 ? 168 : 132));
	let y = 14;

	// Tier -1: Interactive Internet pill at top center (clicking animates active downstream HA traffic flow).
	let inetPos = null;
	if (model.uplinkNodes.length) {
		const inetW = compact ? 140 : 132, inetH = compact ? 40 : 38;
		const ix = Math.round((svgW - inetW) / 2);
		const inetG = svg('g', {
			tabindex: 0,
			role: 'button',
			'class': 'nt-inet nt-node',
			transform: 'translate(' + ix + ' ' + y + ')'
		});
		inetG.setAttribute('data-nt-key', model.internetKey);
		inetG.setAttribute('data-type', 'internet');
		inetG.setAttribute('data-nt-flow', '1');
		inetG.setAttribute('aria-label', _('Internet') + ' — ' + _('Active traffic flow'));
		inetG.setAttribute('aria-controls', 'nt-details nt-results');
		inetG.appendChild(svg('rect', { width: inetW, height: inetH, rx: inetH / 2 }));
		inetG.appendChild(svg('text', { x: inetW / 2, y: Math.round(inetH / 2 + 5), 'text-anchor': 'middle', 'class': 'nt-title' }, _('Internet')));
		inetG.addEventListener('click', () => select(model.internetKey));
		inetG.addEventListener('keydown', ev => {
			if (ev.key === 'Enter' || ev.key === ' ') {
				ev.preventDefault();
				if (!ev.repeat) select(model.internetKey);
			}
		});
		boxes.appendChild(inetG);
		if (old === model.internetKey) restore = inetG;
		inetPos = { xMid: ix + inetW / 2, yBot: y + inetH };
		y += inetH + (compact ? 36 : 42);
	}

	const maxCols = compact ? 2 : (svgW >= 1120 ? 4 : (svgW >= 880 ? 3 : 2));
	const titleFont = compact ? 'bold 14.5px sans-serif' : 'bold 13.5px sans-serif';
	const subFont = compact ? '12.5px sans-serif' : '12px sans-serif';
	const titleStep = compact ? 20 : 19;
	const subStep = compact ? 17 : 16;

	function measureCard(node, cardW) {
		const pad = cardW < 168 ? 9 : 12;
		const text = [node.title, ...node.lines];
		const wrapped = [];
		let dy = compact ? 22 : 21;
		text.forEach((line, j) => {
			ctx.font = j ? subFont : titleFont;
			for (const part of wrap(ctx, line, cardW - pad * 2)) {
				wrapped.push({ part, y: dy, title: j === 0 });
				dy += j ? subStep : titleStep;
			}
		});
		if (node.webLinks && node.webLinks.length)
			dy += compact ? 24 : 22;
		node._pad = pad;
		node._wrapped = wrapped;
		node._h = Math.max(52, dy);
		return node._h;
	}

	function placeNode(node, x, topY, cardW, cardH) {
		const el = svg('g', { tabindex: 0, role: 'button', transform: 'translate(' + x + ' ' + topY + ')' });
		el.setAttribute('class', 'nt-node nt-tone-' + node.tone + (node.up === false ? ' nt-offline' : ''));
		el.setAttribute('data-nt-key', node.key);
		el.setAttribute('data-type', node.type);
		if (node.onFlowPath) el.setAttribute('data-nt-flow', '1');
		el.setAttribute('aria-label', [node.title, ...node.lines].join(', '));
		el.setAttribute('aria-controls', 'nt-details nt-results');

		el.appendChild(svg('rect', { width: cardW, height: cardH, rx: node.type === 'router' ? 12 : 10 }));
		const tx = node._pad || 12;
		for (const item of node._wrapped)
			el.appendChild(svg('text', { x: tx, y: item.y, 'class': item.title ? 'nt-title' : 'nt-sub' }, item.part));

		if (node.webLinks && node.webLinks.length) {
			let lx = tx;
			const pillH = compact ? 20 : 18;
			const ly = cardH - (pillH + 7);
			for (const wl of node.webLinks) {
				const lbl = wl.label + ' ↗';
				ctx.font = compact ? 'bold 11px sans-serif' : 'bold 10.5px sans-serif';
				const bw = Math.ceil(ctx.measureText(lbl).width) + 14;
				if (lx + bw > cardW - tx + 2) break;
				const a = svg('a', {
					href: wl.url,
					target: '_blank',
					rel: 'noopener noreferrer',
					'class': 'nt-web-link',
					'aria-label': _('Open web interface') + ' (' + wl.url + ')'
				});
				a.appendChild(svg('rect', { x: lx, y: ly, width: bw, height: pillH, rx: pillH / 2 }));
				a.appendChild(svg('text', { x: lx + bw / 2, y: ly + (compact ? 14 : 12.5), 'text-anchor': 'middle' }, lbl));
				a.addEventListener('click', ev => ev.stopPropagation());
				a.addEventListener('keydown', ev => ev.stopPropagation());
				el.appendChild(a);
				lx += bw + 6;
			}
		}

		node.pos = {
			xLeft: x, xRight: x + cardW, xMid: x + cardW / 2,
			yTop: topY, yBot: topY + cardH, yMid: topY + cardH / 2
		};

		el.addEventListener('click', () => select(node.key));
		el.addEventListener('keydown', ev => {
			if (ev.key === 'Enter' || ev.key === ' ') {
				ev.preventDefault();
				if (!ev.repeat) select(node.key);
			}
		});
		for (const event of ['mouseenter', 'focus'])
			el.addEventListener(event, () => mark(root, root.selected, node.key));
		for (const event of ['mouseleave', 'blur'])
			el.addEventListener(event, () => mark(root, root.selected));
		boxes.appendChild(el);
		if (old === node.key) restore = el;
	}

	// Render each non-empty tier top-to-bottom.
	model.columns.forEach((items, tier) => {
		if (!items.length) return;
		const label = svg('text', { x: padX, y: y - 8, 'class': 'nt-lane' });
		label.textContent = labels[tier] + ' · ' + items.length;
		boxes.appendChild(label);

		const isRouterTier = tier === 1;
		const isSwitchTier = tier === 2;
		const isLanTier = tier === 3;
		const gapX = isRouterTier ? routerGapX : (isLanTier && items.length > maxCols ? 10 : cardGapX);
		const lanMinW = compact ? 148 : 132;
		const lanMaxCols = compact
			? 3
			: Math.max(maxCols, Math.min(8, Math.floor((innerW + gapX) / (lanMinW + gapX))));
		let rows;
		if (isRouterTier) {
			rows = [items];
		} else if (isSwitchTier) {
			const byDepth = new Map();
			for (const item of items) {
				const dp = item._depth || 0;
				if (!byDepth.has(dp)) byDepth.set(dp, []);
				byDepth.get(dp).push(item);
			}
			rows = [];
			for (const dp of Array.from(byDepth.keys()).sort((a, b) => a - b))
				rows.push(...chunk(byDepth.get(dp), maxCols));
		} else if (isLanTier) {
			rows = chunk(items, lanMaxCols);
		} else if (tier === 4 && compact && items.length === 3) {
			rows = [items];
		} else {
			rows = chunk(items, maxCols);
		}

		rows.forEach((row, rIdx) => {
			const count = row.length;
			const maxCardW = isRouterTier ? (compact ? 250 : 310) : (tier === 0 ? (compact ? 302 : 270) : (compact ? 302 : 280));
			const minCardW = isLanTier ? lanMinW : (compact ? 150 : 170);
			const cardW = Math.max(minCardW, Math.min(maxCardW, Math.floor((innerW - gapX * (count - 1)) / count)));
			const rowW = count * cardW + gapX * (count - 1);
			const startX = Math.round((svgW - rowW) / 2);
			let rowH = isRouterTier && hasSyncSeg ? 48 + model.haSyncNodes.length * 60 : 0;
			for (const node of row)
				rowH = Math.max(rowH, measureCard(node, cardW));
			row.forEach((node, cIdx) => {
				node._row = rIdx;
				placeNode(node, startX + cIdx * (cardW + gapX), y, cardW, rowH);
			});
			y += rowH + (rIdx < rows.length - 1 ? rowGapY : 0);
		});
		y += tierGapY;
	});

	// Internet -> WAN Uplinks curves (blue = active MASTER path, green = online, dashed = down/standby).
	if (inetPos) {
		for (const u of model.uplinkNodes) {
			const cls = u.activeOnMaster ? 'nt-link nt-edge-active'
				: (u.activeLocal ? 'nt-link nt-edge-ok' : 'nt-link nt-edge-dashed');
			const d = vBezier(inetPos.xMid, inetPos.yBot, u.pos.xMid, u.pos.yTop);
			const onFlow = !!u.onFlowPath;
			links.appendChild(svg('path', {
				d,
				'data-from': model.internetKey,
				'data-to': u.key,
				'data-flow': onFlow ? '1' : null,
				'class': cls,
				'marker-end': u.activeOnMaster ? 'url(#nt-arrow-active)' : null
			}));
			if (onFlow) {
				flowLayer.appendChild(svg('path', {
					d,
					'class': 'nt-flow-pulse' + (u.activeOnMaster ? '' : ' nt-flow-ok')
				}));
			}
		}
	}

	// Horizontal HA VRRP / sync connector between MASTER (left) and BACKUP (right),
	// with dedicated HA sync subnet(s) mounted cleanly above the HA VRRP pill.
	if (model.routerNodes.length >= 2) {
		const left = model.routerNodes[0], right = model.routerNodes[1];
		const x1 = left.pos.xRight, x2 = right.pos.xLeft;
		const mx = Math.round((x1 + x2) / 2);
		const healthy = model.haHealth && model.haHealth.toUpperCase() === 'HEALTHY' && right.raw.online !== false;
		const syncText = model.haHealth ? 'HA VRRP · ' + model.haHealth : _('HA VRRP / sync');
		ctx.font = 'bold 11.5px sans-serif';
		const tw = Math.min(Math.max(70, x2 - x1 - 16), Math.ceil(ctx.measureText(syncText).width) + 20);
		const pLeft = mx - tw / 2, pRight = mx + tw / 2;
		const lineCls = 'nt-link ' + (healthy ? 'nt-edge-ok' : 'nt-edge-sync');
		const viaKey = model.haSyncNodes.length === 1 ? model.haSyncNodes[0].key : null;

		let my = left.pos.yMid;
		if (hasSyncSeg) {
			const syncW = Math.max(compact ? 128 : 120, Math.min(compact ? 152 : 184, x2 - x1 - (compact ? 14 : 24)));
			const syncHeights = model.haSyncNodes.map(sn => Math.max(42, measureCard(sn, syncW) - 4));
			const stackH = syncHeights.reduce((a, b) => a + b, 0) + (syncHeights.length - 1) * 6;
			const blockH = stackH + 10 + 24;
			const topStart = left.pos.yTop + Math.max(6, Math.round((left.pos.yBot - left.pos.yTop - blockH) / 2));
			let sy = topStart;
			model.haSyncNodes.forEach((sn, idx) => {
				const sh = syncHeights[idx];
				placeNode(sn, Math.round(mx - syncW / 2), sy, syncW, sh);
				sy += sh + 6;
			});
			const lastBottom = sy - 6;
			my = lastBottom + 10 + 12;
			links.appendChild(svg('path', {
				d: 'M ' + mx + ' ' + lastBottom + ' L ' + mx + ' ' + (my - 12),
				'data-from': left.key, 'data-to': right.key, 'data-via': viaKey, 'class': lineCls
			}));
		}

		if (pLeft > x1 + 2) {
			links.appendChild(svg('path', {
				d: 'M ' + x1 + ' ' + my + ' L ' + pLeft + ' ' + my,
				'data-from': left.key, 'data-to': right.key, 'data-via': viaKey, 'class': lineCls
			}));
		}
		if (x2 > pRight + 2) {
			links.appendChild(svg('path', {
				d: 'M ' + pRight + ' ' + my + ' L ' + x2 + ' ' + my,
				'data-from': left.key, 'data-to': right.key, 'data-via': viaKey, 'class': lineCls
			}));
		}
		const pill = svg('g', { 'class': 'nt-sync-pill' + (healthy ? ' ok' : '') });
		pill.appendChild(svg('rect', { x: pLeft, y: my - 12, width: tw, height: 24, rx: 12 }));
		pill.appendChild(svg('text', { x: mx, y: my + 4, 'text-anchor': 'middle' }, syncText));
		boxes.appendChild(pill);
	}

	// Draw all tier-to-tier Bézier curves (active blue routes on top of standby/dashed routes).
	const sortedEdges = model.edges.slice().sort((a, b) => {
		const order = { dashed: 0, inferred: 1, 'standby-up': 2, ok: 3, active: 4 };
		return (order[a.kind] || 0) - (order[b.kind] || 0);
	});
	for (const e of sortedEdges) {
		const aNode = model.nodes.get(e.from), bNode = model.nodes.get(e.to);
		if (!aNode || !bNode || !aNode.pos || !bNode.pos) continue;
		const a = aNode.pos, b = bNode.pos;
		const clsMap = {
			active: 'nt-link nt-edge-active',
			ok: 'nt-link nt-edge-ok',
			'standby-up': 'nt-link nt-edge-standby-up',
			inferred: 'nt-link nt-edge-dashed nt-inferred',
			dashed: 'nt-link nt-edge-dashed'
		};
		const d = vBezier(a.xMid, a.yBot, b.xMid, b.yTop);
		const onFlow = !!(aNode.onFlowPath && bNode.onFlowPath && (e.kind === 'active' || e.kind === 'ok'));
		links.appendChild(svg('path', {
			d,
			'data-from': e.from,
			'data-to': e.to,
			'data-flow': onFlow ? '1' : null,
			'class': clsMap[e.kind] || 'nt-link nt-edge-dashed',
			'marker-end': e.kind === 'active' ? 'url(#nt-arrow-active)' : null
		}));
		if (onFlow) {
			flowLayer.appendChild(svg('path', {
				d,
				'class': 'nt-flow-pulse' + (e.kind === 'ok' ? ' nt-flow-ok' : '')
			}));
		}
	}

	const svgH = Math.max(160, y - tierGapY + 18);
	diagram.setAttribute('viewBox', '0 0 ' + svgW + ' ' + svgH);
	diagram.dataset.svgW = String(svgW);
	diagram.dataset.svgH = String(svgH);
	root.replaceChildren(diagram);
	const zoomInfo = applyZoom(root, options.zoom, width);
	root.scrollLeft = scrollLeft;
	root.scrollTop = scrollTop;
	root.selected = selected;
	mark(root, selected);
	if (restore) restore.focus({ preventScroll: true });
	return zoomInfo;
}

return baseclass.extend({ build, render, mark, applyZoom });
