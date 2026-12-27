// SPDX-License-Identifier: GPL-2.0-only
// Run with LUCI_RESOURCES pointing to luci-base/htdocs/luci-static/resources.
// No router, network requests, credentials or browser downloads.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const resources = process.env.LUCI_RESOURCES;
const app = fileURLToPath(new URL('../../openwrt/luci-app-network-topology/htdocs/luci-static/resources/', import.meta.url));
const read = file => fs.readFileSync(file, 'utf8');
const translations = Object.fromEntries(Array.from(
	read(path.resolve(app,'../../../po/ru/network-topology.po')).matchAll(/^msgid (".+")\nmsgstr (".+")/gm),
	m => [JSON.parse(m[1]), JSON.parse(m[2])]
));
const sources = {
	luci: read(path.join(resources, 'luci.js')).replace('window.LuCI = LuCI;', 'window.LuCI = LuCI; window.baseclass = Class; window.dom = DOM;'),
	form:read(path.join(resources, 'form.js')),
	ui:read(path.join(resources, 'ui.js')),
	settings:read(path.join(app,'view/network-topology/settings.js')),
	graph: read(path.join(app, 'network-topology/graph.js')),
	details: read(path.join(app, 'network-topology/details.js')),
	overview: read(path.join(app, 'view/network-topology/overview.js')),
	css: read(path.join(app, 'network-topology/topology.css')),
	notification: read(path.join(resources, 'ui.js')).match(/addNotification\(title, children, \.\.\.classes\) \{[\s\S]*?\n\s*return msg;\s*\},/)[0],
	modal: read(path.join(resources, 'ui.js')).match(/showModal\(title, children, \.\.\.classes\) \{[\s\S]*?\n\s*hideModal\(\) \{[\s\S]*?\n\s*\},/)[0]
};

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH, headless: true });
try {
	const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, locale:'ru-RU', timezoneId:'UTC', offline: true });
	page.setDefaultTimeout(8000);
	const errors = [];
	page.on('pageerror', e => { console.error(e); errors.push(e.message); });
	page.on('request', r => errors.push(r.url()));
	await page.evaluate(async src => {
		document.body.style.cssText = 'font: 15px sans-serif; margin: 18px';
		const css = document.createElement('style');
		css.textContent = src.css + ' #modal { display:none } body.modal-overlay-active #modal { display:block;position:fixed;inset:5%;background:white;overflow:auto }';
		document.head.appendChild(css);
		window._ = v => v;
		String.prototype.format = function (...args) { return this.replace(/%[ds]/g, () => args.shift()); };
		new Function(src.luci)();
		window.E = dom.create.bind(dom);
		window.L = { resource: () => 'data:text/css,', hasViewPermission: () => true };
		window.modalDiv = E('div', { id: 'modal', tabindex: -1 }, [E('div')]);
		document.body.appendChild(modalDiv);
		const writes = [];
		const html = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
		Object.defineProperty(Element.prototype, 'innerHTML', { ...html, set(value) {
			writes.push([this.tagName, value, new Error().stack.slice(0,480)]);
			html.set.call(this, value);
		}});
		window.writes = writes;
		const ui = new Function('return ({' + src.modal + src.notification + '})')();
		const module = code => new (new Function('baseclass', code)(baseclass))();
		const graph = module(src.graph), details = module(src.details);
		window.detailsMod = details;
		const counts = [2,1,10];
		const apMacs = [null, '00:00:5e:00:53:3e', '00:00:5f:00:00:01'];
		const aps = counts.map((client_count,i) => ({ id: 'ap-'+i, name:'Studio '+(i+1), source:'apcontroller',
			model:'Lab AP', online:true, client_count, channels_2g:'6', channels_5g:'36', ip:'192.0.2.'+(i+1), mac: apMacs[i] }));
		const segments = Array.from({length:15}, (_,i) => ({
			id:'s'+i, cidr:i ? '2001:db8:'+i+'::/64' : '192.0.2.0/24', device:i ? 'br-lab' : 'br-studio', interface:'lab'+i, oper_up:true
		}));
		segments.push({id:'sync0', cidr:'198.18.88.0/24', device:'eth5', interface:'sync', oper_up:true});
		const devices = Array.from({length:52}, (_,i) => {
			const ap = aps[i<2 ? 0 : i===2 ? 1 : 2];
			const mac = i === 1 ? '00:00:5e:00:53:40' : i === 2 ? '00:00:5e:00:53:50' : '02:00:00:00:00:'+i.toString(16).padStart(2,'0');
			return {
				mac, alias:'', kind:'', known:false,
				inferred_kind: i === 20 ? 'iot' : null,
				kind_source: i === 20 ? 'oui' : null,
				kind_confidence: i === 20 ? 'low' : null,
				vendor: i === 20 ? 'Espressif Inc.' : null,
				vendor_source: i === 20 ? 'oui_builtin' : null,
				fingerprint: i === 5 ? { http_ok: true, https_ok: true, updated_at: 1780300800 }
					: (i === 1 ? { https_ok: true, updated_at: 1780300800 } : null),
				hostname:i ? 'Lab '+i : '<img src=x onerror=alert(1)>',
				addresses:[{ip:'192.0.2.'+(i+1),segment_id:'s0'},...(i ? [] : [{ip:'2001:db8:1::1', segment_id:'s1'}])],
				wifi: i<13 ? {ap:ap.name, ap_id:ap.id, band:i%2 ? '2.4':'5', signal_dbm:-55} : null
			};
		});
		for (let i=0; i<3; i++)
			segments.push({id:'wan'+i, cidr:'2001:db8:ff'+i+'::/64', interface:'uplink', device:'wan-lab', is_wan:true});
		window.snap = { generated_at:1780300800, schema_version:1, version:3, unchanged:false, devices, segments, access_points:aps,
			uplinks:[
				{interface:'uplink',mwan3_status:'online',up:true,gateway_v4:'192.168.100.1',gateway_http_ok:true,gateway_https_ok:true,gateway_http_title:'ISP Modem',peer_up:true,peer_mwan3_status:'online',peer_device:'eth0'},
				{interface:'wan-master',device:'eth4',up:false,mwan3_status:'disabled',ha_mode:'master',ha_role:'BACKUP',peer_up:true,peer_mwan3_status:'online',peer_metric:10,peer_device:'pppoe-wan',peer_gateway_v4:'203.0.113.1',peer_cidrs:['203.0.113.2/32']}
			],
			nodes:[
				{id:'local',hostname:'Gateway',role:'master',is_local:true,online:true,ha_state:'HEALTHY',addresses:['192.0.2.1','198.18.88.1'],vips:['192.0.2.5'],
					ports:[{interface:'lan',device:'br-lan',mac:'02:00:00:00:00:aa',ips:['192.0.2.1'],is_wan:false},{interface:'sync',device:'eth5',mac:'02:00:00:00:00:ab',ips:['198.18.88.1'],is_wan:false}]},
				{id:'peer:198.18.88.2',hostname:'BackupNode',role:'backup',is_local:false,online:true,ha_state:'HEALTHY',addresses:['192.0.2.2','198.18.88.2'],vips:['192.0.2.5'],vrrp_instances:{lan:'BACKUP'},
					ports:[{interface:'lan',device:'br-lan',mac:'02:00:00:00:00:ba',ips:['192.0.2.2'],is_wan:false}]}
			],
			wireguard:[{interface:'wg-lab',runtime_available:false,peers:[{
				description:'Lab tunnel',allowed_ips:['198.51.100.0/24']
			}]}],
			lldp_neighbors:[{local_interface:'lab-port',chassis_id:'Lab switch',port_id:'ge1',port_desc:'Trunk'}],
			groups:[],
			findings: devices.map(d=>({kind:'new_device',mac:d.mac})) };
		window.calls = [];
		window.failFirst = true;
		window.batches = [];
		const rpc = { declare: ({method}) => async (...args) => {
			if (method==='refresh') throw new Error('<img src=x onerror=alert(1)>');
			if (method==='status') return { version:snap.version, scan_state:'idle', uptime_sec:15 };
			if (method==='ack') {
				batches.push(args[0].length);
				return {ok:true,acknowledged:args[0].length};
			}
			if (method==='set_alias') {
				if (window.failSave) throw new Error('Rejected');
				const d=devices.find(d=>d.mac===args[0]);
				d.alias=args[1]; d.kind=args[2];
				if (args[3] !== undefined) d.links = args[3];
				if (args[4] !== undefined) d.switch_ports = args[4] || undefined;
				if (args[5] !== undefined) d.switch_only_linked = !!args[5];
				snap.version++;
				return {ok:true,mac:d.mac};
			}
			if (method==='set_group') {
				const [id, name, kind, primary_mac, members, del] = args;
				const gid = id || ('g_' + name.toLowerCase().replace(/[^a-z0-9]+/g, '_'));
				snap.groups = snap.groups.filter(g => g.id !== gid);
				if (!del && members && members.length) {
					snap.groups.push({ id: gid, name, kind: kind || '', primary_mac: primary_mac || null, members });
				} else {
					for (const dev of devices) {
						if (dev.links) dev.links = dev.links.filter(l => !l.startsWith('group:' + gid));
					}
				}
				for (const dev of devices) {
					const found = snap.groups.find(g => g.members.includes(dev.mac));
					dev.group_id = found ? found.id : undefined;
				}
				snap.version++;
				return {ok:true, id:gid, deleted:!!del};
			}
			calls.push(args[0]);
			if (window.failFirst) { window.failFirst=false; throw new Error('Timeout'); }
			if (args[0]===snap.version) return {version:snap.version,unchanged:true};
			if (args[1] && window.restartOnce) {
				window.restartOnce = false;
				snap.version++;
				return {restart:true};
			}
			if (args[1]) return {version:snap.version,devices:devices.slice(25),segments:[],nodes:[],uplinks:[],access_points:[],findings:[],wireguard:[],lldp_neighbors:[],groups:[]};
			return {...structuredClone(snap),devices:structuredClone(devices.slice(0,25)),next_cursor:25};
		}};
		const poll = { add: fn => { window.tick = fn; fn(); }, remove(){} };
		const pageClass = new Function('view','rpc','poll','ui','graph','details',src.overview)(baseclass,rpc,poll,ui,graph,details);
		window.PageClass = pageClass;
		window.app = new pageClass();
		document.body.appendChild(app.render(await app.load()));
		await tick();
	}, sources);
	await page.waitForSelector('.ntopo-svg');
	assert.deepEqual(await page.evaluate(()=>calls.slice(0,2)),[0,0]);
	await page.evaluate(()=>app.triggerRefresh());
	assert.match(await page.locator('.alert-message').innerText(), /<img src=x/);
	await page.locator('.alert-message').evaluate(el=>el.remove());
	const rows = page.locator('.ntopo-dev');
	const aps = page.locator('[data-type=access_point]');
	for (const [type, field] of [['uplink', '2001:db8:ff2::/64'],['wireguard','198.51.100.0/24'],
		['lldp','Trunk'],['router','MASTER']]) {
		const node = page.locator('[data-type='+type+']').first();
		await node.click();
		const panel = await page.locator('#nt-details').textContent();
		assert.ok(panel.includes(field), type+' '+panel);
		if (type === 'router') assert.ok(panel.includes('HEALTHY'));
		await node.press('Escape');
	}
	await page.evaluate(() => {
		const info = app.model.nodes.values().next().value;
		const standalone = { ...info, raw: { ...info.raw, role: 'standalone', ha_state: null } };
		const el = document.createElement('div');
		el.appendChild(window.detailsMod.nodeInfo(standalone, () => ''));
		if (el.textContent.includes('HA sync')) throw new Error('standalone must not show HA sync');
		const unknownSync = { ...info, raw: { ...info.raw, role: 'master', ha_state: null, config_last_sync: null } };
		const el2 = document.createElement('div');
		el2.appendChild(window.detailsMod.nodeInfo(unknownSync, () => ''));
		if (!el2.textContent.includes('HA sync')) throw new Error('HA router without state must show HA sync');
	});
	assert.equal(await aps.count(),3);
	assert.equal(await page.locator('[data-type=segment]').count(),16);
	// Both HA routers render full synced metadata (hostname, IPs, VIPs, HA state); master-only WAN uplink shows peer MASTER live status.
	assert.ok((await page.locator('[data-type=router]').nth(1).textContent()).includes('BackupNode'));
	assert.ok((await page.locator('[data-type=router]').nth(1).textContent()).includes('192.0.2.2'));
	assert.equal(await page.locator('[data-type=uplink].nt-tone-ok').count(), 2);
	assert.ok((await page.locator('[data-type=uplink]').nth(1).textContent()).includes('MASTER: online'));
	// Clicking Internet activates animated downstream traffic flow through active nodes and toggles off on Escape.
	const inet = page.locator('[data-type=internet]');
	await inet.click();
	assert.equal(await page.locator('.nt-graph.nt-flow-active').count(), 1);
	assert.ok((await page.locator('.nt-flow-pulse').count()) >= 4);
	assert.ok((await page.locator('#nt-details').textContent()).includes('Active traffic flow'));
	await inet.press('Escape');
	assert.equal(await page.locator('.nt-graph.nt-flow-active').count(), 0);
	// Dedicated HA sync subnet sits above the HA VRRP pill between MASTER and BACKUP (removed from LAN & VPN tier).
	assert.equal(await page.locator('.nt-link[data-via=\'["segment","sync0"]\']').count(), 3);
	// Active LAN segments (including HA sync subnet) use ok tone; config-only WireGuard stays neutral.
	assert.equal(await page.locator('[data-type=segment].nt-tone-ok').count(), 16);
	assert.equal(await page.locator('[data-type=wireguard].nt-tone-neutral').count(), 1);
	// Same-chassis factory MAC block (+2) links cleanly as ok and exposes Management MAC in details.
	assert.equal(await page.locator('.nt-link.nt-edge-ok[data-to=\'["access_point","ap-1"]\']').count(), 1);
	assert.equal((await aps.nth(1).textContent()).includes('Management MAC differs'), false);
	await aps.nth(1).click();
	const ap1Panel = await page.locator('#nt-details').textContent();
	assert.ok(ap1Panel.includes('Management MAC') && ap1Panel.includes('00:00:5e:00:53:40'), ap1Panel);
	await aps.nth(1).press('Escape');
	// Unrelated OUI MAC still reports mismatch with inferred dashed link.
	assert.equal(await page.locator('.nt-link.nt-inferred[data-to=\'["access_point","ap-2"]\']').count(), 1);
	assert.equal((await aps.nth(2).textContent()).includes('Management MAC differs'), true);
	assert.equal(await rows.count(),53);
	assert.equal(await page.locator('.ntopo-finding-list li').count(),52);
	await page.evaluate(async () => { window.restartOnce = true; snap.version++; await tick(); });
	assert.equal(await page.evaluate(()=>app.snapshot.version === snap.version),true);
	assert.equal(await rows.count(),53);
	await aps.nth(2).click();
	assert.equal(await rows.count(),10);
	assert.equal(await aps.nth(2).getAttribute('aria-pressed'),'true');
	await aps.nth(2).press('Space');
	assert.equal(await rows.count(),53);
	await aps.nth(2).press('Enter');
	assert.equal(await rows.count(),10);
	await aps.nth(2).press('Escape');
	await page.locator('[data-type=segment]').nth(1).click();
	assert.equal(await rows.count(),1);
	assert.equal(await rows.locator('.ntopo-dev-ip').innerText(),'2001:db8:1::1');
	await page.locator('[data-type=segment]').nth(1).click();
	await page.locator('.ntopo-chip', { hasText: 'Wired' }).click();
	assert.equal(await rows.count(), 39);
	await page.locator('.ntopo-chip', { hasText: 'All' }).click();
	assert.equal(await rows.count(), 53);
	const search = page.locator('.ntopo-search');
	await search.fill('LaB 4');
	await page.evaluate(async()=>{snap.version++;await tick();});
	assert.equal(await search.inputValue(),'LaB 4');
	assert.equal(await search.evaluate(el=>el===document.activeElement),true);
	await search.fill('');
	await rows.first().getByText('Edit',{exact:true}).focus();
	await page.evaluate(async () => { snap.devices[0].vendor='Lab'; snap.version++; await tick(); });
	assert.equal(await rows.first().getByText('Edit',{exact:true}).evaluate(el=>el===document.activeElement),true);
	await rows.first().getByText('Edit',{exact:true}).click();
	await page.locator('#nt-name').fill('Printer');
	await page.evaluate(async()=>{snap.version++;await tick();window.failSave=true;});
	await page.locator('.modal').getByText('Save',{exact:true}).click();
	assert.equal(await page.locator('#nt-name').inputValue(),'Printer');
	await page.evaluate(()=>{window.failSave=false;});
	await page.locator('.modal').getByText('Save',{exact:true}).click();
	await page.waitForFunction(()=>document.querySelectorAll('.ntopo-dev-name')[0].textContent==='Printer');
	assert.equal(await rows.getByText('Printer',{exact:true}).count(),2);
	// Physical host grouping: create compact collapsed host card containing a router port (192.0.2.1) + 2 LAN devices.
	await page.getByRole('button', { name: 'Physical hosts' }).click();
	await page.locator('.modal').getByText('Add physical host', { exact: true }).click();
	await page.locator('#nt-grp-name').fill('Proxmox-01');
	// Router port 192.0.2.1 (02:00:00:00:00:aa) must appear in the Physical hosts picker!
	assert.equal(await page.locator('.modal .nt-link-list input[value="02:00:00:00:00:aa"]').count(), 1);
	await page.locator('.modal .nt-link-list input[value="02:00:00:00:00:aa"]').check();
	await page.locator('.modal .nt-link-list input[value="02:00:00:00:00:06"]').check();
	await page.locator('.modal .nt-link-list input[value="02:00:00:00:00:07"]').check();
	await page.locator('#nt-grp-primary').selectOption('02:00:00:00:00:06');
	await page.locator('.modal').getByText('Save', { exact: true }).click();
	await page.waitForSelector('.ntopo-host-card[data-group-id="g_proxmox_01"]');
	// Host card is compact/collapsed by default and expands on click or search.
	const hostCard = page.locator('.ntopo-host-card[data-group-id="g_proxmox_01"]');
	assert.equal(await hostCard.evaluate(el => el.open), false);
	await hostCard.locator('summary').click();
	assert.equal(await hostCard.evaluate(el => el.open), true);
	assert.equal(await hostCard.locator('.ntopo-host-child').count(), 2);
	await hostCard.locator('summary').click();
	assert.equal(await hostCard.evaluate(el => el.open), false);
	// In "By physical host" mode, expanding Proxmox-01 shows ALL 3 members including the router port 192.0.2.1!
	await page.locator('select[aria-label="Group by"]').selectOption('host');
	const hostCardInHostView = page.locator('.ntopo-host-card[data-group-id="g_proxmox_01"]');
	await hostCardInHostView.locator('summary').click();
	assert.equal(await hostCardInHostView.locator('.ntopo-host-child').count(), 3);
	assert.ok((await hostCardInHostView.textContent()).includes('192.0.2.1'));
	await page.locator('select[aria-label="Group by"]').selectOption('segment');
	// Switch per-port wiring (multiple items sharing Port 2, including a physical host), NO auto-full-ports rule, and Show only connected devices toggle:
	const swRow = page.locator('.ntopo-dev[data-mac="02:00:00:00:00:05"]');
	await swRow.getByText('Edit', { exact: true }).click();
	assert.equal(await page.locator('.nt-switch-cfg').isVisible(), false);
	await page.locator('#nt-kind').selectOption('switch');
	assert.equal(await page.locator('.nt-switch-cfg').isVisible(), true);
	await page.locator('.nt-port-btn[data-ports="8"]').click();
	assert.equal(await page.locator('#nt-sw-ports').inputValue(), '8');
	await page.locator('#nt-sw-ports').fill('5');
	// Assign Router -> P1, Physical host Proxmox-01 -> BOTH P2 AND P4 (multi-port physical host!), dev 04 -> P2 (shared port!), AP-1 -> P3.
	const pickTarget = async (val, port) => {
		const cb = page.locator(`.nt-link-list input[value="${val}"]`);
		if (!(await cb.isChecked())) await cb.check();
		await cb.locator('xpath=ancestor::div[contains(@class,"nt-link-row")]//select').selectOption(String(port));
	};
	await pickTarget('router:Gateway', 1);
	await pickTarget('group:g_proxmox_01', 2);
	await pickTarget('group:g_proxmox_01', 4);
	// Any regular device can also be assigned to multiple switch ports (e.g. P2 and P4).
	await pickTarget('dev:02:00:00:00:00:04', 2);
	await pickTarget('dev:02:00:00:00:00:04', 4);
	await pickTarget('ap:ap-1', 3);
	// Also link dev 08 WITHOUT assigning a port to verify Unassigned port visibility vs hiding when Show only connected devices in diagram view is enabled.
	await page.locator('.nt-link-list input[value="dev:02:00:00:00:00:08"]').check();
	// Verify checkbox label text.
	assert.ok((await page.locator('.nt-sw-sealed').textContent()).includes('Show only connected devices in diagram view'));
	// Verify both P2 and P4 chips appeared on BOTH Proxmox-01 and regular device 04 in the switch modal.
	const hostRow = page.locator('.nt-link-list input[value="group:g_proxmox_01"]').locator('xpath=ancestor::div[contains(@class,"nt-link-row")]');
	assert.equal(await hostRow.locator('.nt-port-chip-btn[data-port="2"]').count(), 1);
	assert.equal(await hostRow.locator('.nt-port-chip-btn[data-port="4"]').count(), 1);
	const dev04Row = page.locator('.nt-link-list input[value="dev:02:00:00:00:00:04"]').locator('xpath=ancestor::div[contains(@class,"nt-link-row")]');
	assert.equal(await dev04Row.locator('.nt-port-chip-btn[data-port="2"]').count(), 1);
	assert.equal(await dev04Row.locator('.nt-port-chip-btn[data-port="4"]').count(), 1);
	// Leave "Show only connected devices in diagram view" UNCHECKED -> must still show ALL subnet devices, Unassigned port & Free ports, with "Ports: 2, 4" badge on Proxmox-01 AND dev 04!
	await page.locator('.modal').getByText('Save', { exact: true }).click();
	await page.waitForSelector('[data-type=switch]');
	assert.equal(await page.locator('.nt-link[data-from=\'["switch","02:00:00:00:00:05"]\'][data-to=\'["segment","s0"]\']').count(), 1);
	assert.equal(await page.locator('.nt-link[data-from=\'["router","local"]\'][data-to=\'["segment","s0"]\']').count(), 0);
	// Verify Web UI links render directly on SVG AP card (Studio 2 -> https://192.0.2.2/), local RFC 1918 WAN gateway uplink card (192.168.100.1), and on device tiles below (dev 05 -> https & http 192.0.2.6); public WAN gateway 203.0.113.1 must never get links.
	assert.equal(await page.locator('[data-type=uplink] a.nt-web-link[href="https://192.168.100.1/"]').count(), 1);
	assert.equal(await page.locator('[data-type=uplink] a.nt-web-link[href="http://192.168.100.1/"]').count(), 1);
	assert.equal(await page.locator('[data-type=uplink] a.nt-web-link[href*="203.0.113.1"]').count(), 0);
	assert.equal(await page.locator('[data-type=access_point] a.nt-web-link[href="https://192.0.2.2/"]').count(), 1);
	assert.equal(await page.locator('.ntopo-dev[data-mac="02:00:00:00:00:05"] a.ntopo-web-btn[href="https://192.0.2.6/"][rel="noopener noreferrer"][target="_blank"]').count(), 1);
	assert.equal(await page.locator('.ntopo-dev[data-mac="02:00:00:00:00:05"] a.ntopo-web-btn[href="http://192.0.2.6/"][rel="noopener noreferrer"][target="_blank"]').count(), 1);
	// Verify green SVG cards have opaque fill so flow lines stay strictly behind cards.
	const okFill = await page.locator('.nt-node.nt-tone-ok rect').first().evaluate(el => getComputedStyle(el).fill);
	assert.ok(!okFill.startsWith('rgba(') || okFill.endsWith(', 1)'), 'expected opaque fill, got ' + okFill);
	await page.locator('[data-type=switch]').click();
	// Verify Web UI links render directly on the Switch SVG card and in #nt-details.
	assert.equal(await page.locator('[data-type=switch] a.nt-web-link[href="https://192.0.2.6/"]').count(), 1);
	assert.equal(await page.locator('[data-type=switch] a.nt-web-link[href="http://192.0.2.6/"]').count(), 1);
	assert.equal(await page.locator('#nt-details a.nt-web-btn[href="https://192.0.2.6/"]').count(), 1);
	assert.equal(await page.locator('#nt-details a.nt-web-btn[href="http://192.0.2.6/"]').count(), 1);
	assert.ok((await page.locator('#nt-details').textContent()).includes('All subnet devices'));
	assert.ok((await page.locator('#nt-details .nt-port-table').textContent()).includes('Port 2'));
	assert.ok((await page.locator('#nt-details .nt-port-table').textContent()).includes('Port 4'));
	assert.ok((await page.locator('#nt-details .nt-port-table').textContent()).includes('Unassigned port'));
	assert.ok((await page.locator('#nt-details .nt-port-table').textContent()).includes('Free ports'));
	assert.ok((await page.locator('#nt-details .nt-port-table').textContent()).includes('Proxmox-01'));
	assert.ok((await page.locator('.ntopo-host-card[data-group-id="g_proxmox_01"]').textContent()).includes('Ports: 2, 4'));
	assert.ok((await page.locator('.ntopo-dev[data-mac="02:00:00:00:00:04"]').textContent()).includes('Ports: 2, 4'));
	assert.equal(await page.locator('.ntopo-tools strong').textContent(), '52 devices');
	await page.locator('[data-type=switch]').press('Escape');
	// Now check "Show only connected devices in diagram view" -> clicking switch shows ONLY port-assigned items (Port 1..4), hiding Unassigned port & Free ports and not leaking unassigned dev 08!
	await swRow.getByText('Edit', { exact: true }).click();
	await page.locator('#nt-sw-only-linked').check();
	await page.locator('.modal').getByText('Save', { exact: true }).click();
	await page.waitForFunction(() => document.querySelector('[data-type=switch]').textContent.includes('Connected only'));
	await page.locator('[data-type=switch]').click();
	assert.ok((await page.locator('#nt-details').textContent()).includes('Connected devices only'));
	assert.equal((await page.locator('#nt-details .nt-port-table').textContent()).includes('Unassigned port'), false);
	assert.equal((await page.locator('#nt-details .nt-port-table').textContent()).includes('Free ports'), false);
	assert.equal(await page.locator('#nt-results .ntopo-seg-title', { hasText: 'Port 1' }).count(), 1);
	assert.equal(await page.locator('#nt-results .ntopo-seg-title', { hasText: 'Port 2' }).count(), 1);
	assert.equal(await page.locator('#nt-results .ntopo-seg-title', { hasText: 'Port 3' }).count(), 1);
	assert.equal(await page.locator('#nt-results .ntopo-seg-title', { hasText: 'Port 4' }).count(), 1);
	assert.equal(await page.locator('#nt-results .ntopo-seg-title', { hasText: 'Unassigned port' }).count(), 0);
	assert.equal(await page.locator('#nt-results .ntopo-dev[data-mac="02:00:00:00:00:08"]').count(), 0);
	assert.equal(await page.locator('#nt-results .ntopo-dev[data-mac="02:00:00:00:00:04"]').count(), 2);
	assert.equal(await page.locator('#nt-results .ntopo-port-node').count(), 1);
	assert.equal(await page.locator('#nt-results .ntopo-host-card[data-group-id="g_proxmox_01"]').count(), 2);
	// Clicking Internet flows through the wired switch too.
	await inet.click();
	assert.equal(await page.locator('[data-type=switch].nt-flow-node').count(), 1);
	assert.ok((await page.locator('#nt-details').textContent()).includes('Switches'));
	await inet.press('Escape');
	// Clean up switch and physical host so subsequent baseline assertions see untouched device rows.
	await swRow.getByText('Edit', { exact: true }).click();
	await page.locator('#nt-kind').selectOption('');
	await page.locator('.modal').getByText('Save', { exact: true }).click();
	await page.waitForFunction(() => !document.querySelector('[data-type=switch]'));
	await page.getByRole('button', { name: /Physical hosts/ }).click();
	await page.locator('.modal .nt-group-row').getByText('Delete', { exact: true }).click();
	await page.locator('.modal').getByText('Close', { exact: true }).click();
	await page.waitForFunction(() => !document.querySelector('.ntopo-host-card'));
	await page.evaluate(()=>app.ackDevices(Array.from({length:500},(_,i)=>String(i))));
	assert.deepEqual(await page.evaluate(()=>batches),[256,244]);
	for (const width of [360,390,400,768,1280]) {
		await page.setViewportSize({width,height:820});
		await page.waitForFunction(() => app.width === app.diagram.clientWidth && !!app.diagram.querySelector('svg.ntopo-svg'));
		assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
		const fitCheck = await page.evaluate(() => {
			const svgEl = app.diagram.querySelector('svg.ntopo-svg');
			return svgEl.getBoundingClientRect().width <= app.diagram.getBoundingClientRect().width + 1;
		});
		assert.equal(fitCheck, true, 'SVG must fit container width at ' + width);
		assert.equal(await aps.count(),3);
		await aps.nth(2).click();
		assert.equal(await rows.count(),10);
		await page.evaluate(async () => {
			const scroll = app.diagram.scrollTop;
			snap.version++;
			await tick();
			if (app.diagram.scrollTop !== scroll) throw new Error('map scroll changed');
		});
		assert.equal(await aps.nth(2).getAttribute('aria-pressed'),'true');
		await aps.nth(2).click();
	}
	// Mobile zoom (+ / Fit) and Diagram / Cards toggle keep zero horizontal page overflow.
	await page.setViewportSize({ width: 390, height: 820 });
	await page.waitForFunction(() => app.width === app.diagram.clientWidth && !!app.diagram.querySelector('svg.ntopo-svg.ntopo-svg-compact'));
	await page.getByRole('button', { name: 'Zoom in' }).click();
	assert.equal(await page.evaluate(() => app.diagram.classList.contains('nt-zoomed')), true);
	assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
	await page.getByRole('button', { name: 'Reset zoom' }).click();
	assert.equal(await page.evaluate(() => app.diagram.classList.contains('nt-zoomed')), false);
	await page.getByRole('button', { name: 'Cards', exact: true }).click();
	await page.waitForSelector('.nt-branches');
	assert.equal(await page.locator('.nt-branches .nt-branches-inet').count(), 1);
	assert.equal(await page.locator('.nt-branches .nt-branches-ha-pill.ok').count(), 1);
	assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
	await page.getByRole('button', { name: 'Diagram', exact: true }).click();
	await page.waitForSelector('svg.ntopo-svg.ntopo-svg-compact');
	await page.setViewportSize({ width: 1280, height: 900 });
	await page.waitForFunction(() => app.width === app.diagram.clientWidth && !!app.diagram.querySelector('svg.ntopo-svg:not(.ntopo-svg-compact)'));
	assert.equal(await page.locator('img').count(),0);
	await page.evaluate(async src => {
		const uci = {
			loadPackage:async()=>{}, load:async()=>{}, get:(config,sid,opt) => {
				if (!opt) return { '.type':'global', '.name':'main' };
				if (opt==='exclude') return ['<img src=x onerror=alert(1)>'];
				return null;
			}
		};
		const rpc = { declare:()=>async()=>true };
		Object.setPrototypeOf(L, LuCI.prototype);
		window.findParent=(node,sel)=>node.closest(sel);
		const UI = new Function('rpc','uci','validation','session','request','fs','poll',src.ui)(rpc,uci,{}, {}, {}, {}, {});
		const ui = new UI();
		UI.prototype.addValidator=()=>{};
		const form = new (new Function('ui','uci','rpc',src.form)(ui,uci,rpc))();
		const Settings = new Function('form','view',src.settings)(form,baseclass);
		const settings = new Settings();
		document.body.appendChild(await settings.render());
	}, sources);
	assert.equal(await page.locator('.cbi-map .cbi-value').count(),16);
	assert.equal(await page.locator('.cbi-map [data-name="ha_state_sync"]').isVisible(),true);
	assert.equal(await page.locator('.cbi-map [data-name="ha_state_sync_interval"]').isVisible(),true);
	await page.locator('.cbi-map').getByText('Optional passive sources',{exact:true}).click();
	assert.equal(await page.locator('.cbi-map [data-name="source_oui"]').isVisible(),true);
	assert.equal(await page.locator('img').count(),0);
	// Static DHCP / Kea mismatch findings render explicit expected text and full detail tooltip.
	await page.evaluate(async () => {
		snap.findings.push({
			kind: 'static_mismatch_mac',
			mac: '02:00:00:00:00:05',
			expected_mac: '02:00:00:00:00:ee',
			ip: '192.0.2.6',
			hostname: 'Lab 5',
			detail: "Kea reservation 'Lab 5' expects 02:00:00:00:00:ee on 192.0.2.6, but 02:00:00:00:00:05 answered"
		});
		snap.version++;
		await tick();
	});
	const mismatchItem = page.locator('.ntopo-finding-list li[title*="Kea reservation"]');
	assert.equal(await mismatchItem.count(), 1);
	assert.ok((await mismatchItem.textContent()).includes('expected in static DHCP: 02:00:00:00:00:ee'));
	// Render the translated view with read-only permissions. Exercise both colour schemes.
	await page.evaluate(async ru => {
		app.rootEl.remove();
		await tick();
		window._ = key => Object.hasOwn(ru, key) ? ru[key] : key;
		L.hasViewPermission = () => false;
		document.querySelector('.cbi-map').remove();
		app = new PageClass();
		document.body.appendChild(app.render(await app.load()));
	}, translations);
	for (const width of [1280,360]) {
		await page.setViewportSize({width,height:890});
		await page.emulateMedia({ colorScheme:width===360?'dark':'light' });
		await page.evaluate(()=>{ document.body.style.background = innerWidth===360 ? '#161b26' : '#f4f6fa'; });
		await page.waitForFunction(() => app.width === app.diagram.clientWidth && !!app.diagram.querySelector('svg.ntopo-svg'));
		assert.equal(await page.locator('#ntopo-refresh-btn').count(),0);
		assert.equal(await page.locator('.ntopo-dev .cbi-button-positive').count(),0);
		assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),true);
		await aps.nth(2).click();
		assert.equal(await rows.count(),10);
		assert.equal(await page.getByText('Точки доступа', {exact:true}).count(),1);
		await page.evaluate(()=> {
			app.diagram.scrollTop = 0;
			window.scrollTo(0, 0);
			document.activeElement.blur();
		});
		if (process.env.NTOPO_SCREENSHOTS) {
			await page.screenshot({path:path.join(process.env.NTOPO_SCREENSHOTS,'overview-'+width+'.png'), fullPage: width === 360});
			if (width === 360) {
				await page.getByRole('button', { name: 'Карточки', exact: true }).click();
				await page.waitForSelector('.nt-branches');
				await page.screenshot({path:path.join(process.env.NTOPO_SCREENSHOTS,'overview-360-cards.png')});
				await page.getByRole('button', { name: 'Диаграмма', exact: true }).click();
				await page.waitForSelector('svg.ntopo-svg');
				await page.getByRole('button', { name: 'Увеличить' }).click();
				await page.screenshot({path:path.join(process.env.NTOPO_SCREENSHOTS,'overview-360-zoomed.png')});
				await page.getByRole('button', { name: 'Сбросить масштаб' }).click();
			}
		}
		await aps.nth(2).click();
	}
	assert.deepEqual(await page.evaluate(()=>writes),[]);
	assert.deepEqual(errors,[]);
	console.log('PASS offline LuCI topology, paging, AP selection, multi-IP, poll, editing, batch ACK, XSS and viewport checks');
} finally {
	await browser.close();
}
