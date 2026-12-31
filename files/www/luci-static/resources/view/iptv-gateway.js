'use strict';
'require view';
'require ui';

/* iptv-gateway LuCI page: status + settings, talking to the iptv-gateway
 * admin API on port 7090 (same host as LuCI). The full web admin
 * (channel table, multicast probing, logs) is one click away. */

var API = location.protocol + '//' + location.hostname + ':7090';

function apiGet(path) {
	return fetch(API + path).then(function(r) {
		if (!r.ok) throw new Error('HTTP ' + r.status);
		return r.json();
	});
}

function apiPost(path, body) {
	return fetch(API + path, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(body || {})
	}).then(function(r) {
		if (!r.ok) throw new Error('HTTP ' + r.status);
		return r.json();
	});
}

var FIELDS = [
	[ 'USERID', '业务账号 USERID（形如 01-xxxxxxxxxxx-01）' ],
	[ 'PASS', '业务密码 PASS（留空表示不修改）' ],
	[ 'STBID', '机顶盒 STBID' ],
	[ 'MAC', '机顶盒 MAC' ],
	[ 'UPSTREAM_IFACE', '光猫侧接口 UPSTREAM_IFACE' ],
	[ 'STB_IP', '机顶盒侧 IP STB_IP（留空自动取上游接口地址）' ],
	[ 'PORT', '服务端口 PORT' ],
	[ 'TOKEN', '外网访问令牌 TOKEN' ],
	[ 'ADMIN_USER', '管理账号 ADMIN_USER（外网登录管理页）' ],
	[ 'ADMIN_PASS', '管理密码 ADMIN_PASS（外网登录管理页，留空不修改）' ]
];

return view.extend({
	render: function() {
		var inputs = {};
		var statusBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('状态') ]),
			E('p', {}, [ _('正在读取 IPTV Gateway 状态…') ])
		]);

		var formRows = FIELDS.map(function(f) {
			var input = E('input', {
				'type': (f[0] === 'PASS' || f[0] === 'ADMIN_PASS') ? 'password' : 'text',
				'class': 'cbi-input-text',
				'style': 'width:100%'
			});
			inputs[f[0]] = input;
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ f[1] ]),
				E('div', { 'class': 'cbi-value-field' }, [ input ])
			]);
		});

		var liveMode = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'builtin' }, [ 'builtin 内置组播转单播' ]),
			E('option', { 'value': 'rtp2httpd' }, [ 'rtp2httpd 借道（带 FCC 快换台）' ])
		]);
		var catchupMode = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'builtin' }, [ 'builtin 内置 RTSP 中继' ]),
			E('option', { 'value': 'rtp2httpd' }, [ 'rtp2httpd 借道' ])
		]);
		inputs['LIVE_MODE'] = liveMode;
		inputs['CATCHUP_MODE'] = catchupMode;

		var enabledInput = E('input', {
			'type': 'checkbox',
			'class': 'cbi-input-checkbox'
		});
		inputs['ENABLED'] = enabledInput;
		var mergeInput = E('input', {
			'type': 'checkbox',
			'class': 'cbi-input-checkbox'
		});
		inputs['MERGE_CHANNELS'] = mergeInput;
		formRows.unshift(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '启用 IPTV Gateway' ]),
			E('div', { 'class': 'cbi-value-field' }, [ enabledInput ])
		]));
		formRows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '合并高清/标清同名频道（4K单独列）' ]),
			E('div', { 'class': 'cbi-value-field' }, [ mergeInput ])
		]));
		formRows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '直播模式' ]),
			E('div', { 'class': 'cbi-value-field' }, [ liveMode ])
		]));
		formRows.push(E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, [ '回看模式' ]),
			E('div', { 'class': 'cbi-value-field' }, [ catchupMode ])
		]));

		function refresh() {
			return Promise.all([ apiGet('/api/status'), apiGet('/api/config') ])
			.then(function(res) {
				var s = res[0], c = res[1];
				statusBox.innerHTML = '';
				statusBox.appendChild(E('h3', {}, [ _('状态') ]));
				statusBox.appendChild(E('p', {}, [
					(s.enabled ? '已启用' : '已停用') + ' · ' +
					(s.logged_in ? '已登录' : '未登录') +
					' · 频道 ' + s.channels +
					' · 组播频道 ' + s.multicast_channels +
					' · 回看频道 ' + s.catchup_channels +
					' · EPG 节目 ' + s.epg_programmes
				]));
				statusBox.appendChild(E('p', {}, [
					'版本 ' + s.version + ' · 上游接口 ' + s.upstream_iface +
					' (' + (s.upstream_ip || '-') + ') · 直播 ' + s.live_mode +
					' · 回看 ' + s.catchup_mode +
					' · 令牌 ' + (c.TOKEN ? '已设置' : '未设置')
				]));
				statusBox.appendChild(E('p', {}, [
					'家里订阅：http://' + location.hostname +
					':7090/playlist.m3u · 节目单：http://' +
					location.hostname + ':7090/epg.xml'
				]));
				statusBox.appendChild(E('p', {}, [
					'出门订阅（把主机名换成 DDNS 域名）：http://' +
					location.hostname + ':7090/t/' +
					(c.TOKEN ? encodeURIComponent(c.TOKEN) : '<令牌>') +
					'/playlist.m3u'
				]));
				FIELDS.forEach(function(f) {
					if (f[0] === 'PASS' || f[0] === 'ADMIN_PASS') {
						inputs[f[0]].value = '';
						var isSet = f[0] === 'PASS' ? c.pass_set : c.admin_pass_set;
					inputs[f[0]].placeholder = isSet ? '已设置，留空不修改' : '未设置';
					} else {
						inputs[f[0]].value = c[f[0]] || '';
					}
				});
				liveMode.value = c.LIVE_MODE || 'builtin';
				catchupMode.value = c.CATCHUP_MODE || 'builtin';
				enabledInput.checked = c.ENABLED !== '0';
				mergeInput.checked = c.MERGE_CHANNELS !== '0';
			}).catch(function(e) {
				statusBox.innerHTML = '';
				statusBox.appendChild(E('h3', {}, [ _('状态') ]));
				statusBox.appendChild(E('p', {}, [
					'连不上 iptv-gateway 服务（' + API + '）：' + e.message +
					'。请确认服务已启动，或点下方按钮打开 Web 管理页查看。'
				]));
			});
		}

		function collect() {
			var body = {};
			Object.keys(inputs).forEach(function(k) { body[k] = inputs[k].value; });
			body.ENABLED = enabledInput.checked ? '1' : '0';
			body.MERGE_CHANNELS = mergeInput.checked ? '1' : '0';
			return body;
		}

		var page = E('div', {}, [
			E('h2', {}, [ 'IPTV Gateway' ]),
			E('div', { 'style': 'display:flex;align-items:center;margin:1em 0' }, [
				E('a', {
					'class': 'btn cbi-button cbi-button-action',
					'href': API + '/',
					'target': '_blank',
					'rel': 'noopener'
				}, [ '打开 Web 管理页（频道表 / 组播探测 / 日志）' ]),
				E('img', {
					'src': API + '/operator-logo.png',
					'alt': '',
					'style': 'height:33px;margin-left:auto;margin-right:110px',
					'error': function(ev) { ev.target.style.display = 'none'; }
				})
			]),
			statusBox,
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ _('配置') ])
			].concat(formRows)),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-apply',
					'click': function() {
						apiPost('/api/config', collect()).then(function() {
							ui.addNotification(null, E('p', '已保存，服务正在重启，几秒后刷新状态。'), 'info');
							setTimeout(refresh, 4000);
						}).catch(function(e) {
							ui.addNotification(null, E('p', '保存失败：' + e.message), 'error');
						});
					}
				}, [ '保存并应用' ]),
				' ',
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						var b = collect();
						b.TOKEN = Array.from(crypto.getRandomValues(new Uint8Array(16)))
							.map(function(x) { return x.toString(16).padStart(2, '0'); }).join('');
						inputs.TOKEN.value = b.TOKEN;
						apiPost('/api/config', b).then(function() {
							ui.addNotification(null, E('p', '新令牌已生成并保存；外网订阅地址要换新令牌。'), 'info');
							setTimeout(refresh, 4000);
						});
					}
				}, [ '生成新令牌并保存' ]),
				' ',
				E('button', {
					'class': 'btn cbi-button',
					'click': function() {
						apiPost('/api/login', {}).then(function() {
							ui.addNotification(null, E('p', '已重新登录并获取频道/组播。'), 'info');
							refresh();
						}).catch(function(e) {
							ui.addNotification(null, E('p', '登录失败：' + e.message), 'error');
						});
					}
				}, [ '重新登录并获取频道/组播' ]),
				' ',
				E('button', {
					'class': 'btn cbi-button',
					'click': refresh
				}, [ '刷新状态' ])
			])
		]);

		refresh();
		return page;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
