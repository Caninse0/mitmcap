'use strict';
'require view';

return view.extend({
	render: function () {
		var host = window.location.hostname;
		var proto = window.location.protocol;
		var base = 'http://' + host + ':18081/';
		var note = E('div', {
			style: 'margin:0 0 10px;color:#666;font-size:12px;line-height:1.6'
		}, [
			'抓包服务默认停用（防误伤）。启用示例：',
			E('code', {}, "uci set mitmcap.config.enabled=1; uci set mitmcap.config.transparent=1; uci set mitmcap.config.client_filter='<测试设备IP>/32'; uci set mitmcap.config.include_domains='example.com,apple.com'; uci commit mitmcap; /etc/init.d/mitmcap enable; /etc/init.d/mitmcap start"),
			'。透明模式必须设置 client_filter，建议同时设置 include_domains，否则普通客户端会因畸形证书断网。若页面空白，请确认 18081 端口可访问。'
		]);
		if (proto === 'https:') {
			return E('div', { 'class': 'cbi-map' }, [
				note,
				E('div', { style: 'padding:18px;background:#fff;border:1px solid #e2e7f0;border-radius:10px' }, [
					'LuCI 当前为 HTTPS，浏览器会阻止加载 HTTP 抓包面板。请改用 ',
					E('a', { href: base, target: '_blank', rel: 'noopener' }, base),
					' 打开。'
				])
			]);
		}
		return E('div', { 'class': 'cbi-map' }, [
			note,
			E('iframe', {
				src: base,
				style: 'width:100%;height:calc(100vh - 160px);min-height:640px;border:0;border-radius:10px;background:#fff;box-shadow:0 2px 12px rgba(20,35,65,.08)'
			})
		]);
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
