/* Point to Point question box. Fetches a fresh bot-check token, so the page can be cached. */
(function () {
	'use strict';
	var cfg = window.RivianTrackrP2P;
	var form = document.getElementById('rtp2p-form');
	if (!cfg || !form) {
		return;
	}
	var input = document.getElementById('rtp2p-q');
	var hp = document.getElementById('rtp2p-hp');
	var out = document.getElementById('rtp2p-ans');
	var btn = form.querySelector('.rtp2p-btn');
	var chips = document.querySelectorAll('.rtp2p-ex button');
	var token = null;
	var busy = false;
	var WORD = { yes: 'Yes', sometimes: 'Sometimes', no: 'No', rivian_no: 'Rivian says no' };

	function esc(s) {
		return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
			return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
		});
	}

	function getToken() {
		if (token && Date.now() / 1000 - token.bts < 540) {
			return Promise.resolve(token);
		}
		return fetch(cfg.token, { credentials: 'same-origin', cache: 'no-store' })
			.then(function (r) { return r.ok ? r.json() : null; })
			.then(function (t) { token = t; return t; })
			.catch(function () { return null; });
	}

	function row(s) {
		if (s.type === 'article') {
			return '<li><span class="rtp2p-when is-doc">Article</span><a class="rtp2p-tt" href="' + esc(s.url) + '">' + esc(s.label) + '</a>' +
				'<span class="rtp2p-mt"><span class="rtp2p-date">' + esc(s.date) + '</span></span></li>';
		}
		if (s.type === 'rollout') {
			return '<li><span class="rtp2p-when is-doc">Count</span><a class="rtp2p-tt" href="' + esc(s.url) + '" target="_blank" rel="noopener">' + esc(s.label) + '</a>' +
				'<span class="rtp2p-mt">' + esc(s.from) + ' · <span class="rtp2p-date">' + esc(s.date) + '</span></span></li>';
		}
		if (s.type === 'drive') {
			return '<li><span class="rtp2p-when is-doc">Drive</span>' + (s.url ? '<a class="rtp2p-tt" href="' + esc(s.url) + '" target="_blank" rel="noopener">' + esc(s.label) + '</a>' : '<span class="rtp2p-tt">' + esc(s.label) + '</span>') +
				'<span class="rtp2p-mt">' + esc(s.from) + ' · <span class="rtp2p-date">' + esc(s.date) + '</span></span></li>';
		}
		return '<li><a class="rtp2p-when" href="' + esc(s.url) + '" target="_blank" rel="noopener" aria-label="Watch ' + esc(s.from) + ' at ' + esc(s.time) + '">' + esc(s.time) + '</a>' +
			'<span class="rtp2p-tt">' + esc(s.label) + '</span>' +
			'<span class="rtp2p-mt">' + esc(s.from) + ' · <span class="rtp2p-date">' + esc(s.date) + '</span></span></li>';
	}

	function render(q, d) {
		var head = '<p class="rtp2p-q">' + esc(q) + '</p>';
		if (d && d.verdict === 'off_topic') {
			out.innerHTML = '<div class="rtp2p-none">' + head.replace('class="rtp2p-q"', 'class="rtp2p-q" style="margin-bottom:6px"') +
				'<h3>That\'s not a Point to Point question</h3><p>This box only answers questions about Rivian Point to Point, from my drives and articles.</p></div>';
			return;
		}
		if (!d || d.verdict === 'not_covered') {
			out.innerHTML = '<div class="rtp2p-none">' + head.replace('class="rtp2p-q"', 'class="rtp2p-q" style="margin-bottom:6px"') +
				'<h3>I haven\'t covered that yet</h3><p>Nothing in my videos, drive notes or articles answers it yet, so it\'s on my list for a future drive.</p></div>';
			return;
		}
		var foot = [];
		if (d.software) {
			foot.push('Based on <span class="rtp2p-mono">' + esc(d.software) + '</span>' + (d.beta ? ', ' + esc(d.beta.toLowerCase()) : ''));
		}
		if (d.answered) {
			foot.push('Answered <span class="rtp2p-date">' + esc(d.answered) + '</span>');
		}
		out.innerHTML = head +
			(WORD[d.verdict] ? '<p class="rtp2p-v is-' + esc(d.verdict) + '">' + WORD[d.verdict] + '</p>' : '') +
			'<p class="rtp2p-t">' + esc(d.answer) + '</p>' +
			'<h3>Sources</h3><ol class="rtp2p-src">' + (d.sources || []).map(row).join('') + '</ol>' +
			(foot.length ? '<p class="rtp2p-foot">' + foot.join(' · ') + '</p>' : '');
	}

	function fail(q, msg) {
		out.innerHTML = '<p class="rtp2p-q">' + esc(q) + '</p><p class="rtp2p-err">' + esc(msg) + '</p>';
	}

	function ask(q, chip) {
		q = q.trim();
		if (busy || q.length < 3) {
			return;
		}
		busy = true;
		btn.disabled = true;
		chips.forEach(function (c) { c.setAttribute('aria-pressed', c === chip ? 'true' : 'false'); });
		out.hidden = false;
		out.setAttribute('aria-busy', 'true');
		out.innerHTML = '<p class="rtp2p-q">' + esc(q) + '</p><p class="rtp2p-wait">Checking my videos and articles…</p>';

		getToken().then(function (t) {
			var u = new URL(cfg.ask, window.location.href);
			u.searchParams.set('q', q);
			u.searchParams.set('hp', hp ? hp.value : '');
			if (t) {
				u.searchParams.set('bt', t.bt);
				u.searchParams.set('bts', t.bts);
			}
			return fetch(u.toString(), { credentials: 'same-origin' }).then(function (r) {
				return r.json().then(function (j) { return { ok: r.ok, j: j }; });
			});
		}).then(function (res) {
			if (res.ok) {
				render(q, res.j);
			} else {
				fail(q, (res.j && res.j.message) || 'I couldn\'t get an answer right now. Try again in a minute.');
			}
		}).catch(function () {
			fail(q, 'I couldn\'t get an answer right now. Try again in a minute.');
		}).then(function () {
			busy = false;
			btn.disabled = false;
			out.removeAttribute('aria-busy');
		});
	}

	form.addEventListener('submit', function (e) {
		e.preventDefault();
		ask(input.value, null);
	});
	chips.forEach(function (c) {
		c.addEventListener('click', function () {
			input.value = '';
			ask(c.textContent, c);
		});
	});
	// Warm the token while the visitor reads.
	input.addEventListener('focus', getToken, { once: true });

	// A question sent from the box in an article: ?ask=...
	var pre = (new URLSearchParams(window.location.search).get('ask') || '').trim();
	if (pre) {
		input.value = pre;
		if (window.history.replaceState) {
			window.history.replaceState(null, '', window.location.pathname + window.location.hash);
		}
		var h = document.getElementById('rtp2p-h');
		if (h) {
			h.scrollIntoView();
		}
		ask(pre, null);
	}
})();
