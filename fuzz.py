#!/usr/bin/env python3
"""Throw hostile values at one input at a time, of an HTML form or a command, and report what breaks.

  fuzz.py URL                                   list the forms on the page
  fuzz.py URL --form N|id|name                  fuzz that form
  fuzz.py --cmd 'tool --count {{5}} {{a.txt}}'  fuzz each {{default}} slot of a command
  fuzz.py --cmd 'tool -' --stdin 'hello'        also fuzz stdin (default text 'hello')
  fuzz.py --selftest
"""
import argparse
import http.cookiejar
import http.server
import ipaddress
import os
import re
import secrets
import shlex
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

ERROR_SIGNS = (
    'Whoops', 'Stack trace', 'Fatal error', 'Uncaught ', 'SQLSTATE', 'syntax error', 'ErrorException',
    'TypeError', 'ValueError', 'Traceback (most recent call last)', '<b>Warning</b>', '<b>Notice</b>',
    '<b>Deprecated</b>', 'panicked at', 'Segmentation fault', 'core dumped', 'AddressSanitizer',
    'Exception in thread', 'Unhandled exception', 'UnhandledPromiseRejection', 'stack overflow',
)
LOG_ERROR = re.compile(r'\b(ERROR|CRITICAL|ALERT|EMERGENCY|Fatal|Exception)\b')
SLOT = re.compile(r'\{\{(.*?)\}\}')


def payloads(tok):
    return {
        'empty': '', 'blank': '   ', 'zero': '0', 'negative': '-1', 'neg_zero': '-0', 'leading_zero': '007',
        'padded': ' 5 ', 'decimal_comma': '1,5', 'decimal': '0.1', 'int32_over': '2147483648',
        'huge_int': '99999999999999999999', 'exp': '1e309', 'nan': 'NaN', 'null': 'null', 'long': 'A' * 10000,
        'latin1': '\u00c6r\u00f8 Stra\u00dfe \u00d1and\u00fa', 'cjk': '\u6771\u4eac',
        'emoji': '\U0001f600\U0001f468‍\U0001f469‍\U0001f467', 'rtl': '‮exe.txt',
        'combining': 'é', 'zero_width': 'a​b', 'nul': 'a\x00b', 'crlf': 'a\r\nInjected: 1',
        'smart_quotes': '€ – “quotes” …', 'dash': '-', 'option_like': '--fz',
        'glob': '*', 'sqli': "' OR '1'='1' -- ", 'sqli_num': '1 OR 1=1', 'xss': f'fz{tok}</script><b>"\'',
        'ssti': f'fz{tok}{{{{7*7}}}}', 'shell': f'$((6*7))fz{tok}', 'path': '../../../../etc/passwd',
        'format': '%s%s%n', 'date_invalid': '2026-02-30', 'date_pre_epoch': '1969-12-31',
        'date_zero': '0000-00-00', 'email_short': 'a@b', 'email_long': 'a' * 300 + '@example.com',
    }


def judge(text, tok, known, secs, limit, html):
    notes = [f'error text "{s}"' for s in ERROR_SIGNS if s in text and s not in known]
    if html and f'fz{tok}</script>' in text:
        notes.append('reflected unescaped')
    if f'fz{tok}49' in text:
        notes.append('template evaluated')
    if f'42fz{tok}' in text:
        notes.append('shell evaluated')
    if secs > limit:
        notes.append(f'slow {secs:.1f}s')
    return notes


def report(findings, accepted, slots, how, emit):
    emit(f'\n{len(findings)} findings across {slots} inputs')
    if accepted:
        emit(f'accepted ({how}):')
        for name, cs in accepted.items():
            emit(f'  {name}: {", ".join(cs)}')


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.form, self.select, self.selected, self.option, self.textarea = [], None, None, None, None, None

    def handle_starttag(self, tag, attrs):
        a = {k: v or '' for k, v in attrs}
        if tag == 'form':
            self.form = {'attrs': a, 'pairs': [], 'types': {}, 'options': {}, 'submit': None}
            self.forms.append(self.form)
            return
        if tag == 'option' and self.select:
            self.finish_option()
            self.option = {'value': dict(attrs).get('value'), 'selected': 'selected' in a, 'text': ''}
            return
        name, f = a.get('name'), self.form
        if f is None or not name or 'disabled' in a:
            return
        if tag == 'input':
            t = a.get('type', 'text').lower()
            if t in ('submit', 'image'):
                f['submit'] = f['submit'] or (name, a.get('value', ''))
            elif t in ('checkbox', 'radio'):
                f['types'][name] = t
                f['options'].setdefault(name, []).append(a.get('value', 'on'))
                if 'checked' in a:
                    f['pairs'].append((name, a.get('value', 'on')))
            elif t not in ('file', 'reset', 'button'):
                f['types'][name] = t
                f['pairs'].append((name, a.get('value', '')))
        elif tag == 'button' and a.get('type', 'submit').lower() == 'submit':
            f['submit'] = f['submit'] or (name, a.get('value', ''))
        elif tag == 'textarea':
            f['types'][name] = 'textarea'
            self.textarea = [name, '']
        elif tag == 'select':
            f['types'][name] = 'select'
            f['options'][name] = []
            f['pairs'].append((name, None))
            self.select, self.selected = name, None

    def handle_data(self, data):
        if self.option is not None:
            self.option['text'] += data
        if self.textarea:
            self.textarea[1] += data

    def handle_endtag(self, tag):
        if tag == 'form':
            self.form = None
        elif tag == 'option':
            self.finish_option()
        elif tag == 'textarea' and self.textarea:
            self.form['pairs'].append(tuple(self.textarea))
            self.textarea = None
        elif tag == 'select' and self.select:
            self.finish_option()
            opts = self.form['options'][self.select]
            default = self.selected if self.selected is not None else (opts[0] if opts else '')
            self.form['pairs'] = [(k, default if k == self.select and v is None else v) for k, v in self.form['pairs']]
            self.select = None

    def finish_option(self):
        if self.option is None:
            return
        value = self.option['value'] if self.option['value'] is not None else self.option['text'].strip()
        self.form['options'][self.select].append(value)
        if self.option['selected']:
            self.selected = value
        self.option = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class LogTail:
    def __init__(self, path):
        self.path = path
        self.pos = os.path.getsize(path) if path and os.path.exists(path) else 0

    def new_errors(self):
        if not self.path or not os.path.exists(self.path):
            return []
        time.sleep(0.2)  # apps often log after sending the response; raise if lines land on the next case
        with open(self.path, 'rb') as f:
            if f.seek(0, 2) < self.pos:
                self.pos = 0
            f.seek(self.pos)
            chunk = f.read()
            self.pos = f.tell()
        return [line[:200] for line in chunk.decode('utf-8', 'replace').splitlines() if LOG_ERROR.search(line)]


def strip_ts(line):
    return re.sub(r'^\[[^\]]*\]\s*', '', line)


def is_local(host):
    if host == 'localhost' or host.endswith(('.test', '.localhost', '.local')):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private
    except ValueError:
        return False


def fetch(opener, req):
    t = time.monotonic()
    try:
        with opener.open(req, timeout=60) as r:
            status, body = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read()
    except (urllib.error.URLError, TimeoutError) as e:
        return 0, str(e), time.monotonic() - t
    return status, body.decode('utf-8', 'replace'), time.monotonic() - t


def pick(forms, sel):
    for i, f in enumerate(forms):
        if sel == str(i) or sel in (f['attrs'].get('id'), f['attrs'].get('name')) or ('_form', sel) in f['pairs']:
            return f
    raise SystemExit(f'no form matches {sel!r}')


def cases(name, base, form, tok):
    def replace(new):
        out, done = [], False
        for k, v in base:
            if k != name:
                out.append((k, v))
            elif not done:
                out += new
                done = True
        return out if done else out + new

    for case, value in payloads(tok).items():
        yield case, replace([(name, value)])
    yield 'missing', [(k, v) for k, v in base if k != name]
    yield 'array', replace([(name + '[]', 'x'), (name + '[]', 'y')])
    if name in form['options']:
        yield 'not_an_option', replace([(name, f'fz{tok}')])


def run(url, form_sel=None, cookies=(), only=None, log_path=None, delay=0.0, slow=3.0, emit=print):
    host = urllib.parse.urlsplit(url).hostname
    jar = http.cookiejar.CookieJar()
    for header in cookies:
        for part in header.split(';'):
            k, _, v = part.strip().partition('=')
            jar.set_cookie(http.cookiejar.Cookie(
                0, k, v, None, False, host, False, False, '/', True, False, None, False, None, None, {}))
    ctx = ssl._create_unverified_context() if is_local(host) else ssl.create_default_context()
    handlers = [urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx)]
    browse = urllib.request.build_opener(*handlers)
    submit = urllib.request.build_opener(*handlers, NoRedirect())

    status, page, _ = fetch(browse, urllib.request.Request(url))
    if status != 200:
        raise SystemExit(f'GET {url} -> {status or page}')
    parser = FormParser()
    parser.feed(page)

    if form_sel is None:
        for i, f in enumerate(parser.forms):
            a = f['attrs']
            emit(f"[{i}] {a.get('method', 'get').upper()} {a.get('action') or '(self)'}"
                 f"  id={a.get('id', '')} name={a.get('name', '')}  fields: {', '.join(f['types'])}")
        return parser.forms

    form = pick(parser.forms, form_sel)
    method = form['attrs'].get('method', 'get').lower()
    action = urllib.parse.urljoin(url, form['attrs'].get('action') or url)
    base = form['pairs'] + ([form['submit']] if form['submit'] else [])
    tok = secrets.token_hex(3)
    log = LogTail(log_path)

    def send(pairs):
        body = urllib.parse.urlencode(pairs)
        if method == 'post':
            req = urllib.request.Request(action, data=body.encode(), headers={
                'Content-Type': 'application/x-www-form-urlencoded', 'Referer': url})
        else:
            req = urllib.request.Request(f"{action.split('?')[0]}?{body}", headers={'Referer': url})
        return (*fetch(submit, req), log.new_errors())

    b_status, b_text, b_secs, b_log = send(base)
    known = {s for s in ERROR_SIGNS if s in b_text}
    known_log = {strip_ts(line) for line in b_log}
    emit(f'baseline {method.upper()} {action}: {b_status} in {b_secs * 1000:.0f}ms'
         + (f'  (already logs: {b_log[0]})' if b_log else ''))
    if b_status == 419:
        emit('419 = CSRF/session mismatch: pass the browser session cookie with --cookie')

    fields = only or [n for n in form['types'] if not n.startswith('_') and not re.search('csrf|token|nonce', n, re.I)]
    findings, accepted = [], {}
    for name in fields:
        for case, pairs in cases(name, base, form, tok):
            status, text, secs, logged = send(pairs)
            notes = []
            if status == 0:
                notes.append(f'no response: {text}')
            elif status >= 500:
                notes.append(f'HTTP {status}')
            notes += judge(text, tok, known, secs, max(slow, b_secs * 5), html=True)
            notes += [f'log: {line}' for line in logged if strip_ts(line) not in known_log][:1]
            if notes:
                findings.append((name, case, status, notes))
                emit(f'{name:24} {case:15} {status:>3} {secs * 1000:>6.0f}ms  ' + '; '.join(notes))
            elif 300 <= status < 400:
                accepted.setdefault(name, []).append(case)
            time.sleep(delay)

    report(findings, accepted, len(fields), '3xx, the handler took it', emit)
    return findings, accepted


def signal_name(rc):
    sig = -rc if rc < 0 else rc - 128
    try:
        return signal.Signals(sig).name
    except ValueError:
        return f'signal {sig}'


def run_cmd(argv, stdin=None, timeout=10.0, slow=3.0, delay=0.0, emit=print):
    slots = [i for i, a in enumerate(argv) if i and SLOT.search(a)]
    if not slots and stdin is None:
        raise SystemExit('mark inputs with {{default}} in --cmd, or pass --stdin')
    exe = shutil.which(argv[0]) or os.path.abspath(argv[0])
    tok = secrets.token_hex(3)
    variants = {**payloads(tok), 'invalid_utf8': '\udcff\udcfe'}
    crashes = {signal.SIGSEGV, signal.SIGABRT, signal.SIGBUS, signal.SIGILL, signal.SIGFPE}

    def build(target=None, value=None):
        out = [exe]
        for i, a in enumerate(argv[1:], 1):
            if i != target:
                out.append(SLOT.sub(lambda m: m.group(1), a))
            elif value is not None:
                out.append(SLOT.sub(lambda m: value, a))
        return out

    def execute(args, data):
        t = time.monotonic()
        with tempfile.TemporaryDirectory() as cwd:
            try:
                p = subprocess.run(args, input=data.encode('utf-8', 'surrogateescape'), capture_output=True,
                                   timeout=timeout, cwd=cwd)
                rc, out = p.returncode, p.stdout + p.stderr
            except subprocess.TimeoutExpired as e:
                rc, out = None, (e.stdout or b'') + (e.stderr or b'')
        return rc, out.decode('utf-8', 'replace'), time.monotonic() - t

    base_in = stdin or ''
    b_rc, b_text, b_secs = execute(build(), base_in)
    known = {s for s in ERROR_SIGNS if s in b_text}
    emit(f'baseline {shlex.join(build())}: exit {b_rc} in {b_secs * 1000:.0f}ms')
    if b_rc != 0:
        emit(f'baseline does not exit 0, so the defaults are probably invalid:\n{b_text[:500]}')

    def all_cases():
        for i in slots:
            for case, v in variants.items():
                if '\x00' not in v:
                    yield f'arg{i} {argv[i]}', case, build(i, v), base_in
            yield f'arg{i} {argv[i]}', 'missing', build(i), base_in
        if stdin is not None:
            for case, v in variants.items():
                yield 'stdin', case, build(), v

    findings, accepted = [], {}
    for name, case, args, data in all_cases():
        rc, text, secs = execute(args, data)
        notes = []
        if rc is None:
            notes.append(f'timeout {timeout:.0f}s')
        elif rc < 0 or (rc > 128 and rc - 128 in crashes):
            notes.append(f'killed by {signal_name(rc)}')
        notes += judge(text, tok, known, secs if rc is not None else 0, max(slow, b_secs * 5), html=False)
        if notes:
            findings.append((name, case, rc, notes))
            emit(f'{name:24} {case:15} {rc!s:>4} {secs * 1000:>6.0f}ms  ' + '; '.join(notes))
        elif rc == 0:
            accepted.setdefault(name, []).append(case)
        time.sleep(delay)

    report(findings, accepted, len(slots) + (stdin is not None), 'exit 0', emit)
    return findings, accepted


def selftest():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body):
            self.send_response(code)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self):
            self.reply(200, '<form method=post action=/save><input type=hidden name=_token value=t>'
                            '<input name=title value=hi><input name=qty value=1><input name=off disabled>'
                            '<select name=kind><option>a<option selected>b</select>'
                            '<textarea name=note>n</textarea><button name=go value=1>Save</button></form>'
                            '<form id=other></form>')

        def do_POST(self):
            data = urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode(),
                                         keep_blank_values=True)
            assert data['_token'] == ['t'] and data['go'] == ['1'], data
            if data.get('qty') == ['-1']:
                return self.reply(500, 'boom')
            if 'kind' not in data:
                return self.reply(200, 'Fatal error: kind missing')
            if '<' in data.get('title', [''])[0]:
                return self.reply(200, data['title'][0])
            self.send_response(302)
            self.send_header('Location', '/')
            self.end_headers()

    quiet = lambda *_: None
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f'http://127.0.0.1:{server.server_port}/'
    try:
        forms = run(url, emit=quiet)
        assert len(forms) == 2 and forms[0]['pairs'] == [('_token', 't'), ('title', 'hi'), ('qty', '1'),
                                                         ('kind', 'b'), ('note', 'n')], forms[0]['pairs']
        findings, accepted = run(url, '0', emit=quiet)
        got = {(f, c): ' '.join(n) for f, c, _, n in findings}
        assert 'HTTP 500' in got[('qty', 'negative')], got
        assert 'Fatal error' in got[('kind', 'missing')], got
        assert 'reflected unescaped' in got[('title', 'xss')], got
        assert not any(f == '_token' for f, _ in got) and 'note' in accepted and 'not_an_option' in accepted['kind']
    finally:
        server.shutdown()

    target = ('import os, subprocess, sys, time\n'
              'a, data = sys.argv[1], sys.stdin.read()\n'
              'if a == "-1": os.abort()\n'
              'if len(a) > 1000: raise ValueError("too long")\n'
              'if data == "NaN": time.sleep(5)\n'
              'if a.startswith("$"): subprocess.run("echo " + a, shell=True)\n'
              'print(a)\n')
    findings, accepted = run_cmd([sys.executable, '-c', target, '{{5}}'], stdin='x', timeout=1, emit=quiet)
    got = {(f, c): ' '.join(n) for f, c, _, n in findings}
    assert 'SIGABRT' in got[('arg3 {{5}}', 'negative')], got
    assert 'Traceback' in got[('arg3 {{5}}', 'long')], got
    assert 'shell evaluated' in got[('arg3 {{5}}', 'shell')], got
    assert 'timeout' in got[('stdin', 'nan')], got
    assert 'zero' in accepted['arg3 {{5}}'] and 'missing' not in accepted['arg3 {{5}}'], accepted
    print('selftest ok')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('url', nargs='?')
    p.add_argument('--form', help='form index, id, name, or hidden _form value')
    p.add_argument('--cookie', action='append', default=[], help="'name=value; other=value' (repeatable)")
    p.add_argument('--field', action='append', help='only fuzz these fields (repeatable)')
    p.add_argument('--log', help='app log file to watch for new errors')
    p.add_argument('--allow-host', action='append', default=[], help='non-local host you own and may hit')
    p.add_argument('--cmd', help='command line; mark each fuzzed input as {{default}}')
    p.add_argument('--stdin', help='fuzz stdin too; this is its default text')
    p.add_argument('--timeout', type=float, default=10.0, help='kill a command after this many seconds')
    p.add_argument('--delay', type=float, default=0.0, help='seconds between attempts')
    p.add_argument('--slow', type=float, default=3.0, help='flag attempts slower than this')
    p.add_argument('--selftest', action='store_true')
    args = p.parse_args()
    if args.selftest:
        return selftest()
    if args.cmd:
        return run_cmd(shlex.split(args.cmd), args.stdin, args.timeout, args.slow, args.delay)
    if not args.url:
        p.error('pass a URL or --cmd')
    host = urllib.parse.urlsplit(args.url).hostname or ''
    if not is_local(host) and host not in args.allow_host:
        sys.exit(f'{host} is not a local/dev host; pass --allow-host {host} if you own it and mean it')
    run(args.url, args.form, args.cookie, args.field, args.log, args.delay, args.slow)


if __name__ == '__main__':
    main()
