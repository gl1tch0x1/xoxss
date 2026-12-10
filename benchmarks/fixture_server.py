#!/usr/bin/env python3
"""Loopback-only vulnerable web application for scanner coverage experiments."""

from __future__ import annotations

import html
import json
import os
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


STORED: list[str] = []
UPLOADS: dict = {}
OOB_HITS: list = []


def json_script(value: str) -> str:
    """Embed a value as JSON inside a ``<script>`` block safely.

    ``json.dumps`` alone leaves ``<`` and ``/`` literal, so a payload such as
    ``</script>`` would terminate the script element and turn a "JSON string"
    reflection into real markup.  Escaping those characters keeps the embedding
    inert while remaining valid JSON.
    """
    encoded = json.dumps(value)
    return (
        encoded.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("/", "\\u002f")
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "XoxssBenchmark/1"

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def respond(self, body: str, status: int = 200, content_type: str = "text/html; charset=utf-8", headers: dict | None = None) -> None:
        payload = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def bypassed(self, raw_path: str) -> bool:
        """True when a spoofed header or path-normalisation trick is present."""
        forwarded = " ".join(
            (
                self.headers.get("X-Forwarded-For", ""),
                self.headers.get("Forwarded", ""),
                self.headers.get("X-Real-IP", ""),
            )
        )
        if "127.0.0.1" in forwarded:
            return True
        if self.headers.get("X-Original-URL") or self.headers.get("X-Rewrite-URL"):
            return True
        # Anything that is *not* the canonical path but still routes here is a
        # path-normalisation bypass (//, /./, ..;/, %00, %2e, trailing ; ...).
        # Compare the path only: the query string is not part of the route.
        path = urlsplit(raw_path).path
        return path not in ("/forbidden", "/forbidden/search") and "forbidden" in path.lower()

    # One branch per fixture route; the complexity is the route table itself.
    def do_GET(self) -> None:  # noqa: C901
        parsed = urlsplit(self.path)
        value = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
        if parsed.path == "/":
            self.respond("""<h1>XOXSS local benchmark</h1><nav>
              <a href='/reflected?q=hello'>reflected</a>
              <a href='/reflected-footer?q=hello'>reflected (trailing markup)</a>
              <a href='/attribute?q=hello'>attribute</a>
              <a href='/script?q=hello'>script</a>
              <a href='/dom-query'>DOM query</a><a href='/dom-hash'>DOM hash</a>
              <a href='/dom-storage'>DOM storage</a><a href='/dom-session-storage'>session storage</a>
              <a href='/dom-window-name'>window.name</a><a href='/dom-message'>postMessage</a>
              <a href='/stored'>stored</a><a href='/escaped?q=hello'>escaped control</a>
              <a href='/auth'>authenticated route</a></nav>""")
        elif parsed.path == "/reflected":
            self.respond(f"<main>Search result: {value}</main>")
        elif parsed.path == "/reflected-footer":
            # Regression guard: the injection point is followed by real markup,
            # which is what a dangling-markup probe captures.  A scanner must
            # still report the reflected XSS here instead of substituting the
            # weaker attribute-capture finding and skipping the payload corpus.
            self.respond(
                "<html><body>"
                "<header><nav><a href='/'>home</a></nav></header>"
                f"<main>Search result: {value}</main>"
                "<footer>&copy; 2026 XOXSS benchmark. All rights reserved.</footer>"
                "</body></html>"
            )
        elif parsed.path == "/attribute":
            self.respond(f'<input name="q" value="{value}">')
        elif parsed.path == "/url-attr":
            self.respond(f'<main><a href="{value}">open</a></main>')
        elif parsed.path == "/svg":
            self.respond(f"<svg><desc>{value}</desc></svg>")
        elif parsed.path == "/script":
            self.respond(f"<script>window.benchmarkQuery = '{value}';</script>")
        elif parsed.path == "/script-escaped":
            # Negative control: the value is embedded as JSON with the HTML
            # metacharacters escaped, so no breakout sequence survives and the
            # value stays inside the JavaScript string.
            self.respond(
                f"<script>window.benchmarkQuery = {json_script(value)};</script>"
            )
        elif parsed.path == "/comment":
            # Negative control: the value is escaped inside an HTML comment, so
            # no breakout delimiter survives and the reflection stays inert.
            self.respond(f"<!-- reflected: {html.escape(value)} --><main>ok</main>")
        elif parsed.path == "/textarea":
            self.respond(f"<textarea>{html.escape(value)}</textarea>")
        elif parsed.path == "/event-data":
            # Negative control: the value lands in a data attribute, escaped.
            self.respond(f'<div data-x="{html.escape(value)}">safe</div>')
        elif parsed.path == "/unreachable":
            # Negative control: taint reaches a safe textContent sink, and the
            # value is embedded as HTML-safe JSON, so it can neither parse as
            # markup nor terminate the script element.
            self.respond(
                "<div id='sink'></div><script>"
                f"document.getElementById('sink').textContent = {json_script(value)};"
                "</script>"
            )
        elif parsed.path == "/timestamp":
            self.respond(
                f"<main>{html.escape(value)}</main>"
                f"<p>rendered={int(time.time() * 1000)}</p>"
            )
        elif parsed.path == "/random-id":
            self.respond(
                f"<main>{html.escape(value)}</main><p>id={uuid.uuid4()}</p>"
            )
        elif parsed.path == "/personalized":
            self.respond(
                f"<main>{html.escape(value)}</main>"
                f"<p>Welcome back, analyst-{uuid.uuid4().hex[:8]}</p>"
            )
        elif parsed.path == "/template":
            self.respond(
                f"<main>{html.escape(value)}</main>"
                f"<footer>build {uuid.uuid4().hex[:6]}</footer>"
            )
        elif parsed.path == "/api-dom":
            self.respond("""<main id='out'></main><script>
              const value = new URLSearchParams(location.search).get('q');
              fetch('/api/search?q=' + encodeURIComponent(value))
                .then(r => r.json())
                .then(data => { document.querySelector('#out').innerHTML = data.q; });
            </script>""")
        elif parsed.path == "/delayed":
            self.respond("""<main id='out'></main><script>
              const value = new URLSearchParams(location.search).get('q');
              setTimeout(() => { document.querySelector('#out').innerHTML = value; }, 75);
            </script>""")
        elif parsed.path == "/framework":
            self.respond("""<main id='root'></main><script>
              function render(ctx) {
                const value = new URLSearchParams(location.search).get('q');
                document.querySelector('#root').innerHTML = `<section>${value}</section>`;
              }
              render({});
            </script>""")
        elif parsed.path == "/escaped":
            self.respond(f"<main>Safe output: {html.escape(value)}</main>")
        elif parsed.path == "/multi":
            # Three independent injection points on a single endpoint.  Used to
            # measure planner authority: with a per-endpoint investigation cap,
            # the planner must investigate one candidate and defer the rest,
            # while the legacy path keeps investigating every parameter.
            params = parse_qs(parsed.query, keep_blank_values=True)
            name = params.get("name", [""])[0]
            note = params.get("note", [""])[0]
            self.respond(
                "<main>"
                f"<p>Search: {value}</p>"
                f"<input name='name' value='{name}'>"
                f"<section>{note}</section>"
                "</main>"
            )
        elif parsed.path == "/self-link":
            # Duplicate-discovery control: the page links to itself (and hosts
            # a form GETting itself), so a crawling scan is offered the same
            # injection point more than once.  The planner/scheduler must
            # investigate it once and count the repeats as duplicates.
            self.respond(
                "<main>"
                f"<p>Search: {value}</p>"
                "<a href='/self-link?q=hello'>again</a>"
                "<form method='get' action='/self-link'>"
                "<input name='q' value='hello'><button>Go</button></form>"
                "</main>"
            )
        elif parsed.path == "/pp":
            # Client-side prototype-pollution sink: bracket-notation query
            # params are parsed into a nested object and deep-merged.
            self.respond(r"""<main id='out'></main><script>
              function parseBracket(qs) {
                const o = {};
                for (const pair of new URLSearchParams(qs)) {
                  const parts = pair[0].replace(/]/g, '').split(/\[|\./).filter(Boolean);
                  let cur = o;
                  for (let i = 0; i < parts.length - 1; i++) {
                    cur[parts[i]] = cur[parts[i]] || {};
                    cur = cur[parts[i]];
                  }
                  cur[parts[parts.length - 1]] = pair[1];
                }
                return o;
              }
              function merge(t, s) {
                for (const k in s) {
                  if (s[k] && typeof s[k] === 'object') merge(t[k] = t[k] || {}, s[k]);
                  else t[k] = s[k];
                }
                return t;
              }
              const opts = merge({}, parseBracket(location.search.slice(1)));
              const outEl = document.querySelector('#out');
              if (opts.html) outEl.innerHTML = opts.html;
            </script>""")
        elif parsed.path == "/upload":
            links = "".join(
                f"<li><a href='/uploads/{name}'>{name}</a></li>" for name in UPLOADS
            )
            self.respond(
                "<form method='post' enctype='multipart/form-data' action='/upload'>"
                "<input name='title'><input type='file' name='file'>"
                "<button>Upload</button></form><ul>" + links + "</ul>"
            )
        elif parsed.path.startswith("/uploads/"):
            name = parsed.path[len("/uploads/"):]
            entry = UPLOADS.get(name)
            if entry is None:
                self.respond("Not found", 404)
            else:
                data, declared = entry
                if name.endswith(".svg"):
                    ctype = "image/svg+xml"
                elif name.endswith(".html"):
                    ctype = "text/html; charset=utf-8"
                else:
                    ctype = declared or "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        elif parsed.path.rstrip("/") in ("/stored-print", "/stored-print/print"):
            print_view = "print=1" in parsed.query or parsed.path.rstrip("/").endswith("/print")
            items = "".join(
                f"<li>{item if print_view else html.escape(item)}</li>" for item in STORED
            )
            self.respond(
                "<form method='post'><input name='comment'><button>Save</button></form>"
                f"<ul>{items}</ul>"
            )
        elif parsed.path.rstrip("/") == "/blind-store":
            items = "".join(f"<li>{item}</li>" for item in STORED)
            self.respond(
                "<form method='post'><input name='comment'><button>Save</button></form>"
                f"<ul>{items}</ul>"
            )
        elif parsed.path == "/oob-poll":
            marker = parse_qs(parsed.query, keep_blank_values=True).get("m", [""])[0]
            if marker:
                OOB_HITS.append(
                    {"marker": marker, "raw": f"callback m={marker}", "protocol": "http", "remote-address": "127.0.0.1"}
                )
            self.respond(json.dumps({"hits": OOB_HITS}), content_type="application/json")
        elif parsed.path == "/static":
            self.respond("<main>Static text: BENCHMARK_STATIC_TOKEN</main>")
        elif parsed.path == "/dom-query":
            self.respond("""<main id='out'></main><script>
              const value = new URLSearchParams(location.search).get('q');
              if (value) document.querySelector('#out').innerHTML = value;
            </script>""")
        elif parsed.path == "/dom-hash":
            # Browsers percent-encode a URL fragment set during navigation, so a
            # naive `location.hash.slice(1)` sink can never execute.  Decoding
            # models the real-world (and exploitable) fragment sink.
            self.respond("""<main id='out'></main><script>
              const raw = decodeURIComponent(location.hash.slice(1));
              if (raw) document.querySelector('#out').insertAdjacentHTML('beforeend', raw);
            </script>""")
        elif parsed.path == "/dom-storage":
            self.respond("""<main id='out'></main><script>
              const value = localStorage.getItem('xss');
              if (value) document.querySelector('#out').innerHTML = value;
            </script>""")
        elif parsed.path == "/dom-session-storage":
            self.respond("""<main id='out'></main><script>
              const value = sessionStorage.getItem('xss');
              if (value) document.querySelector('#out').outerHTML = value;
            </script>""")
        elif parsed.path == "/dom-window-name":
            self.respond("""<main id='out'></main><script>
              if (window.name) document.querySelector('#out').innerHTML = window.name;
            </script>""")
        elif parsed.path == "/dom-message":
            self.respond("""<main id='out'></main><script>
              addEventListener('message', event => {
                document.querySelector('#out').innerHTML = event.data;
              });
            </script>""")
        elif parsed.path == "/dom-message-checked":
            # Negative control: origin-checked listener — a spoofed
            # cross-origin MessageEvent must be rejected.
            self.respond("""<main id='out'></main><script>
              addEventListener('message', event => {
                if (event.origin !== location.origin) return;
                document.querySelector('#out').innerHTML = event.data;
              });
            </script>""")
        elif parsed.path == "/dom-paste":
            self.respond("""<main id='out' tabindex='0'></main><script>
              document.addEventListener('paste', event => {
                const html = event.clipboardData && event.clipboardData.getData('text/html');
                if (html) document.querySelector('#out').innerHTML = html;
              });
            </script>""")
        elif parsed.path == "/clobber":
            # DOM-clobbering sink: page loads a script from a read-but-never
            # assigned global chain (window.mGlobals.nuanceLaunchJS).
            self.respond(
                f"<div id='slot'>{value}</div><script>"
                "window.addEventListener('load', function () {"
                "var s = document.createElement('script');"
                "s.src = window.mGlobals && window.mGlobals.nuanceLaunchJS;"
                "if (s.src) (document.head || document.documentElement).appendChild(s);"
                "});"
                "</script>"
            )
        elif parsed.path == "/api/jsonp":
            callback = parse_qs(parsed.query, keep_blank_values=True).get("callback", [""])[0]
            self.respond(
                f"{callback}({json.dumps({'ok': True})});",
                content_type="application/javascript; charset=utf-8",
            )
        elif parsed.path == "/csp-gadget-loader.js":
            self.respond(
                "const cb = new URLSearchParams(location.search).get('cb');"
                "const s = document.createElement('script');"
                "s.src = '/api/jsonp?callback=' + encodeURIComponent(cb || '');"
                "document.body.appendChild(s);",
                content_type="application/javascript; charset=utf-8",
            )
        elif parsed.path == "/csp-gadget":
            self.respond(
                "<main id='out'></main><script src=\"/csp-gadget-loader.js\"></script>",
                headers={"Content-Security-Policy": "script-src 'self'"},
            )
        elif parsed.path == "/dom-sanitized":
            # Negative control: the tainted value is rendered as text, never HTML.
            self.respond("""<main id='out'></main><script>
              const value = new URLSearchParams(location.search).get('q');
              if (value) document.querySelector('#out').textContent = value;
            </script>""")
        elif parsed.path == "/stored":
            rendered = "".join(f"<li>{item}</li>" for item in STORED)
            self.respond(f"<form method='post'><input name='comment'><button>Save</button></form><ul>{rendered}</ul>")
        elif parsed.path == "/auth":
            if "benchmark_session=authorized" not in self.headers.get("Cookie", ""):
                self.respond("<h1>Login required</h1>", 401)
            else:
                self.respond("<h1>Authenticated route</h1><a href='/auth/search?q=hello'>search</a>")
        elif parsed.path == "/auth/search":
            if "benchmark_session=authorized" not in self.headers.get("Cookie", ""):
                self.respond("<h1>Login required</h1>", 401)
            else:
                self.respond(f"<main>{value}</main>")
        elif parsed.path.rstrip("/") == "/api/search":
            self.respond(json.dumps({"q": value}), content_type="application/json")
        elif parsed.path.rstrip("/") == "/forbidden" or "forbidden" in parsed.path:
            route = parsed.path.rstrip("/") or "/"
            if not self.bypassed(self.path):
                self.respond("<h1>Access denied</h1><p>Administrators only.</p>", 403)
            elif route == "/forbidden/search":
                self.respond(f"<main>Search result: {value}</main>")
            else:
                self.respond(
                    "<h1>Administrative console</h1>"
                    "<form method='get' action='/forbidden/search'>"
                    "<input name='q' value='hello'><button>Search</button></form>"
                    "<a href='/forbidden/search?q=hello'>search</a>"
                )
        else:
            self.respond("Not found", 404)

    def _parse_multipart(self) -> tuple[dict, dict]:
        """Minimal multipart/form-data parser for the upload fixture."""
        import re as _re

        fields: dict = {}
        files: dict = {}
        ctype = self.headers.get("Content-Type", "")
        boundary = ""
        for part in ctype.split(";"):
            part = part.strip()
            if part.startswith("boundary="):
                boundary = part[len("boundary="):].strip('"')
        try:
            length = min(1_000_000, max(0, int(self.headers.get("Content-Length", "0"))))
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        if not boundary:
            return fields, files
        for chunk in body.split(("--" + boundary).encode()):
            if b"\r\n\r\n" not in chunk:
                continue
            head, _, data = chunk.partition(b"\r\n\r\n")
            if data.endswith(b"\r\n"):
                data = data[:-2]
            head_text = head.decode("utf-8", "replace")
            name_match = _re.search(r'name="([^"]+)"', head_text)
            if not name_match:
                continue
            filename_match = _re.search(r'filename="([^"]*)"', head_text)
            if filename_match and filename_match.group(1):
                ct_match = _re.search(r"Content-Type:\s*([^\r\n]+)", head_text, _re.I)
                files[name_match.group(1)] = (
                    filename_match.group(1),
                    data,
                    ct_match.group(1).strip() if ct_match else "",
                )
            else:
                fields[name_match.group(1)] = data.decode("utf-8", "replace")
        return fields, files

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path == "/upload":
            _fields, files = self._parse_multipart()
            for _field, (filename, data, declared) in files.items():
                safe_name = filename.replace("/", "_").replace("\\", "_")
                if safe_name:
                    UPLOADS[safe_name] = (data, declared)
            links = "".join(
                f"<li><a href='/uploads/{name}'>{name}</a></li>" for name in UPLOADS
            )
            self.respond(f"<p>Uploaded</p><ul>{links}</ul>")
            return
        if path.rstrip("/") not in ("/stored", "/stored-print", "/blind-store"):
            self.respond("Not found", 404)
            return
        try:
            length = min(16_384, max(0, int(self.headers.get("Content-Length", "0"))))
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            comment = form.get("comment", [""])[0]
            if comment:
                STORED.append(comment[:2000])
        except (ValueError, OSError):
            self.respond("Bad request", 400)
            return
        self.send_response(303)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main() -> None:

    port = int(os.environ.get("XOXSS_BENCH_PORT", "8765"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Local XSS benchmark at http://127.0.0.1:{port}/ (Ctrl+C to stop)")
    print("Auth fixture cookie: benchmark_session=authorized")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
