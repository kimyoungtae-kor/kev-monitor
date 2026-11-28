"""Dependency-free local HTTP API. Use --no-auto for isolated replay QA."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

from kev_core import FixtureLibrary, Monitor, Store, ValidationError, load_json, synthetic_scope
from kev_features import SnapshotMismatchError, compare_snapshots, parse_changes_query

ROOT = Path(__file__).resolve().parent
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/index.html": ("index.html", "text/html; charset=utf-8"),
          "/styles.css": ("styles.css", "text/css; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/favicon.svg": ("favicon.svg", "image/svg+xml")}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "KEVMonitor"
    sys_version = ""

    @property
    def monitor(self):
        return self.server.monitor

    def log_message(self, *_args):
        pass

    def send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8", *, filename: str | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Connection", "close")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, value, status=200):
        self.send(status, json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode())

    def error(self, status=400, message="요청 형식을 확인해 주세요."):
        self.json({"error": {"code": "not_found" if status == 404 else "invalid_request" if status < 500 else "server_error", "message": message}}, status)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        try:
            parsed = urlsplit(self.path)
            path, query = parsed.path, parse_qs(parsed.query, keep_blank_values=True)
            if path == "/healthz":
                self.send(200, b"ok\n", "text/plain; charset=utf-8")
            elif path in STATIC:
                filename, mime = STATIC[path]
                file = ROOT / "web" / filename
                if not file.is_file() or file.is_symlink():
                    self.error(404, "파일을 찾지 못했습니다.")
                else:
                    self.send(200, file.read_bytes(), mime)
            elif path == "/api/state":
                self.json(self.monitor.state())
            elif path == "/api/lab/state":
                self.json(self.monitor.store.state(self.session(query)))
            elif path == "/api/lab/fixtures":
                self.json({"fixtures": self.monitor.fixtures.list(), "contract_version": "1.1.0"})
            elif path == "/api/vulnerabilities":
                self.vulnerabilities(query)
            elif path == "/api/changes":
                self.changes(query)
            elif match := re.fullmatch(r"/api/snapshots/([1-9][0-9]{0,15})(/raw)?", path):
                snapshot = self.monitor.store.snapshot(int(match[1]))
                if snapshot is None:
                    self.error(404, "해당 실제 수집 버전을 찾지 못했습니다.")
                elif match[2]:
                    self.send(200, snapshot["raw"], filename=f'kev-snapshot-{snapshot["id"]}.json')
                else:
                    self.json({key: value for key, value in snapshot.items() if key != "raw"})
            else:
                self.error(404, "요청한 경로가 없습니다.")
        except ValidationError as exc:
            self.error(400, str(exc))
        except (ValueError, TypeError):
            self.error()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self.error(500, "요청을 처리하지 못했습니다. 기존 저장값은 유지됩니다.")

    def session(self, query):
        if len(query.get("session", [])) != 1:
            raise ValidationError("합성 세션 UUID가 필요합니다.")
        return synthetic_scope(query["session"][0])

    def drain_rejected_body(self):
        """Avoid a reset hiding a small rejection response, without waiting on
        unbounded, chunked, already consumed or slow request bodies.
        """
        lengths = self.headers.get_all("Content-Length", [])
        if (getattr(self, "_body_read", False) or "Transfer-Encoding" in self.headers or len(lengths) != 1):
            return
        length = lengths[0]
        if len(length) > 4 or not length.isascii() or not length.isdigit() or not 0 < int(length) <= 4097:
            return
        self._body_read = True
        try:
            previous_timeout = self.connection.gettimeout()
        except OSError:
            return
        try:
            self.connection.settimeout(0.2)
            self.rfile.read(int(length))
        except (OSError, ValueError):
            pass
        finally:
            try:
                self.connection.settimeout(previous_timeout)
            except OSError:
                pass

    def body(self):
        origin = self.headers.get("Origin")
        if origin:
            given = urlsplit(origin)
            if given.scheme not in ("http", "https") or given.netloc.lower() != (self.headers.get("Host") or "").lower() or given.path not in ("", "/") or given.query or given.fragment or given.username or given.password:
                raise PermissionError
        if self.headers.get("Sec-Fetch-Site") not in (None, "none", "same-origin"):
            raise PermissionError
        if self.headers.get("Transfer-Encoding"):
            raise ValidationError("지원하지 않는 요청 전송 형식입니다.")
        if self.headers.get_content_type() != "application/json":
            raise ValidationError("변경 요청은 JSON 형식이어야 합니다.")
        length = self.headers.get("Content-Length")
        if not length or not length.isascii() or not length.isdigit() or not 0 < int(length) <= 4096:
            raise ValidationError("JSON 요청은4096bytes이하여야 합니다.")
        self._body_read = True
        value = load_json(self.rfile.read(int(length)))
        if not isinstance(value, dict):
            raise ValidationError("JSON 객체가 필요합니다.")
        return value

    def do_POST(self):
        self._body_read = False
        try:
            parsed = urlsplit(self.path)
            query, value = parse_qs(parsed.query, keep_blank_values=True), self.body()
            if parsed.path == "/api/collect":
                if value:
                    raise ValidationError("실제 조회의 URL과 시각은 서버에서 정합니다.")
                self.json(self.monitor.collect())
            elif parsed.path in ("/api/lab/reset", "/api/lab/replay", "/api/lab/retry"):
                scope = self.session(query)
                session = scope[4:]
                if parsed.path == "/api/lab/replay":
                    if set(value) != {"fixture_id"} or not isinstance(value["fixture_id"], str):
                        raise ValidationError("합성 자료 식별자 하나가 필요합니다.")
                    self.json(self.monitor.replay(session, value["fixture_id"]))
                else:
                    if value:
                        raise ValidationError("빈 JSON 객체가 필요합니다.")
                    if parsed.path.endswith("/reset"):
                        self.monitor.store.reset(scope)
                        self.json(self.monitor.store.state(scope))
                    else:
                        self.json(self.monitor.replay(session, "T04-RECOVER-D2"))
            else:
                self.error(404, "변경할 수 없는 경로입니다.")
        except PermissionError:
            self.drain_rejected_body()
            self.error(403, "동일 출처의 화면에서 요청해 주세요.")
        except ValidationError as exc:
            self.drain_rejected_body()
            self.error(400, str(exc))
        except (ValueError, TypeError):
            self.drain_rejected_body()
            self.error()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self.error(500, "요청을 처리하지 못했습니다. 기존 저장값을 확인해 주세요.")

    def vulnerabilities(self, query):
        def one(key, default=""):
            values = query.get(key, [default])
            if len(values) != 1:
                raise ValidationError("검색 조건이 중복됐습니다.")
            return values[0]
        search, vendor, ransomware = one("q").casefold(), one("vendor"), one("ransomware")
        if len(search) > 200 or len(vendor) > 200:
            raise ValidationError("검색어가 너무 깁니다.")
        if ransomware not in ("", "Known", "Unknown"):
            raise ValidationError("랜섬웨어 관측 분류가 올바르지 않습니다.")
        try:
            page, limit = int(one("page", "1")), int(one("limit", "20"))
            if not 1 <= page <= 100000 or not 1 <= limit <= 100:
                raise ValueError
        except ValueError as exc:
            raise ValidationError("페이지/표시 개수가 올바르지 않습니다.") from exc
        state = self.monitor.state()
        snapshot_id = state["daily"][-1]["snapshot_id"] if state["daily"] else None
        snapshot = self.monitor.store.snapshot(snapshot_id) if snapshot_id else None
        catalog = load_json(snapshot["raw"]) if snapshot else {}
        items = catalog.get("vulnerabilities", [])
        vendors = sorted({item["vendorProject"] for item in items}, key=str.casefold)
        filtered = [item for item in items if (not vendor or item["vendorProject"] == vendor) and
                    (not ransomware or item.get("knownRansomwareCampaignUse") == ransomware) and
                    (not search or search in " ".join(item[key] for key in ("cveID", "vendorProject", "product", "vulnerabilityName")).casefold())]
        filtered.sort(key=lambda item: (item["dateAdded"], item["cveID"]), reverse=True)
        self.json({"items": filtered[(page - 1) * limit:page * limit], "total": len(filtered), "page": page,
                   "pages": (len(filtered) + limit - 1) // limit, "vendors": vendors,
                   "catalog_version": catalog.get("catalogVersion"), "snapshot_id": snapshot_id})

    def changes(self, query):
        options = parse_changes_query(query)
        before = self.monitor.store.snapshot(options.pop("before"))
        after = self.monitor.store.snapshot(options.pop("after"))
        if before is None or after is None:
            self.error(404, "비교할 실제 수집 버전을 찾지 못했습니다.")
            return
        try:
            self.json(compare_snapshots(before, after, **options))
        except SnapshotMismatchError as exc:
            self.error(422, str(exc))


class Server(ThreadingHTTPServer):
    daemon_threads = True


def make_server(host="127.0.0.1", port=4184, database=None, *, no_auto=False, interval=3600, monitor=None):
    monitor = monitor or Monitor(Store(database or ROOT / "data" / "kev.sqlite3"), interval=interval, enabled=not no_auto)
    server = Server((host, port), Handler)
    server.monitor = monitor
    return server


def main():
    parser = argparse.ArgumentParser(description="KEV Monitor local prototype")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4184)
    parser.add_argument("--db", default=str(ROOT / "data" / "kev.sqlite3"))
    parser.add_argument("--no-auto", action="store_true")
    parser.add_argument("--interval", "--interval-seconds", type=int, default=3600)
    args = parser.parse_args()
    if args.port in {4173, 4174, 4180} or not 1 <= args.port <= 65535 or args.interval < 30:
        parser.error("보호된 기존 포트는 사용할 수 없고 수집 간격은30초 이상이어야 합니다.")
    try:
        server = make_server(args.host, args.port, args.db, no_auto=args.no_auto, interval=args.interval)
    except Exception:
        parser.exit(1, "서버를 열지 못했습니다. 포트·저장 위치·공식 자료를 확인하세요.\n")
    print(f"KEV Monitor: http://{args.host}:{args.port}/ (auto={'off' if args.no_auto else 'on'})", flush=True)
    server.monitor.start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.monitor.stop()
        server.server_close()


if __name__ == "__main__":
    main()
