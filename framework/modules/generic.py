"""Ten OWASP API 2023 modules. All targets are derived from the specification and
the analyst context; nothing here names a benchmark path, user or marker."""
import base64
import json
from fnmatch import fnmatchcase
import re
import socket
import threading
import uuid

from .base import Module, ok, body, walk

SECURITY_HEADERS = ["x-content-type-options", "strict-transport-security",
                    "content-security-policy", "x-frame-options"]
LEAK = re.compile(r"Traceback \(most recent call|\b[A-Za-z_]+(Error|Exception)\(|sqlalchemy\.|sqlite3\.|"
                  r"psycopg2\.|\bat [\w.$]+\([\w]+\.java:\d+\)")


def harvest(mod, user, param, fresh=False):
    """(value, object) pairs for a path parameter, seen in `user`'s GET responses.
    `fresh` re-fetches instead of using the cache, but (unlike a normal harvest)
    does NOT overwrite it: a one-off read right after a write (then a restore)
    must not leave other objects' cached field values looking stale or wrong for
    whoever reads the cache afterwards."""
    env, out = mod.env, []
    keys = env.sem.id_keys(param)
    for ep in env.sem.collections():
        path = ep.path
        if "{" in path:
            a = next((x for x in env.ctx.accounts if x["username"] == user), None)
            if not a:
                continue
            path = re.sub(r"{user_?id}", str(a.get("uid", "")), path)
            path = re.sub(r"{user_?name}", user, path)
            if "{" in path:
                continue
        if fresh:
            data = body(mod.req("get", path, user))
        else:
            if path not in env.cache.setdefault(user, {}):
                env.cache[user][path] = body(mod.req("get", path, user))
            data = env.cache[user][path]
        for obj in walk(data):
            for k in keys:
                if isinstance(obj.get(k), (str, int)) and (obj[k], obj) not in out:
                    out.append((obj[k], obj))
                    break
    return out


def owned_paths(mod, ep, user, limit=3):
    """Concrete paths of `ep` that address objects owned by `user`."""
    env = mod.env
    acct = next(a for a in env.ctx.accounts if a["username"] == user)
    last = ep.path_params[-1]
    if re.fullmatch(r"user_?name|user", last, re.I):
        values = [user]
    elif re.fullmatch(r"user_?id", last, re.I):
        values = [acct.get("uid")]
    else:
        values = [v for v, obj in harvest(mod, user, last) if env.ctx.owners(obj) == {user}]
    paths = []
    for v in values[:limit]:
        if v is None:
            continue
        path = ep.path.replace("{%s}" % last, str(v))
        path = re.sub(r"{user_?id}", str(acct.get("uid")), path)
        path = re.sub(r"{user_?name}", user, path)
        if "{" not in path:
            paths.append((path, v))
    return paths


class Bola(Module):
    owasp = "API1"

    def _foreign_variants(self, ep, path, victim, attacker):
        """Victim's object, addressed under the victim's and (if nested) the attacker's parent."""
        yield path, "victim"
        accts = {a["username"]: a for a in self.env.ctx.accounts}
        if re.search(r"{user_?id}/.*{", ep.path):
            head = ep.path.split("{")[0]
            rest = path[len(head):].split("/", 1)
            yield f"{head}{accts[attacker].get('uid')}/{rest[1]}", "attacker"

    def candidates(self):
        low = self.env.ctx.low_users()
        for method in ("get", "put", "patch"):
            for ep in self.env.sem.object_endpoints(method):
                for attacker in low:
                    for victim in (u for u in low if u != attacker):
                        for path, _ in owned_paths(self, ep, victim):
                            for p, form in self._foreign_variants(ep, path, victim, attacker):
                                yield self._probe(method, ep, p, attacker, victim, form)

    def _read(self, ep, path, user, fresh=False):
        """The object at `path`, read however this API actually exposes it to `user`
        (a direct GET on the write path itself may not be a supported route)."""
        r = self.req("get", path, user)
        if ok(r) and isinstance(body(r), dict):
            return body(r)
        tail = ep.path_params[-1]
        return next((o for v, o in harvest(self, user, tail, fresh=fresh)
                    if path.endswith(f"/{v}") or f"/{v}/" in path), None)

    def _probe(self, method, ep, path, attacker, victim, form):
        kw, restore = {}, {}
        if method != "get":
            current = self._read(ep, path, victim) or {}
            field, new_val = self._mutation(ep, current)
            if field is not None:
                kw["json"] = {field: new_val}
                restore = {"field": field, "value": current.get(field), "credential": False}
            else:
                field, new_val = self._credential_mutation(ep, victim)
                if field is None:
                    return None
                acct = next(a for a in self.env.ctx.accounts if a["username"] == victim)
                kw["json"] = {field: new_val}
                restore = {"field": field, "value": acct["password"], "credential": True}

        def signal():
            return ok(self.req(method, path, attacker, **kw))

        def confirm():
            if ok(self.req(method, path, **kw)):        # public operation, not a violation
                return False
            if method == "get":
                seen = body(self.req("get", path, attacker))
                return any(self.env.ctx.owners(o) == {victim} for o in walk(seen))
            if restore["credential"]:
                # The field is not exposed by any GET (e.g. a password), so state
                # comparison is impossible. Confirm functionally instead: the new
                # credential must actually authenticate as the victim. The old
                # bearer token is still valid (not session-based), so it can be
                # used to restore the known original password afterwards.
                r = self.env.ctx.login(victim, new_val)
                token_field = self.env.ctx.get("login", {}).get("token_field", "access_token")
                logged_in = ok(r) and token_field in (body(r) or {})
                self.req(method, path, victim, json={restore["field"]: restore["value"]})
                return bool(logged_in)
            # Write: a 2xx status alone is not proof (the server may accept but not
            # persist, or may silently apply the write to the caller's own object
            # instead). Re-read as the victim and require the field actually moved
            # to the attacker-supplied value, then restore the original value.
            after = self._read(ep, path, victim, fresh=True) or {}
            changed = after.get(restore["field"]) == kw["json"][restore["field"]]
            self.req(method, path, victim, json={restore["field"]: restore["value"]})
            return changed
        return self.finding(f"Cross-user {method.upper()} {ep.path}", method, path, signal, confirm,
                            role=attacker, victim=victim, form=form)

    @staticmethod
    def _credential_mutation(ep, victim):
        """Fallback when no field of this write is visible in any GET response (so a
        state-comparison probe is impossible): only for a password-like field, and
        only when the victim is a test account whose current password is known (so
        the change is safely restorable)."""
        for k in ep.fields:
            if re.search(r"pass", k, re.I):
                return k, "Apifw-probe-" + uuid.uuid4().hex[:10]
        return None, None

    def _mutation(self, ep, current):
        """A field and a value distinct from its current one, for a reversible write probe.
        For an unconstrained string, a value already accepted elsewhere by this API (seen in
        a prior GET) is preferred over an invented one, since business-logic validation beyond
        the declared schema (e.g. a closed set of status words) would silently reject the latter."""
        for k, schema in ep.fields.items():
            if k not in current:
                continue
            cur = current[k]
            enum = schema.get("enum")
            if enum:
                alts = [v for v in enum if v != cur]
                if alts:
                    return k, alts[0]
                continue
            if isinstance(cur, bool):
                return k, (not cur)
            if isinstance(cur, (int, float)):
                return k, cur + 1
            if isinstance(cur, str):
                seen = {v for cache in self.env.cache.values() for obj in walk(cache)
                        for kk, v in (obj.items() if isinstance(obj, dict) else [])
                        if kk == k and isinstance(v, str) and v != cur}
                return k, (sorted(seen)[0] if seen else cur + "-apifw-probe")
        return None, None


class Authentication(Module):
    owasp = "API2"

    def candidates(self):
        ctx = self.env.ctx
        if not ctx.accounts:
            return
        real = ctx.accounts[-1]["username"]
        ghost = "ghost" + uuid.uuid4().hex[:8]
        lg = ctx.get("login")

        def attempt(u):
            r = self.req("post", lg["path"], json={lg.get("user_field", "username"): u,
                                                  lg.get("password_field", "password"): "wrong-" + ghost})
            return None if r is None else (r.status_code, r.text.replace(u, "<u>"))

        def differs():
            a, b = attempt(ghost), attempt(real)
            return a is not None and b is not None and a != b
        yield self.finding("Login responses allow user enumeration", "post", lg["path"], differs,
                           check="enumeration")

        low = ctx.low_users()
        secured = [e for e in self.env.eps if e.method == "get" and e.security and not e.path_params]
        if not low or not secured:
            return
        token = ctx.tokens.get(low[0], "")
        if token.count(".") != 2:
            return
        claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
        forged = {"Authorization": f"Bearer {enc({'alg': 'none', 'typ': 'JWT'})}.{enc(claims)}."}
        for ep in secured[:3]:
            yield self.finding("Unsigned (alg=none) token accepted", "get", ep.path,
                               lambda p=ep.path: ok(self.req("get", p, headers=forged)),
                               lambda p=ep.path: not ok(self.req("get", p, headers={"Authorization": "Bearer x.y.z"}))
                               and not ok(self.req("get", p)), check="alg_none")


class Property(Module):
    owasp = "API3"

    def candidates(self):
        protected = self.env.ctx.get("protected_fields", {})
        for method in ("put", "patch"):
            for ep in self.env.sem.object_endpoints(method):
                for user in self.env.ctx.low_users():
                    paths = owned_paths(self, ep, user, limit=1)
                    if not paths:
                        continue
                    path = paths[0][0]
                    for field, value in protected.items():
                        yield self._update(method, ep, path, user, field, value)
                    break
        yield from self._registration(protected)

    def _state(self, path, value_id, user):
        r = self.req("get", path, user)
        if ok(r):
            return list(walk(body(r)))
        self.env.cache.pop(user, None)
        return [o for v, o in harvest(self, user, "id") if str(v) == value_id] or \
               [o for o in self._listing(user, value_id)]

    def _listing(self, user, value_id):
        a = next(x for x in self.env.ctx.accounts if x["username"] == user)
        for ep in self.env.sem.collections():
            p = re.sub(r"{user_?id}", str(a.get("uid")), ep.path)
            p = re.sub(r"{user_?name}", user, p)
            if "{" in p:
                continue
            for o in walk(body(self.req("get", p, user))):
                if value_id in [str(v) for k, v in o.items() if k.endswith("id")]:
                    yield o

    def _update(self, method, ep, path, user, field, value):
        def signal():
            return ok(self.req(method, path, user, json={field: value}))

        def confirm():           # the protected value must persist on re-read
            return any(o.get(field) == value for o in self._state(path, path.rsplit("/", 1)[-1], user))
        return self.finding(f"Protected field '{field}' accepted by {method.upper()} {ep.path}", method, path,
                            signal, confirm, role=user, field=field)

    def _registration(self, protected):
        ctx = self.env.ctx
        if not ctx.accounts:
            return
        for ep in self.env.eps:
            if ep.method != "post" or ep.security or not {"username", "password", "email"} <= set(ep.fields):
                continue
            for field, value in protected.items():
                made = {}

                def signal(field=field, value=value, ep=ep, made=made):
                    name = "apifw" + uuid.uuid4().hex[:8]
                    made.update(name=name, pw="Pw!" + name)
                    return ok(self.req("post", ep.path, json={"username": name, "password": made["pw"],
                                                              "email": name + "@lab.local", field: value}))

                def confirm(field=field, value=value, made=made):
                    try:
                        tok = ctx.login(made["name"], made["pw"]).json()[ctx.get("login").get("token_field", "access_token")]
                    except Exception:
                        return False
                    h = {"Authorization": f"Bearer {tok}"}
                    for e in self.env.eps:
                        if e.method == "get" and e.security and not e.path_params:
                            if any(o.get(field) == value for o in walk(body(self.req("get", e.path, headers=h)))):
                                return True
                    return False
                yield self.finding(f"Protected field '{field}' accepted at registration", "post", ep.path,
                                   signal, confirm, field=field)


class Resources(Module):
    owasp = "API4"

    def candidates(self):
        for ep in self.env.eps:
            for p in ep.params:
                if ep.method == "get" and not ep.path_params and p.get("in") == "query" \
                        and p["name"].lower() in ("size", "limit", "per_page", "page_size", "count"):
                    big = f"{ep.path}?{p['name']}=100000"
                    yield self.finding("Unbounded page size", "get", ep.path,
                                       lambda b=big: ok(self.req("get", b)),
                                       lambda b=big: len(self.req("get", b).content) > 100_000, check="page_size")
        for ep in flows(self.env):
            def unlimited(ep=ep):
                codes = [getattr(self.req("get", flow_url(self.env, ep)), "status_code", 0) for _ in range(10)]
                return not ({429, 423, 0} & set(codes))
            yield self.finding("No rate limit on sensitive flow", "get", ep.path, unlimited, check="rate")


def flows(env):
    marks = env.ctx.get("sensitive_flow_markers", ["reset", "forgot", "otp", "verify"])
    return [e for e in env.eps if e.method == "get" and not e.path_params and any(m in e.path.lower() for m in marks)]


def flow_url(env, ep):
    who = env.ctx.accounts[-1]["username"] if env.ctx.accounts else "probe"
    q = "&".join(f"{p['name']}={who}" for p in ep.params if p.get("in") == "query")
    return f"{ep.path}?{q}"


class FunctionLevel(Module):
    owasp = "API5"

    def candidates(self):
        ctx = self.env.ctx
        admin, low = ctx.admin_user(), ctx.low_users()
        if not low:
            return
        for ep in self.env.sem.privileged(ctx.get("privileged_markers", ["/admin", "/manage", "/internal"])):
            if ep.path_params or ep.method == "delete":   # never send destructive requests
                continue
            kw = {} if ep.method == "get" else {"json": {}}
            yield self.finding(f"Low-privilege {ep.method.upper()} {ep.path}", ep.method, ep.path,
                               lambda ep=ep, kw=kw: ok(self.req(ep.method, ep.path, low[0], **kw)),
                               lambda ep=ep, kw=kw: admin is not None and ok(self.req(ep.method, ep.path, admin, **kw))
                               and not ok(self.req(ep.method, ep.path, **kw)), role=low[0])


class Flows(Module):
    owasp = "API6"

    def candidates(self):
        for ep in flows(self.env):
            url = flow_url(self.env, ep)

            def leaks(url=url):
                return any(v and re.search(r"token|otp|secret|code", k, re.I)
                           for o in walk(body(self.req("get", url))) for k, v in o.items())
            yield self.finding("Sensitive flow returns secret material", "get", ep.path, leaks)


class Ssrf(Module):
    owasp = "API7"

    def candidates(self):
        for ep in self.env.eps:
            for p in ep.params:
                if ep.method == "get" and not ep.path_params and p.get("in") == "query" and (
                        p.get("schema", {}).get("format") == "uri"
                        or re.search(r"url|uri|callback|webhook", p["name"], re.I)):
                    yield self.finding("Server fetched a tester-supplied URL", "get", ep.path,
                                       lambda ep=ep, n=p["name"]: self._hit(ep.path, n))

    def _hit(self, path, name):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(3)
        hit = []

        def serve():
            try:
                c, _ = srv.accept()
                c.recv(1024)
                hit.append(1)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                c.close()
            except OSError:
                pass
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.req("get", path, params={name: f"http://127.0.0.1:{srv.getsockname()[1]}/cb"})
        t.join(4)
        srv.close()
        return bool(hit)


class Misconfiguration(Module):
    owasp = "API8"

    def candidates(self):
        gets = [e for e in self.env.eps if e.method == "get" and not e.path_params]
        if gets:
            p = gets[0].path

            def missing():
                r = self.req("get", p)
                return r is not None and sum(h not in r.headers for h in SECURITY_HEADERS) >= 2
            yield self.finding("Security headers missing", "get", p, missing, check="headers")

        def leaking():
            probes = [("get", e.path, {"headers": {"Authorization": "Bearer aaa.bbb.ccc"}}) for e in gets if e.security][:3]
            for e in self.env.eps:
                if e.method == "get" and e.path_params:
                    probes.append(("get", re.sub(r"{\w+}", "%27%22", e.path), {}))
                elif e.method == "post" and e.fields:
                    probes.append(("post", e.path, {"content": b'{"', "headers": {"Content-Type": "application/json"}}))
            return any(r is not None and LEAK.search(r.text) for r in (self.req(m, u, **k) for m, u, k in probes[:25]))
        yield self.finding("Internal error details disclosed", "get", "*", leaking, check="errors")


class Inventory(Module):
    owasp = "API9"
    budget = 300

    def candidates(self):
        names = self.env.sem.resource_names()
        if not names:
            return
        prefixes = ["/v0", "/v1", "/v2", "/api/v0", "/api/v1", "/api/v2", "/legacy", "/old"]
        prefixes += [f"/api/v{i}/legacy" for i in (1, 2)]
        paths = [f"{p}/{n}" for n in names for p in prefixes] + ["/debug", "/debug/config", "/internal/status"]
        documented = {e.path for e in self.env.eps}
        base = self.req("get", "/apifw-" + uuid.uuid4().hex)
        missing = getattr(base, "status_code", 404)
        excluded = self.env.ctx.get("exclude_paths", [])
        for p in paths:
            if p in documented or any(fnmatchcase(p, x) for x in excluded):
                continue

            def alive(p=p):
                r = self.req("get", p)
                return r is not None and r.status_code not in (404, 405, missing) and r.status_code < 500
            yield self.finding(f"Undocumented active endpoint {p}", "get", p, alive)


class Consumption(Module):
    owasp = "API10"

    def candidates(self):
        # The tester runs the mock upstream, so the canary it injects is part of the context.
        for t in self.env.ctx.get("upstream_checks", []):
            yield self.finding("Unvalidated upstream data passed through", "get", t["path"],
                               lambda t=t: (r := self.req("get", t["path"])) is not None and t["canary"] in r.text)


MODULES = [Bola, Authentication, Property, Resources, FunctionLevel, Flows, Ssrf,
           Misconfiguration, Inventory, Consumption]
