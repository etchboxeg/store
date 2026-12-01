/*
  خادم الشركة — Cloudflare Worker + قاعدة D1
  المطلوب: ربط قاعدة D1 باسم DB، ومتغير سري باسم TOKEN (مفتاح الشركة).
  يخزّن لكل فرع قاعدة بياناته (فواتير، أصناف، عملاء، خزينة...)، والمستخدمين وفروعهم،
  ومخزون الفروع للبحث، والتحويلات بينها. الدخول بالاسم والرقم السري، وكل مستخدم يرى فرعه فقط.
*/
const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS branches(id TEXT PRIMARY KEY,name TEXT,items TEXT,upd INTEGER)",
  "CREATE TABLE IF NOT EXISTS transfers(id TEXT PRIMARY KEY,from_id TEXT,from_name TEXT,to_id TEXT,to_name TEXT,w INTEGER,date INTEGER,status TEXT,it TEXT,rdate INTEGER,upd INTEGER)",
  "CREATE INDEX IF NOT EXISTS tr_upd ON transfers(upd)",
  "CREATE TABLE IF NOT EXISTS recs(ns TEXT,c TEXT,id TEXT,data TEXT,del INTEGER DEFAULT 0,upd INTEGER,PRIMARY KEY(ns,c,id))",
  "CREATE INDEX IF NOT EXISTS recs_upd ON recs(ns,upd)",
  "CREATE TABLE IF NOT EXISTS stock(ns TEXT,id TEXT,w INTEGER,q REAL,PRIMARY KEY(ns,id,w))",
  "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT,full TEXT,phone TEXT,salt TEXT,pw TEXT,role TEXT,branch TEXT,perms TEXT,off INTEGER DEFAULT 0,upd INTEGER)",
  "CREATE TABLE IF NOT EXISTS brs(id TEXT PRIMARY KEY,name TEXT,upd INTEGER)",
  "CREATE TABLE IF NOT EXISTS fails(k TEXT PRIMARY KEY,n INTEGER,t INTEGER)"
];
let ready = false;
const okNs = s => /^[\w-]{1,40}$/.test(String(s)) ? String(s) : "main";
const okId = s => /^[\w-]{1,64}$/.test(String(s));
const COLS = /^(items|pt|inv|cash|att|pj|xl|cl|rj|pd|meta)$/;
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Allow-Methods": "GET,PUT,POST,OPTIONS",
  "Access-Control-Max-Age": "86400"
};
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, "Content-Type": "application/json; charset=utf-8" } });
const tr = r => ({ id: r.id, from: r.from_id, fromName: r.from_name, to: r.to_id, toName: r.to_name, w: r.w, date: r.date, status: r.status, it: JSON.parse(r.it), rdate: r.rdate, upd: r.upd });
const getT = (env, id) => env.DB.prepare("SELECT * FROM transfers WHERE id=?1").bind(id).first();

/* التشفير والجلسات */
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const rid = () => hex(crypto.getRandomValues(new Uint8Array(8)));
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
const same = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
async function mkTok(env, u) {
  const p = b64u(enc.encode(JSON.stringify({ u: u.id, e: Date.now() + 30 * 864e5 })));
  return p + "." + await hmac(env.TOKEN + ":s", p);
}
async function chkTok(env, t) {
  const [p, s] = String(t).split(".");
  if (!p || !s || !same(await hmac(env.TOKEN + ":s", p), s)) return null;
  try { const o = JSON.parse(new TextDecoder().decode(unb64u(p))); return o.e > Date.now() ? o : null; } catch (e) { return null; }
}
const pub = (u, bn) => ({ id: u.id, n: u.name, full: u.full || "", phone: u.phone || "", a: u.role === "admin" ? 1 : 0, p: JSON.parse(u.perms || "[]"), off: u.off | 0, branch: u.branch, bn: bn || "" });
async function brList(env, A) {
  const r = A.adm ? await env.DB.prepare("SELECT id,name FROM brs ORDER BY name").all()
    : await env.DB.prepare("SELECT id,name FROM brs WHERE id=?1").bind(A.u.branch).all();
  return r.results;
}
async function brName(env, id) { const r = await env.DB.prepare("SELECT name FROM brs WHERE id=?1").bind(id).first(); return r ? r.name : ""; }

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    try {
      if (!env.TOKEN) return J({ error: "TOKEN is not set" }, 500);
      if (!ready) { await env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))); ready = true; }
      const u = new URL(req.url), p = u.pathname, m = req.method, now = Date.now();
      let x;

      /* تسجيل الدخول بالاسم والرقم السري (بدون مفتاح) */
      if (p === "/api/login" && m === "POST") {
        const b = await req.json(), name = String(b.name || "").trim().toLowerCase();
        const f = await env.DB.prepare("SELECT n,t FROM fails WHERE k=?1").bind(name).first();
        if (f && f.n >= 8 && now - f.t < 300000) return J({ error: "locked" }, 429);
        const row = await env.DB.prepare("SELECT * FROM users WHERE lower(name)=?1").bind(name).first();
        const ok = row && !row.off && same(await sha(row.salt + "|" + String(b.pw || "")), row.pw);
        if (!ok) {
          await env.DB.prepare("INSERT INTO fails(k,n,t) VALUES(?1,1,?2) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN ?2-t>300000 THEN 1 ELSE n+1 END,t=?2").bind(name, now).run();
          return J({ error: row && row.off ? "off" : "bad" }, 401);
        }
        await env.DB.prepare("DELETE FROM fails WHERE k=?1").bind(name).run();
        const A = { u: row, adm: row.role === "admin" };
        return J({ token: await mkTok(env, row), user: pub(row, await brName(env, row.branch)), bn: await brName(env, row.branch), branches: await brList(env, A) });
      }

      /* المصادقة: جلسة مستخدم، أو مفتاح الشركة (للإعداد الأول فقط) */
      const bearer = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/, "");
      let A = null;
      if (same(bearer, env.TOKEN)) A = { co: true };
      else {
        const t = await chkTok(env, bearer);
        if (t) { const row = await env.DB.prepare("SELECT * FROM users WHERE id=?1").bind(t.u).first(); if (row && !row.off) A = { u: row, adm: row.role === "admin" }; }
      }
      if (!A) return J({ error: "unauthorized" }, 401);
      let legacy = false;
      if (A.co) {
        const c = await env.DB.prepare("SELECT COUNT(*) n FROM users").first();
        legacy = c.n === 0;
        if (p === "/api/ping") return J({ ok: true, now, company: !legacy });
        if (p !== "/api/setup" && !legacy) return J({ error: "signin required" }, 401);
      }
      const nsOf = req0 => A.u ? (A.adm ? okNs(req0 || A.u.branch) : A.u.branch) : okNs(req0 || "main");

      if (p === "/api/ping") return J({ ok: true, now, company: true });

      /* الإعداد الأول: تحويل المستخدمين والفرع الحالي إلى حساب الشركة */
      if (p === "/api/setup" && m === "POST") {
        if (!A.co || !legacy) return J({ error: "already set up" }, 409);
        const b = await req.json(), br = b.branch || {}, us = b.users || [], ap = String(b.adminPw || "");
        const good = z => z && okId(z.id) && z.name && ((z.id === b.as && ap.length >= 4) || (/^[0-9a-f]{64}$/.test(String(z.pw)) && z.salt));
        const list = us.filter(good);
        const adm = list.find(z => (z.role === "admin" || z.id === b.as) && !z.off);
        if (!okId(br.id) || !br.name || !adm) return J({ error: "no admin" }, 400);
        const st = [env.DB.prepare("INSERT INTO brs(id,name,upd) VALUES(?1,?2,?3)").bind(br.id, String(br.name).slice(0, 80), now)];
        for (const z of list) {
          let salt = z.salt, pw = z.pw;
          if (z.id === b.as && ap.length >= 4) { salt = rid() + rid(); pw = await sha(salt + "|" + ap); }
          st.push(env.DB.prepare("INSERT OR IGNORE INTO users(id,name,full,phone,salt,pw,role,branch,perms,off,upd) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)")
            .bind(z.id, String(z.name).slice(0, 60), String(z.full || "").slice(0, 80), String(z.phone || "").slice(0, 30), salt, pw, (z.role === "admin" || z.id === b.as) ? "admin" : "user", br.id, JSON.stringify(z.perms || []), z.off ? 1 : 0, now));
        }
        await env.DB.batch(st);
        const as = list.find(z => z.id === b.as) || adm;
        const row = await env.DB.prepare("SELECT * FROM users WHERE id=?1").bind(as.id).first();
        const A2 = { u: row, adm: row.role === "admin" };
        return J({ ok: true, skipped: us.length - list.length, token: await mkTok(env, row), user: pub(row, br.name), bn: br.name, branches: await brList(env, A2) });
      }
      if (!A.u && !legacy) return J({ error: "unauthorized" }, 401);

      if (p === "/api/me" && m === "GET" && A.u) return J({ user: pub(A.u, await brName(env, A.u.branch)), branches: await brList(env, A) });

      /* إدارة المستخدمين والفروع (للمدير فقط) */
      if (p.startsWith("/api/admin/")) {
        if (!A.u || !A.adm) return J({ error: "forbidden" }, 403);
        const listAll = async () => {
          const us = await env.DB.prepare("SELECT * FROM users ORDER BY name").all(), bs = await env.DB.prepare("SELECT id,name FROM brs ORDER BY name").all();
          const nm = {}; bs.results.forEach(b => nm[b.id] = b.name);
          return { users: us.results.map(r => pub(r, nm[r.branch])), branches: bs.results };
        };
        if (p === "/api/admin/users" && m === "GET") return J(await listAll());
        if (p === "/api/admin/user" && m === "POST") {
          const b = await req.json(), name = String(b.name || "").trim();
          if (!name) return J({ error: "name required" }, 400);
          const dup = await env.DB.prepare("SELECT id FROM users WHERE lower(name)=?1").bind(name.toLowerCase()).first();
          if (dup && dup.id !== b.id) return J({ error: "name taken" }, 409);
          if (!(await env.DB.prepare("SELECT id FROM brs WHERE id=?1").bind(String(b.branch)).first())) return J({ error: "bad branch" }, 400);
          const role = b.role === "admin" ? "admin" : "user", perms = JSON.stringify(Array.isArray(b.perms) ? b.perms.filter(k => /^\w{1,20}$/.test(k)) : []);
          const old = b.id ? await env.DB.prepare("SELECT * FROM users WHERE id=?1").bind(b.id).first() : null;
          if (!old && String(b.pw || "").length < 4) return J({ error: "password required" }, 400);
          let salt = old ? old.salt : rid() + rid(), pw = old ? old.pw : "";
          if (b.pw) { salt = rid() + rid(); pw = await sha(salt + "|" + String(b.pw)); }
          const id = old ? old.id : rid();
          if (old && old.role === "admin" && (role !== "admin" || b.off)) {
            const c = await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND off=0 AND id<>?1").bind(id).first();
            if (!c.n) return J({ error: "last admin" }, 409);
          }
          await env.DB.prepare("INSERT INTO users(id,name,full,phone,salt,pw,role,branch,perms,off,upd) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(id) DO UPDATE SET name=?2,full=?3,phone=?4,salt=?5,pw=?6,role=?7,branch=?8,perms=?9,off=?10,upd=?11")
            .bind(id, name.slice(0, 60), String(b.full || "").slice(0, 80), String(b.phone || "").slice(0, 30), salt, pw, role, String(b.branch), perms, b.off ? 1 : 0, now).run();
          return J(await listAll());
        }
        if (p === "/api/admin/user/del" && m === "POST") {
          const b = await req.json();
          if (b.id === A.u.id) return J({ error: "cannot delete self" }, 409);
          const old = await env.DB.prepare("SELECT * FROM users WHERE id=?1").bind(String(b.id)).first();
          if (old && old.role === "admin") {
            const c = await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND off=0 AND id<>?1").bind(old.id).first();
            if (!c.n) return J({ error: "last admin" }, 409);
          }
          await env.DB.prepare("DELETE FROM users WHERE id=?1").bind(String(b.id)).run();
          return J(await listAll());
        }
        if (p === "/api/admin/branch" && m === "POST") {
          const b = await req.json(), name = String(b.name || "").trim();
          if (!name) return J({ error: "name required" }, 400);
          const id = b.id && okId(b.id) ? b.id : rid();
          await env.DB.prepare("INSERT INTO brs(id,name,upd) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET name=?2,upd=?3").bind(id, name.slice(0, 80), now).run();
          return J(await listAll());
        }
        if (p === "/api/admin/branch/del" && m === "POST") {
          const b = await req.json(), id = String(b.id);
          const c = await env.DB.prepare("SELECT COUNT(*) n FROM users WHERE branch=?1").bind(id).first();
          if (c.n) return J({ error: "branch has users" }, 409);
          await env.DB.batch([env.DB.prepare("DELETE FROM brs WHERE id=?1").bind(id), env.DB.prepare("DELETE FROM recs WHERE ns=?1").bind(id), env.DB.prepare("DELETE FROM stock WHERE ns=?1").bind(id), env.DB.prepare("DELETE FROM branches WHERE id=?1").bind(id)]);
          return J(await listAll());
        }
        return J({ error: "not found" }, 404);
      }

      /* قاعدة بيانات الفرع الكاملة */
      if (p === "/api/stat" && m === "GET") {
        const ns = nsOf(u.searchParams.get("ns"));
        const r = await env.DB.prepare("SELECT c,COUNT(*) n FROM recs WHERE ns=?1 AND del=0 GROUP BY c").bind(ns).all();
        const n = {}; let meta = false;
        r.results.forEach(z => { if (z.c === "meta") meta = true; else n[z.c] = z.n; });
        return J({ n, meta, now });
      }
      if (p === "/api/sync" && m === "POST") {
        const b = await req.json(), ns = nsOf(b.ns), ch = b.ch || {}, st = [];
        (ch.up || []).forEach(z => {
          if (COLS.test(z.c) && okId(z.id)) st.push(env.DB.prepare("INSERT INTO recs(ns,c,id,data,del,upd) VALUES(?1,?2,?3,?4,0,?5) ON CONFLICT(ns,c,id) DO UPDATE SET data=?4,del=0,upd=?5").bind(ns, z.c, String(z.id), JSON.stringify(z.d), now));
        });
        (ch.del || []).forEach(z => {
          if (COLS.test(z.c) && okId(z.id)) st.push(env.DB.prepare("INSERT INTO recs(ns,c,id,data,del,upd) VALUES(?1,?2,?3,'null',1,?4) ON CONFLICT(ns,c,id) DO UPDATE SET del=1,upd=?4").bind(ns, z.c, String(z.id), now));
        });
        (ch.ds || []).forEach(z => {
          if (!okId(z.id)) return;
          let any = 0;
          (z.d || []).forEach((q, w) => {
            q = +q;
            if (q && w < 20) { any = 1; st.push(env.DB.prepare("INSERT INTO stock(ns,id,w,q) VALUES(?1,?2,?3,?4) ON CONFLICT(ns,id,w) DO UPDATE SET q=q+?4").bind(ns, String(z.id), w, q)); }
          });
          if (any) st.push(env.DB.prepare("UPDATE recs SET upd=?3 WHERE ns=?1 AND c='items' AND id=?2").bind(ns, String(z.id), now));
        });
        if (st.length > 40) return J({ error: "too many operations" }, 413);
        if (st.length) await env.DB.batch(st);
        const me = A.u ? { user: pub(A.u, await brName(env, A.u.branch)) } : {};
        if (b.pull === false) return J({ ok: true, now, recs: [], more: false });
        const since = +b.since || 0;
        const rows = await env.DB.prepare("SELECT c,id,data,del,upd FROM recs WHERE ns=?1 AND upd>=?2 ORDER BY upd,c,id LIMIT 501").bind(ns, since).all();
        let L = rows.results, more = false;
        if (L.length > 500) { more = true; L = L.slice(0, 500); }
        const sk = await env.DB.prepare("SELECT id,w,q FROM stock WHERE ns=?1 AND id IN (SELECT id FROM recs WHERE ns=?1 AND c='items' AND upd>=?2)").bind(ns, since).all();
        const SM = {};
        sk.results.forEach(z => { (SM[z.id] = SM[z.id] || [])[z.w] = z.q; });
        const recs = L.map(r => {
          const o = { c: r.c, id: r.id, del: r.del, upd: r.upd, d: r.del ? null : JSON.parse(r.data) };
          if (r.c === "items" && !r.del) o.s = Array.from(SM[r.id] || [], v => v || 0);
          return o;
        });
        let next = L.length ? L[L.length - 1].upd : since;
        if (more && next === since) next = since + 1;
        return J({ now, recs, more, next, ...me });
      }

      /* مخزون الفروع (للبحث) والتحويلات */
      if (p === "/api/state" && m === "GET") {
        const me = A.u && !A.adm ? A.u.branch : (u.searchParams.get("me") || ""), since = +u.searchParams.get("since") || 0;
        const b = await env.DB.prepare("SELECT id,name,items,upd FROM branches WHERE upd>?1").bind(since).all();
        const t = await env.DB.prepare("SELECT * FROM transfers WHERE (from_id=?1 OR to_id=?1) AND upd>?2 ORDER BY upd DESC LIMIT 500").bind(me, since).all();
        return J({ now, branches: b.results.map(r => ({ id: r.id, name: r.name, upd: r.upd, items: JSON.parse(r.items) })), transfers: t.results.map(tr) });
      }
      if ((x = p.match(/^\/api\/branch\/([\w-]+)$/)) && m === "PUT") {
        if (A.u && !A.adm && x[1] !== A.u.branch) return J({ error: "forbidden" }, 403);
        const b = await req.json(), items = JSON.stringify(Array.isArray(b.items) ? b.items : []);
        if (items.length > 2000000) return J({ error: "too large" }, 413);
        await env.DB.prepare("INSERT INTO branches(id,name,items,upd) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET name=?2,items=?3,upd=?4").bind(x[1], String(b.name || "").slice(0, 80), items, now).run();
        return J({ ok: true, now });
      }
      if (p === "/api/transfer" && m === "POST") {
        const d = await req.json();
        if (!d.id || !/^[\w-]+$/.test(d.id) || !d.from || !d.to || !d.it || !(d.it.q > 0)) return J({ error: "bad transfer" }, 400);
        if (A.u && !A.adm && String(d.from) !== A.u.branch) return J({ error: "forbidden" }, 403);
        await env.DB.prepare("INSERT OR IGNORE INTO transfers(id,from_id,from_name,to_id,to_name,w,date,status,it,upd) VALUES(?1,?2,?3,?4,?5,?6,?7,'sent',?8,?9)")
          .bind(d.id, String(d.from), String(d.fromName || ""), String(d.to), String(d.toName || ""), d.w | 0, +d.date || now, JSON.stringify(d.it), now).run();
        return J({ t: tr(await getT(env, d.id)) });
      }
      if ((x = p.match(/^\/api\/transfer\/([\w-]+)$/)) && m === "GET") {
        const r = await getT(env, x[1]);
        return J({ t: r ? tr(r) : null });
      }
      if ((x = p.match(/^\/api\/transfer\/([\w-]+)\/(receive|cancel|reject|unreceive)$/)) && m === "POST") {
        const body = await req.json(), by = A.u && !A.adm ? A.u.branch : String(body.by || "");
        const QS = {
          receive: "UPDATE transfers SET status='received',rdate=?2,upd=?2 WHERE id=?1 AND to_id=?3 AND status='sent'",
          cancel: "UPDATE transfers SET status='cancelled',upd=?2 WHERE id=?1 AND from_id=?3 AND status IN ('sent','rejected')",
          reject: "UPDATE transfers SET status='rejected',upd=?2 WHERE id=?1 AND to_id=?3 AND status='sent'",
          unreceive: "UPDATE transfers SET status='sent',rdate=NULL,upd=?2 WHERE id=?1 AND to_id=?3 AND status='received'"
        };
        const q = QS[x[2]];
        const r = await env.DB.prepare(q).bind(x[1], now, by).run();
        const row = await getT(env, x[1]);
        if (!r.meta.changes) return J({ ok: false, t: row ? tr(row) : null }, 409);
        return J({ ok: true, t: tr(row) });
      }
      return J({ error: "not found" }, 404);
    } catch (e) {
      return J({ error: String((e && e.message) || e) }, 500);
    }
  }
};
