// Sổ khách mời — API đồng bộ cho thiep.dungnguyenanh.com/so-khach
// Dữ liệu nằm trong D1 (binding SK_DB), không nằm trong repo.
// Đăng nhập bằng tên + mật khẩu (lưu dạng băm trong bảng meta), mỗi máy nhận một phiên dài hạn.
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const J = (o, status = 200) => new Response(JSON.stringify(o), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" }
});
const ID = /^(guests\/[A-Za-z0-9_-]{1,48}|config\/main)$/;
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- Sao lưu tự động sang database riêng (binding SK_BAK) ----------
   Mỗi lần sổ khách đổi, chép toàn bộ sang SK_BAK; mỗi giờ giữ 1 bản (bản mới nhất trong giờ đó).
   14 ngày gần nhất giữ đủ từng giờ, cũ hơn chỉ giữ bản cuối mỗi ngày (giờ VN). */
let lastCheck = 0;
async function backup(env, why) {
  const DB = env.SK_DB, B = env.SK_BAK;
  if (!DB || !B) return;
  try {
    const m = await DB.prepare("SELECT max(updated_at) AS src FROM docs").first();
    const src = (m && m.src) || 0;
    const last = await B.prepare("SELECT src FROM snaps ORDER BY hour DESC LIMIT 1").first();
    if (last && last.src >= src) return;               // chưa có gì mới so với bản gần nhất
    const { results } = await DB.prepare("SELECT id, data, updated_at, deleted, updated_by FROM docs ORDER BY id").all();
    const now = Date.now(), hour = Math.floor(now / 3600e3);
    const n = results.filter(r => !r.deleted && r.id.startsWith("guests/")).length;
    const data = JSON.stringify(results);
    await B.prepare(
      "INSERT INTO snaps (hour, ts, src, n, size, why, data) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) " +
      "ON CONFLICT(hour) DO UPDATE SET ts = excluded.ts, src = excluded.src, n = excluded.n, size = excluded.size, why = excluded.why, data = excluded.data " +
      "WHERE excluded.src > snaps.src"
    ).bind(hour, now, src, n, data.length, why, data).run();
    await B.prepare(
      "DELETE FROM snaps WHERE hour < ?1 AND hour NOT IN (SELECT max(hour) FROM snaps GROUP BY (hour + 7) / 24)"
    ).bind(hour - 24 * 14).run();
  } catch (e) { console.log("backup failed:", e && e.message); }
}
const VN = ms => new Date(ms + 7 * 3600e3).toISOString().replace(/:\d\d\.\d+Z$/, "").replace("T", "_").replace(":", "h");

async function login(DB, request) {
  const now = Date.now();
  // chặn dò mật khẩu: quá 30 lần sai trong 15 phút thì tạm khoá đăng nhập
  await DB.prepare("DELETE FROM fails WHERE ts < ?").bind(now - 15 * 60e3).run();
  const f = await DB.prepare("SELECT count(*) AS n FROM fails").first();
  if (f.n >= 30) return J({ error: "locked" }, 429);
  let body = {};
  try { body = await request.json(); } catch {}
  const user = String(body.user || "").trim().toUpperCase().slice(0, 20);
  const pass = String(body.pass || "").slice(0, 200);
  const row = user && await DB.prepare("SELECT v FROM meta WHERE k = ?").bind("user:" + user).first();
  let ok = false;
  if (row) { const [salt, h] = String(row.v).split(":"); ok = (await sha(salt + pass)) === h; }
  if (!ok) {
    await DB.prepare("INSERT INTO fails (ts) VALUES (?)").bind(now).run();
    await sleep(800);
    return J({ error: "bad_login" }, 401);
  }
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const ua = (request.headers.get("user-agent") || "").slice(0, 160);
  await DB.prepare("INSERT INTO sessions (token_hash, user, created_at, last_seen, ua) VALUES (?, ?, ?, ?, ?)")
    .bind(await sha(token), user, now, now, ua).run();
  return J({ token, user });
}

/* Khách gửi xác nhận từ thiệp cá nhân hoá: cập nhật trạng thái của đúng khách đó trong sổ (không cần đăng nhập). */
async function rsvp(DB, request) {
  const now = Date.now();
  await DB.prepare("DELETE FROM rlog WHERE ts < ?").bind(now - 3600e3).run();
  const c = await DB.prepare("SELECT count(*) AS n FROM rlog").first();
  if (c.n >= 300) return J({ error: "busy" }, 429);
  const txt = await request.text();
  if (txt.length > 4000) return J({ error: "too_big" }, 413);
  let b; try { b = JSON.parse(txt); } catch { return J({ error: "bad_json" }, 400); }
  const gid = String(b.gid || "");
  if (!/^[A-Za-z0-9_-]{1,48}$/.test(gid)) return J({ error: "bad_id" }, 400);
  const id = "guests/" + gid;
  const cur = await DB.prepare("SELECT deleted FROM docs WHERE id = ?").bind(id).first();
  if (!cur || cur.deleted) return J({ error: "unknown_guest" }, 404);
  await DB.prepare("INSERT INTO rlog (ts) VALUES (?)").bind(now).run();
  const events = [].concat(b.events || []).map(String).filter(k => ["sg", "nhagai", "nhatrai"].includes(k));
  const sg = events.includes("sg"), que = events.some(k => k !== "sg");
  const status = !events.length ? "no" : sg && que ? "ca2" : sg ? "sg" : "que";
  const resp = {
    at: now, events,
    name: String(b.name || "").slice(0, 80),
    count: events.length ? Math.max(1, Math.min(10, parseInt(b.count, 10) || 1)) : 0,
    wish: String(b.wish || "").slice(0, 600),
    side: String(b.side || "").slice(0, 12),
    mode: String(b.mode || "").slice(0, 8)
  };
  await DB.prepare(
    "UPDATE docs SET data = json_patch(data, ?1), updated_by = 'thiệp', updated_at = max(updated_at + 1, ?2) WHERE id = ?3"
  ).bind(JSON.stringify({ rsvp: status, resp, sent: true }), now, id).run();
  return J({ ok: true, status });
}

export async function onRequest({ request, env, params, waitUntil }) {
  const DB = env.SK_DB;
  if (!DB) return J({ error: "no_db" }, 500);
  const kick = why => { try { waitUntil(backup(env, why)); } catch {} };
  if (Date.now() - lastCheck > 3600e3) { lastCheck = Date.now(); kick("định kỳ"); }
  const url = new URL(request.url);
  const path = [].concat(params.path || []).join("/");

  if (path === "login" && request.method === "POST") return login(DB, request);
  if (path === "rsvp" && request.method === "POST") {
    const r = await rsvp(DB, request);
    if (r.status === 200) kick("khách trả lời thiệp");
    return r;
  }

  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const th = token && /^[0-9a-f]{64}$/.test(token) ? await sha(token) : "";
  const sess = th && await DB.prepare("SELECT user, last_seen FROM sessions WHERE token_hash = ?").bind(th).first();
  if (!sess) { await sleep(300); return J({ error: "unauthorized" }, 401); }
  const now = Date.now();
  if (now - sess.last_seen > 3600e3) await DB.prepare("UPDATE sessions SET last_seen = ? WHERE token_hash = ?").bind(now, th).run();

  if (path === "logout" && request.method === "POST") {
    await DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(th).run();
    return J({ ok: true });
  }
  if (path === "me") return J({ user: sess.user });

  if (request.method === "GET" && path === "docs") {
    const since = Math.max(0, Number(url.searchParams.get("since")) || 0);
    const { results } = await DB.prepare(
      "SELECT id, data, updated_at, deleted FROM docs WHERE updated_at > ? ORDER BY updated_at"
    ).bind(since).all();
    if (!since) kick("mở sổ khách");
    return J({ now, user: sess.user, docs: results });
  }

  // danh sách bản sao lưu (không kèm dữ liệu) và tải một bản về
  if (request.method === "GET" && path === "backups") {
    if (!env.SK_BAK) return J({ backups: [], off: true });
    const { results } = await env.SK_BAK.prepare("SELECT hour, ts, src, n, size, why FROM snaps ORDER BY hour DESC LIMIT 500").all();
    return J({ now, backups: results });
  }
  if (request.method === "GET" && /^backup\/\d{1,9}$/.test(path)) {
    if (!env.SK_BAK) return J({ error: "no_backup_db" }, 500);
    const r = await env.SK_BAK.prepare("SELECT ts, data FROM snaps WHERE hour = ?").bind(Number(path.slice(7))).first();
    if (!r) return J({ error: "not_found" }, 404);
    return new Response(r.data, { headers: {
      "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex",
      "content-disposition": `attachment; filename="so-khach_${VN(r.ts)}.json"`
    } });
  }

  if (path.startsWith("doc/")) {
    const id = decodeURIComponent(path.slice(4));
    if (!ID.test(id)) return J({ error: "bad_id" }, 400);
    if (request.method === "DELETE") {
      await DB.prepare(
        "INSERT INTO docs (id, data, updated_at, deleted, updated_by) VALUES (?1, '{}', ?2, 1, ?3) " +
        "ON CONFLICT(id) DO UPDATE SET data = '{}', deleted = 1, updated_by = excluded.updated_by, updated_at = max(docs.updated_at + 1, excluded.updated_at)"
      ).bind(id, now, sess.user).run();
      const r = await DB.prepare("SELECT updated_at FROM docs WHERE id = ?").bind(id).first();
      kick("xoá " + id.split("/")[0]);
      return J({ ok: true, updated_at: r.updated_at });
    }
    if (request.method === "PUT" || request.method === "PATCH") {
      const txt = await request.text();
      if (txt.length > 60000) return J({ error: "too_big" }, 413);
      let body;
      try { body = JSON.parse(txt); } catch { return J({ error: "bad_json" }, 400); }
      if (!body || typeof body !== "object" || Array.isArray(body)) return J({ error: "bad_body" }, 400);
      // PUT thay cả dòng; PATCH chỉ gộp các trường gửi lên (hai người sửa hai trường khác nhau không đè nhau)
      const sql = request.method === "PUT"
        ? "INSERT INTO docs (id, data, updated_at, deleted, updated_by) VALUES (?1, ?2, ?3, 0, ?4) " +
          "ON CONFLICT(id) DO UPDATE SET data = excluded.data, deleted = 0, updated_by = excluded.updated_by, updated_at = max(docs.updated_at + 1, excluded.updated_at)"
        : "INSERT INTO docs (id, data, updated_at, deleted, updated_by) VALUES (?1, ?2, ?3, 0, ?4) " +
          "ON CONFLICT(id) DO UPDATE SET data = json_patch(CASE WHEN docs.deleted THEN '{}' ELSE docs.data END, excluded.data), deleted = 0, " +
          "updated_by = excluded.updated_by, updated_at = max(docs.updated_at + 1, excluded.updated_at)";
      await DB.prepare(sql).bind(id, JSON.stringify(body), now, sess.user).run();
      const r = await DB.prepare("SELECT data, updated_at FROM docs WHERE id = ?").bind(id).first();
      kick("sửa " + id.split("/")[0]);
      return J({ ok: true, updated_at: r.updated_at, data: JSON.parse(r.data) });
    }
  }
  return J({ error: "not_found" }, 404);
}
