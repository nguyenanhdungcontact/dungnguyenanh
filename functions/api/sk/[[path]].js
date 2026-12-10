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

export async function onRequest({ request, env, params }) {
  const DB = env.SK_DB;
  if (!DB) return J({ error: "no_db" }, 500);
  const url = new URL(request.url);
  const path = [].concat(params.path || []).join("/");

  if (path === "login" && request.method === "POST") return login(DB, request);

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
    return J({ now, user: sess.user, docs: results });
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
      return J({ ok: true, updated_at: r.updated_at, data: JSON.parse(r.data) });
    }
  }
  return J({ error: "not_found" }, 404);
}
