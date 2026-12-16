import { getStore } from "@netlify/blobs";

const db = () => getStore({ name: "fl", consistency: "strong" });
const im = () => getStore({ name: "fl-img", consistency: "strong" });
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const enc = new TextEncoder();

async function secret() {
  const s = db(); let k = await s.get("secret");
  if (!k) { k = crypto.randomUUID() + crypto.randomUUID(); await s.set("secret", k); }
  return k;
}
async function sign(p) {
  const key = await crypto.subtle.importKey("raw", enc.encode(await secret()), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(p)));
  return btoa(String.fromCharCode(...sig)).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]));
}
const mkToken = async (u) => { const p = btoa(encodeURIComponent(JSON.stringify({ u, e: Date.now() + 7 * 864e5 }))); return p + "." + (await sign(p)); };
async function who(req) {
  const [p, sg] = (req.headers.get("authorization") || "").replace("Bearer ", "").split(".");
  if (!p || !sg || sg !== (await sign(p))) return null;
  try { const d = JSON.parse(decodeURIComponent(atob(p))); return d.e > Date.now() ? d.u : null; } catch { return null; }
}

export default async (req) => {
  const url = new URL(req.url);
  const [a, b] = url.pathname.replace(/^\/api\/?/, "").split("/").map(decodeURIComponent);
  const m = req.method, d = db();
  const users = (await d.get("users", { type: "json" })) || [];
  const idx = async () => (await d.get("imgidx", { type: "json" })) || [];

  if (a === "boot") return J({ users });
  if (a === "session" && m === "POST") {
    const { u, h } = await req.json().catch(() => ({}));
    return users.some((x) => x.u === u && x.h === h) ? J({ token: await mkToken(u) }) : J({ error: "auth" }, 401);
  }
  if (a === "img" && b && m === "GET") return blobOut(b);
  if (a === "logo" && m === "GET") return blobOut("__logo");

  const who_ = await who(req);
  const me = users.find((x) => x.u === who_);
  const adm = !!me && me.r === "admin";

  // İlk kurulum: sunucuda hiç kullanıcı yokken kullanıcı listesini herkes yazabilir
  if (a === "doc" && b === "users" && m === "PUT") {
    if (!adm && users.length) return J({ error: "forbidden" }, 403);
    const v = await req.json().catch(() => null);
    if (!Array.isArray(v) || !v.some((x) => x.r === "admin")) return J({ error: "bad" }, 400);
    await d.setJSON("users", v); return J({ ok: 1 });
  }
  if (!me) return J({ error: "auth" }, 401);

  if (a === "data" && m === "GET") {
    return J({
      catalog: await d.get("catalog", { type: "json" }), rate: await d.get("rate", { type: "json" }),
      imgs: await idx(), logo: !!(await im().getMetadata("__logo")),
    });
  }
  if (!adm) return J({ error: "forbidden" }, 403);

  if (a === "doc" && ["catalog", "rate"].includes(b) && m === "PUT") { await d.setJSON(b, await req.json()); return J({ ok: 1 }); }
  if (a === "img" && b && m === "PUT") {
    const meta = JSON.parse(decodeURIComponent(req.headers.get("x-meta") || "%7B%7D"));
    await im().set(b, await req.arrayBuffer(), { metadata: { type: meta.type || "image/jpeg" } });
    const ix = (await idx()).filter((x) => x.key !== b);
    ix.push({ key: b, compact: meta.compact, name: meta.name, rank: meta.rank });
    await d.setJSON("imgidx", ix); return J({ ok: 1 });
  }
  if (a === "img" && m === "DELETE") {
    const ix = await idx();
    for (const x of ix) if (!b || x.key === b) await im().delete(x.key);
    await d.setJSON("imgidx", b ? ix.filter((x) => x.key !== b) : []); return J({ ok: 1 });
  }
  if (a === "logo" && m === "PUT") {
    const meta = JSON.parse(decodeURIComponent(req.headers.get("x-meta") || "%7B%7D"));
    await im().set("__logo", await req.arrayBuffer(), { metadata: { type: meta.type || "image/png" } }); return J({ ok: 1 });
  }
  if (a === "logo" && m === "DELETE") { await im().delete("__logo"); return J({ ok: 1 }); }
  return J({ error: "not found" }, 404);
};

async function blobOut(key) {
  const r = await im().getWithMetadata(key, { type: "arrayBuffer" });
  if (!r) return new Response("", { status: 404 });
  return new Response(r.data, { headers: { "content-type": r.metadata?.type || "image/jpeg", "cache-control": "public, max-age=300" } });
}

export const config = { path: "/api/*" };
