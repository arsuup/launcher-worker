const SITES = {
  "launcher.arsuup.fr": {
    id: "arsuup",
    configKey: "config.json",
    discord: "https://discord.gg/PnuwqgrTmr",
  },
  "pub-pouet.arsuup.fr": {
    id: "pouet",
    configKey: "pouet-config.json",
    discord: "https://discord.gg/allo-salam",
  },
};
const DEFAULT_SITE = SITES["launcher.arsuup.fr"];

const jsonError = (status) =>
  Response.json(
    { status, error: status === 403 ? "not whitelisted" : "Erreur inconnue" },
    { status }
  );

const redirectError = (env, request, status) =>
  env.ERROR_SERVICE.fetch(
    new Request(request.url, { headers: { "X-Error-Status": String(status) } })
  );

const memo = new Map();
async function cached(key, fn, ttl = 30_000) {
  const hit = memo.get(key);
  if (hit && hit.exp > Date.now()) return hit.value;
  const value = await fn();
  if (memo.size > 500) memo.clear();
  memo.set(key, { value, exp: Date.now() + ttl });
  return value;
}

const getAllowedInstances = (env, token) =>
  token
    ? cached(`a:${token}`, async () => {
        const { results } = await env.LAUNCHER_D1
          .prepare(`SELECT instance FROM whitelist WHERE token = ?`)
          .bind(token)
          .all();
        return new Set(results.map((r) => r.instance));
      })
    : new Set();

const canAccess = (allowed, path) => allowed.has("*") || allowed.has(path);

const instanceBelongsToSite = (env, path, siteId) =>
  cached(`s:${siteId}:${path}`, async () =>
    (await env.LAUNCHER_D1
      .prepare(`SELECT 1 FROM instances WHERE path = ? AND site IN ('*', ?)`)
      .bind(path, siteId)
      .first()) !== null
  );

async function listAllObjects(bucket, prefix) {
  const objects = [];
  let cursor;
  do {
    const listing = await bucket.list({ prefix, cursor, limit: 1000, include: ["customMetadata"] });
    objects.push(...listing.objects);
    cursor = listing.truncated ? listing.cursor : undefined;
  } while (cursor);
  return objects;
}

async function persistSha1(bucket, key, buffer, obj, ctx) {
  const sha1 = [...new Uint8Array(await crypto.subtle.digest("SHA-1", buffer))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  ctx.waitUntil(
    bucket.put(key, buffer, {
      httpMetadata: obj.httpMetadata,
      customMetadata: { ...obj.customMetadata, sha1 },
    })
  );
  return sha1;
}

async function getOrComputeSha1(bucket, key, ctx) {
  const object = await bucket.get(key);
  if (object === null) return null;
  const known = object.customMetadata?.sha1;
  if (known) return { sha1: known, object, buffer: null };
  const buffer = await object.arrayBuffer();
  return { sha1: await persistSha1(bucket, key, buffer, object, ctx), object, buffer };
}

async function withEdgeCache(cacheKeyUrl, ctx, ttl, compute) {
  const cache = caches.default;
  const cacheKey = new Request(cacheKeyUrl);
  const hit = await cache.match(cacheKey);
  if (hit) return hit;

  const response = Response.json(await compute(), {
    headers: { "Cache-Control": `public, max-age=${ttl}` },
  });
  ctx.waitUntil(cache.put(cacheKey, response.clone()));
  return response;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const site = SITES[url.hostname] ?? DEFAULT_SITE;
    const pathname = url.pathname.length > 1 ? url.pathname.replace(/\/$/, "") : url.pathname;
    const authToken = url.searchParams.get("auth");
    const auth = encodeURIComponent(authToken);
    const base = `https://${url.hostname}`;

    const fail = (status) => redirectError(env, request, status);
    const safe = async (fn) => {
      try {
        return await fn();
      } catch {
        return fail(500);
      }
    };

    if (pathname.startsWith("/files/")) {
      const allowed = await getAllowedInstances(env, authToken);
      if (!allowed.size) return fail(403);

      return safe(async () => {
        const objectKey = decodeURIComponent(pathname.slice(7));
        if (!objectKey) return new Response("Fichier non spécifié", { status: 400 });

        if (objectKey.includes("/")) {
          const instancePath = objectKey.split("/")[0];
          if (!canAccess(allowed, instancePath) || !(await instanceBelongsToSite(env, instancePath, site.id))) {
            return fail(403);
          }
        }

        const result = await getOrComputeSha1(env.LAUNCHER_DATA, objectKey, ctx);
        if (!result) return fail(404);

        const { sha1, object, buffer } = result;
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set("etag", object.httpEtag);
        headers.set("x-sha1", sha1);
        return new Response(buffer ?? object.body, { headers });
      });
    }

    switch (pathname) {
      case "/discord":
        return (await getAllowedInstances(env, authToken)).size
          ? Response.redirect(site.discord, 302)
          : fail(403);

      case "/config":
        return safe(() =>
          withEdgeCache(`${url.origin}/config`, ctx, 60, async () => {
            const object = await env.LAUNCHER_DATA.get(site.configKey);
            if (!object) throw new Error(`${site.configKey} introuvable`);
            return JSON.parse((await object.text()).replace(/^\uFEFF/, "").trim());
          })
        );

      case "/news": {
        if (!(await getAllowedInstances(env, authToken)).size) return jsonError(403);

        return safe(() =>
          withEdgeCache(`${url.origin}/news`, ctx, 60, async () => {
            const { results } = await env.LAUNCHER_D1
              .prepare(`SELECT title, content, author, publish_date FROM news WHERE site IN ('*', ?)`)
              .bind(site.id)
              .all();
            return results.map((row) => ({ ...row, publish_date: new Date(row.publish_date).toISOString() }));
          })
        );
      }

      case "/instances": {
        const allowed = await getAllowedInstances(env, authToken);
        if (!allowed.size) return jsonError(403);

        const instanceSelect = url.searchParams.get("instance");

        if (!instanceSelect) {
          return safe(() =>
            withEdgeCache(request.url, ctx, 30, async () => {
              const [{ results: instances }, { results: ignoredRows }] = await Promise.all([
                env.LAUNCHER_D1
                  .prepare(
                    `SELECT name, path, minecraft_version, loader_version, loader_type, verify, ip
                     FROM instances WHERE site IN ('*', ?)`
                  )
                  .bind(site.id)
                  .all(),
                env.LAUNCHER_D1.prepare(`SELECT instance, filepath FROM ignored`).all(),
              ]);

              const globalIgnored = [];
              const ignoredByInstance = {};
              for (const { instance, filepath } of ignoredRows) {
                if (instance === "*") globalIgnored.push(filepath);
                else (ignoredByInstance[instance] ??= []).push(filepath);
              }

              return Object.fromEntries(
                instances
                  .filter((row) => canAccess(allowed, row.path))
                  .map((row) => {
                    const [host, port] = (row.ip || "").split(":");
                    return [
                      row.name,
                      {
                        name: row.name,
                        url: `${base}/instances?auth=${auth}&instance=${encodeURIComponent(row.path)}`,
                        loader: {
                          minecraft_version: row.minecraft_version,
                          loader_type: row.loader_type,
                          loader_version: row.loader_version,
                        },
                        verify: Boolean(row.verify),
                        ignored: [...globalIgnored, ...(ignoredByInstance[row.name] || [])],
                        status: { nameServer: row.name, ip: host, port: parseInt(port, 10) || 25565 },
                      },
                    ];
                  })
              );
            })
          );
        }

        if (!canAccess(allowed, instanceSelect) || !(await instanceBelongsToSite(env, instanceSelect, site.id))) {
          return jsonError(403);
        }

        return safe(async () => {
          const prefix = `${instanceSelect}/`;
          const objects = await listAllObjects(env.LAUNCHER_DATA, prefix);

          const filesIndex = await Promise.all(
            objects
              .filter((o) => {
                const rel = o.key.slice(prefix.length);
                return rel && !rel.endsWith("/");
              })
              .map(async (o) => {
                let hash = o.customMetadata?.sha1;
                if (!hash) {
                  const full = await env.LAUNCHER_DATA.get(o.key);
                  hash = full
                    ? await persistSha1(env.LAUNCHER_DATA, o.key, await full.arrayBuffer(), full, ctx)
                    : "invalid";
                }
                return {
                  url: `${base}/files/${o.key.split("/").map(encodeURIComponent).join("/")}?auth=${auth}`,
                  size: o.size,
                  hash,
                  path: o.key.slice(prefix.length),
                };
              })
          );

          return Response.json(filesIndex);
        });
      }
    }

    const response = await env.ASSETS.fetch(request);
    return response.status >= 400 ? fail(response.status) : response;
  },
};