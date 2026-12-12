import { json, corsHeaders } from "./http.js";

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const path = url.pathname;

        // 预检请求直接放行
        if (request.method === "OPTIONS") {
            return new Response(null, { status: 204, headers: corsHeaders(request) });
        }

        try {
            if (path === "/api/health") {
                return json({ ok: true, ts: Date.now() }, 200, request);
            }

            if (path.startsWith("/api/kv/")) {
                if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }
                const key = decodeURIComponent(path.slice("/api/kv/".length));
                if (request.method === "GET") {
                    const val = await env.kv.get(key);
                    return json({ ok: true, key, value: val }, 200, request);
                }
                if (request.method === "PUT" || request.method === "POST") {
                    const body = await request.text();
                    await env.kv.put(key, body);
                    return json({ ok: true, key, written: true }, 200, request);
                }
                if (request.method === "DELETE") {
                    await env.kv.delete(key);
                    return json({ ok: true, key, deleted: true }, 200, request);
                }
                return json({ ok: false, error: "method not allowed" }, 405, request);
            }

            if (path === "/api/register") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleRegister(request, env);
            }

            if (path === "/api/login") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleLogin(request, env);
            }

            if (path === "/api/me") {
                if (request.method !== "GET") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleMe(request, env);
            }

            if (path === "/api/logout") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleLogout(request, env);
            }

            if (path === "/api/delete") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleDelete(request, env);
            }

            if (path === "/api/rename") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleRename(request, env);
            }

            if (path === "/api/repassword") {
                if (request.method !== "POST") {
                    return json({ ok: false, error: "method not allowed" }, 405, request);
                }
                return await handleRepassword(request, env);
            }

            return json({ ok: false, error: "path not found" }, 404, request);
        } catch (e) {
            return json({ ok: false, error: String(e && e.stack || e) }, 500, request);
        }
    }
};

// ---------- 注册 ----------
async function handleRegister(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    let body;
    try {
        body = await request.json();
    } catch {
        return json({ ok: false, error: "invalid json" }, 400, request);
    }

    const name = String(body.name || body.username || "").trim();
    const password = String(body.password || "");

    if (!name) { return json({ ok: false, error: "missing name" }, 400, request); }
    if (!password) { return json({ ok: false, error: "missing password" }, 400, request); }
    if (name.length > 64) { return json({ ok: false, error: "name too long (<=64)" }, 400, request); }
    if (password.length < 6) { return json({ ok: false, error: "password too short (>=6)" }, 400, request); }

    const userKey = `user:${name}`;
    const exists = await env.kv.get(userKey);
    if (exists) {
        return json({ ok: false, error: "user already exists" }, 409, request);
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPassword(password, salt);

    await env.kv.put(
        userKey,
        JSON.stringify({
            name,
            salt: Array.from(salt),
            hash,
            createdAt: Date.now()
        })
    );

    return json({ ok: true, name }, 200, request);
}

// ---------- 登录 ----------
async function handleLogin(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    let body;
    try {
        body = await request.json();
    } catch {
        return json({ ok: false, error: "invalid json" }, 400, request);
    }

    const name = String(body.name || body.username || "").trim();
    const password = String(body.password || "");

    if (!name) { return json({ ok: false, error: "missing name" }, 400, request); }
    if (!password) { return json({ ok: false, error: "missing password" }, 400, request); }

    const raw = await env.kv.get(`user:${name}`, { type: "json" });
    if (!raw) {
        return json({ ok: false, error: "invalid credentials" }, 401, request);
    }

    const ok = await verifyPassword(password, new Uint8Array(raw.salt), raw.hash);
    if (!ok) {
        return json({ ok: false, error: "invalid credentials" }, 401, request);
    }

    const token = crypto.randomUUID();
    const ttl = 3600;

    await env.kv.put(
        `session:${token}`,
        JSON.stringify({ name }),
        {
            expirationTtl: ttl,
            metadata: { name }
        }
    );

    return json({
        ok: true,
        token,
        expiresIn: ttl,
        user: { name }
    }, 200, request);
}

// ---------- 会话校验 ----------
async function handleMe(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    const token = getBearerToken(request);
    if (!token) {
        return json({ ok: false, error: "unauthorized" }, 401, request);
    }

    const session = await env.kv.get(`session:${token}`, { type: "json" });
    if (!session) {
        return json({ ok: false, error: "session expired" }, 401, request);
    }

    // 账号被删/改名后，旧会话立即失效
    const userExists = await env.kv.get(`user:${session.name}`);
    if (!userExists) {
        await env.kv.delete(`session:${token}`);
        return json({ ok: false, error: "user not found" }, 401, request);
    }

    return json({ ok: true, user: session }, 200, request);
}

// ---------- 登出 ----------
async function handleLogout(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    const token = getBearerToken(request);
    if (token) {
        await env.kv.delete(`session:${token}`);
    }
    return json({ ok: true }, 200, request);
}

// ---------- 删除账号 ----------
async function handleDelete(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    const token = getBearerToken(request);
    if (!token) {
        return json({ ok: false, error: "unauthorized" }, 401, request);
    }

    const session = await env.kv.get(`session:${token}`, { type: "json" });
    if (!session) {
        return json({ ok: false, error: "session expired" }, 401, request);
    }

    let body;
    try {
        body = await request.json();
    } catch {
        return json({ ok: false, error: "invalid json" }, 400, request);
    }

    const password = String(body.password || "");
    if (!password) {
        return json({ ok: false, error: "missing password" }, 400, request);
    }

    const name = session.name;
    const raw = await env.kv.get(`user:${name}`, { type: "json" });
    if (!raw) {
        return json({ ok: false, error: "user not found" }, 404, request);
    }

    const ok = await verifyPassword(password, new Uint8Array(raw.salt), raw.hash);
    if (!ok) {
        return json({ ok: false, error: "invalid credentials" }, 403, request);
    }

    await env.kv.delete(`user:${name}`);
    await env.kv.delete(`session:${token}`);

    return json({ ok: true, deleted: name }, 200, request);
}

// ---------- 修改用户名 ----------
async function handleRename(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    let body;
    try {
        body = await request.json();
    } catch {
        return json({ ok: false, error: "invalid json" }, 400, request);
    }

    const name = String(body.name || "").trim();
    const password = String(body.password || "");
    const newname = String(body.newname || body.newName || "").trim();

    if (!name) { return json({ ok: false, error: "missing name" }, 400, request); }
    if (!password) { return json({ ok: false, error: "missing password" }, 400, request); }
    if (!newname) { return json({ ok: false, error: "missing newname" }, 400, request); }
    if (newname.length > 64) { return json({ ok: false, error: "newname too long (<=64)" }, 400, request); }
    if (newname === name) { return json({ ok: false, error: "newname same as name" }, 400, request); }

    const raw = await env.kv.get(`user:${name}`, { type: "json" });
    if (!raw) {
        return json({ ok: false, error: "user not found" }, 404, request);
    }

    const ok = await verifyPassword(password, new Uint8Array(raw.salt), raw.hash);
    if (!ok) {
        return json({ ok: false, error: "invalid credentials" }, 403, request);
    }

    const taken = await env.kv.get(`user:${newname}`);
    if (taken) {
        return json({ ok: false, error: "name already taken" }, 409, request);
    }

    await env.kv.put(
        `user:${newname}`,
        JSON.stringify({
            ...raw,
            name: newname,
            updatedAt: Date.now()
        })
    );
    await env.kv.delete(`user:${name}`);

    return json({ ok: true, from: name, to: newname }, 200, request);
}

// ---------- 修改密码 ----------
async function handleRepassword(request, env) {
    if (!env.kv) { return json({ ok: false, error: "KV binding 'kv' missing" }, 500, request); }

    let body;
    try {
        body = await request.json();
    } catch {
        return json({ ok: false, error: "invalid json" }, 400, request);
    }

    const name = String(body.name || "").trim();
    const password = String(body.password || "");
    const newpassword = String(body.newpassword || body.newPassword || "");

    if (!name) { return json({ ok: false, error: "missing name" }, 400, request); }
    if (!password) { return json({ ok: false, error: "missing password" }, 400, request); }
    if (!newpassword) { return json({ ok: false, error: "missing newpassword" }, 400, request); }
    if (newpassword.length < 6) { return json({ ok: false, error: "newpassword too short (>=6)" }, 400, request); }
    if (newpassword === password) { return json({ ok: false, error: "newpassword same as password" }, 400, request); }

    const raw = await env.kv.get(`user:${name}`, { type: "json" });
    if (!raw) {
        return json({ ok: false, error: "user not found" }, 404, request);
    }

    const ok = await verifyPassword(password, new Uint8Array(raw.salt), raw.hash);
    if (!ok) {
        return json({ ok: false, error: "invalid credentials" }, 403, request);
    }

    const salt = crypto.getRandomValues(new Uint8Array(16));
    const hash = await hashPassword(newpassword, salt);

    await env.kv.put(
        `user:${name}`,
        JSON.stringify({
            ...raw,
            salt: Array.from(salt),
            hash,
            updatedAt: Date.now()
        })
    );

    return json({ ok: true, name }, 200, request);
}

// ---------- 工具 ----------
function getBearerToken(request) {
    const auth = request.headers.get("Authorization") || "";
    const m = auth.match(/^Bearer\s+(.+)$/i);
    return m ? m[1].trim() : "";
}

async function hashPassword(password, salt) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt,
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        256
    );
    return btoa(String.fromCharCode(...new Uint8Array(bits)));
}

async function verifyPassword(password, salt, expectedHash) {
    const actual = await hashPassword(password, salt);
    return timingSafeEqual(actual, expectedHash);
}

function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}