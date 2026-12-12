export const ALLOWED_ORIGINS = new Set([
    "https://apix.caldson.us.ci",
    "https://caldson.us.ci",
    "https://www.caldson.us.ci",
]);

// 只在请求带 Origin 时才回 CORS 头，并且只回白名单里的来源
export function corsHeaders(request) {
    const origin = request.headers.get("Origin");
    if (!origin || !ALLOWED_ORIGINS.has(origin)) return {};
    return {
        "access-control-allow-origin": origin,
        "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
        "access-control-allow-headers": "Content-Type, Authorization",
        "access-control-max-age": "86400",
        vary: "Origin",
    };
}

/**
 * 返回 JSON 响应。
 * @param {unknown} data    要返回的数据（对象会被格式化）
 * @param {number} status   HTTP 状态码，默认 200
 * @param {Request} request 传入请求（用于带 CORS 头），可省略
 */
export function json(data, status = 200, request = null) {
    const headers = {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
        ...(request ? corsHeaders(request) : {}),
    };
    return new Response(JSON.stringify(data, null, 2), { status, headers });
}
