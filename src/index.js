import { createRemoteJWKSet, jwtVerify } from "jose";

const GOOGLE_SECURE_TOKEN_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")
);

// In-memory rate limit store per worker isolate (UID + IP keyed)
const rateLimitStore = new Map();

function getAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGINS || "https://feedkooz.com";
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedOrigins = getAllowedOrigins(env);
  const isAllowed = origin && allowedOrigins.includes(origin);

  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };

  if (isAllowed) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return { headers, isAllowed, origin };
}

function jsonResponse(payload, status, corsHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders
    }
  });
}

function checkRateLimit(key, maxRequests, windowMs) {
  const now = Date.now();
  const entry = rateLimitStore.get(key);

  if (!entry || now > entry.resetAt) {
    rateLimitStore.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true };
  }

  if (entry.count >= maxRequests) {
    return { allowed: false, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
  }

  entry.count += 1;
  return { allowed: true };
}

function sanitizeBaseFilename(rawName) {
  const withoutExt = String(rawName || "profile").replace(/\.[^.]+$/, "");
  const cleaned = withoutExt
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return cleaned || "profile";
}

function hasJpegMagicBytes(uint8Array) {
  // JPEG starts with SOI marker: FF D8 FF
  return (
    uint8Array instanceof Uint8Array &&
    uint8Array.length >= 4 &&
    uint8Array[0] === 0xff &&
    uint8Array[1] === 0xd8 &&
    uint8Array[2] === 0xff
  );
}

async function verifyFirebaseIdToken(token, projectId) {
  if (!token || !projectId) {
    throw new Error("MISSING_AUTH_CONFIG");
  }

  const issuer = `https://securetoken.google.com/${projectId}`;

  const { payload } = await jwtVerify(token, GOOGLE_SECURE_TOKEN_JWKS, {
    issuer,
    audience: projectId
  });

  const uid = typeof payload.sub === "string" && payload.sub.length > 0
    ? payload.sub
    : typeof payload.user_id === "string"
      ? payload.user_id
      : "";

  if (!uid) {
    throw new Error("INVALID_UID");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.iat === "number" && payload.iat > nowSec + 60) {
    throw new Error("TOKEN_FUTURE_IAT");
  }

  if (payload.email_verified !== true) {
    throw new Error("EMAIL_NOT_VERIFIED");
  }

  return {
    uid,
    emailVerified: true,
    payload
  };
}

export default {
  async fetch(request, env) {
    const { headers: corsHeaders, isAllowed, origin } = buildCorsHeaders(request, env);

    // Handle preflight CORS
    if (request.method === "OPTIONS") {
      if (origin && !isAllowed) {
        return new Response(null, { status: 403, headers: corsHeaders });
      }
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Enforce Origin check when Origin header is present
    if (origin && !isAllowed) {
      return jsonResponse(
        { success: false, code: "FORBIDDEN_ORIGIN", message: "Origin not allowed." },
        403,
        corsHeaders
      );
    }

    // Enforce POST method only
    if (request.method !== "POST") {
      return jsonResponse(
        { success: false, code: "METHOD_NOT_ALLOWED", message: "Only POST requests are allowed." },
        405,
        corsHeaders
      );
    }

    // Rate limiting by client IP + token slice
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    const maxReq = parseInt(env.RATE_LIMIT_MAX_REQUESTS || "15", 10);
    const windowMs = parseInt(env.RATE_LIMIT_WINDOW_MS || "60000", 10);
    const rateCheck = checkRateLimit(`ip:${clientIp}`, maxReq, windowMs);
    if (!rateCheck.allowed) {
      return jsonResponse(
        {
          success: false,
          code: "RATE_LIMITED",
          message: "Too many upload requests. Please wait and try again."
        },
        429,
        {
          ...corsHeaders,
          "Retry-After": String(rateCheck.retryAfterSec)
        }
      );
    }

    // Verify Firebase ID Token from Authorization: Bearer <token>
    const authHeader = request.headers.get("Authorization") || "";
    const match = authHeader.match(/^Bearer\s+([A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+)$/);
    if (!match) {
      return jsonResponse(
        { success: false, code: "UNAUTHORIZED", message: "Missing or malformed Bearer token." },
        401,
        corsHeaders
      );
    }

    let verifiedAuth;
    try {
      verifiedAuth = await verifyFirebaseIdToken(match[1], env.FIREBASE_PROJECT_ID);
    } catch (authErr) {
      const msg = String((authErr && authErr.message) || "");
      if (msg === "EMAIL_NOT_VERIFIED") {
        return jsonResponse(
          { success: false, code: "EMAIL_NOT_VERIFIED", message: "Email address is not verified." },
          403,
          corsHeaders
        );
      }
      return jsonResponse(
        { success: false, code: "UNAUTHORIZED", message: "Invalid or expired Firebase ID token." },
        401,
        corsHeaders
      );
    }

    const { uid } = verifiedAuth;

    // Secondary UID-scoped rate limit
    const uidRate = checkRateLimit(`uid:${uid}`, maxReq, windowMs);
    if (!uidRate.allowed) {
      return jsonResponse(
        { success: false, code: "RATE_LIMITED", message: "Upload rate limit exceeded for this account." },
        429,
        corsHeaders
      );
    }

    // Reject if body sent an explicit conflicting uid
    const maxBytes = parseInt(env.MAX_UPLOAD_BYTES || "524288", 10); // 512 KB cap
    const contentLength = parseInt(request.headers.get("Content-Length") || "0", 10);
    if (contentLength > maxBytes + 16384) {
      return jsonResponse(
        { success: false, code: "PAYLOAD_TOO_LARGE", message: "Upload payload exceeds maximum allowed size." },
        413,
        corsHeaders
      );
    }

    let formData;
    try {
      formData = await request.formData();
    } catch (_) {
      return jsonResponse(
        { success: false, code: "INVALID_MULTIPART", message: "Expected multipart/form-data request." },
        400,
        corsHeaders
      );
    }

    // Prevent spoofing another user's profile
    const claimedUid = formData.get("uid");
    if (claimedUid && String(claimedUid) !== uid) {
      return jsonResponse(
        { success: false, code: "FORBIDDEN_UID", message: "UID mismatch with authenticated user." },
        403,
        corsHeaders
      );
    }

    const fileEntry = formData.get("profilePhoto");
    if (!fileEntry || typeof fileEntry === "string") {
      return jsonResponse(
        { success: false, code: "MISSING_FILE", message: "profilePhoto file field is required." },
        400,
        corsHeaders
      );
    }

    if (fileEntry.size === 0) {
      return jsonResponse(
        { success: false, code: "EMPTY_FILE", message: "Uploaded image file is empty." },
        422,
        corsHeaders
      );
    }

    if (fileEntry.size > maxBytes) {
      return jsonResponse(
        { success: false, code: "FILE_TOO_LARGE", message: "Processed JPEG exceeds maximum allowed size." },
        413,
        corsHeaders
      );
    }

    if (fileEntry.type !== "image/jpeg") {
      return jsonResponse(
        { success: false, code: "UNSUPPORTED_TYPE", message: "Only image/jpeg is accepted." },
        415,
        corsHeaders
      );
    }

    const arrayBuffer = await fileEntry.arrayBuffer();
    const bytes = new Uint8Array(arrayBuffer);

    if (bytes.byteLength === 0 || bytes.byteLength > maxBytes || !hasJpegMagicBytes(bytes)) {
      return jsonResponse(
        { success: false, code: "INVALID_JPEG_SIGNATURE", message: "File does not contain a valid JPEG signature." },
        422,
        corsHeaders
      );
    }

    // Generate unique collision-resistant timestamp filename inside PROFILE/
    const nowMs = Date.now();
    const safeBase = sanitizeBaseFilename(fileEntry.name);
    const uidShort = uid.slice(0, 8).toLowerCase().replace(/[^a-z0-9]/g, "");
    const randSuffix = Math.random().toString(36).slice(2, 6);
    const filename = `${nowMs}-${safeBase}-${uidShort}-${randSuffix}.jpg`;
    const key = `PROFILE/${filename}`;

    if (!env.PROFILE_BUCKET) {
      return jsonResponse(
        { success: false, code: "R2_ERROR", message: "R2 bucket binding is not configured." },
        500,
        corsHeaders
      );
    }

    try {
      await env.PROFILE_BUCKET.put(key, bytes, {
        httpMetadata: {
          contentType: "image/jpeg",
          cacheControl: "public, max-age=31536000, immutable"
        },
        customMetadata: {
          ownerUid: uid,
          uploadedAtMs: String(nowMs)
        }
      });
    } catch (_) {
      return jsonResponse(
        { success: false, code: "R2_ERROR", message: "Failed to store object in Cloudflare R2." },
        502,
        corsHeaders
      );
    }

    const publicBase = String(env.R2_PUBLIC_BASE_URL || "https://pub-0c3264b89cbd4ea8aafd9bba7d64d71c.r2.dev").replace(/\/+$/, "");
    const url = `${publicBase}/${key}`;

    return jsonResponse(
      {
        success: true,
        message: "Profile photo uploaded successfully",
        filename,
        key,
        url
      },
      200,
      corsHeaders
    );
  }
};
