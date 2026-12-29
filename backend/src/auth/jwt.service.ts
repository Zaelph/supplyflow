import { createHmac, randomBytes, randomUUID, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { Injectable, Optional, UnauthorizedException } from "@nestjs/common";
import { z } from "zod";

const scryptAsync = promisify(scrypt);

export type UserRole = "ADMIN" | "MANAGER" | "VIEWER";

export const JWT_ISSUER = "supplyflow-api";
export const JWT_AUDIENCE = "supplyflow-client";
const MAX_REVOKED_JTIS = 10_000;
const IAT_CLOCK_SKEW_SEC = 60;

const FORBIDDEN_PROD_SECRET_MARKERS = [
  "change_me",
  "supplyflow_dev",
  "supplyflow_local",
  "replace_in_prod",
];

export interface AuthPrincipal {
  sub: string;
  tenantId: string;
  email: string;
  role: UserRole;
  tokenType: "access" | "refresh";
  jti: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
}

const JwtHeaderSchema = z.object({
  alg: z.literal("HS256"),
  typ: z.literal("JWT"),
});

const TokenPayloadSchema = z.object({
  sub: z.string().uuid(),
  tenantId: z.string().uuid(),
  email: z.string().email(),
  role: z.enum(["ADMIN", "MANAGER", "VIEWER"]),
  tokenType: z.enum(["access", "refresh"]),
  jti: z.string().uuid(),
  iss: z.literal(JWT_ISSUER),
  aud: z.literal(JWT_AUDIENCE),
  iat: z.number().int().positive(),
  exp: z.number().int().positive(),
});

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(input: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new UnauthorizedException("Invalid base64url segment");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + "=".repeat(padLen), "base64").toString("utf8");
}

function isWeakOrPlaceholderSecret(secret: string): boolean {
  if (secret.length < 32) return true;
  const lower = secret.toLowerCase();
  return FORBIDDEN_PROD_SECRET_MARKERS.some((marker) => lower.includes(marker));
}

export async function hashPasswordAsync(password: string): Promise<string> {
  const salt = randomBytes(16).toString("hex");
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  return `${salt}:${derived.toString("hex")}`;
}

export async function verifyPasswordAsync(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(":");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return false;
  const [salt, expectedHex] = parts;
  if (!/^[a-f0-9]+$/i.test(expectedHex) || expectedHex.length % 2 !== 0) {
    return false;
  }
  const derived = (await scryptAsync(password, salt, 64)) as Buffer;
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return timingSafeEqual(derived, expected);
}

export interface RefreshRevocationStore {
  claimRevokedJti(jti: string, ttlSec: number): Promise<boolean>;
}

export interface ActiveUserSnapshot {
  id: string;
  tenantId: string;
  email: string;
  role: UserRole;
}

@Injectable()
export class JwtTokenService {
  private readonly accessSecret: string;
  private readonly refreshSecret: string;
  private readonly accessTtlSec: number;
  private readonly refreshTtlSec: number;
  private readonly revokedRefreshJtis = new Map<string, number>();

  constructor(
    @Optional()
    options?: {
      accessSecret?: string;
      refreshSecret?: string;
      accessTtlSec?: number;
      refreshTtlSec?: number;
      nodeEnv?: string;
    },
  ) {
    const nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV ?? "development";
    const rawAccess = options?.accessSecret ?? process.env.JWT_ACCESS_SECRET;
    const rawRefresh = options?.refreshSecret ?? process.env.JWT_REFRESH_SECRET;

    if (nodeEnv === "production") {
      if (!rawAccess || !rawRefresh) {
        throw new Error(
          "FATAL: JWT_ACCESS_SECRET and JWT_REFRESH_SECRET are required when NODE_ENV=production.",
        );
      }
      if (isWeakOrPlaceholderSecret(rawAccess) || isWeakOrPlaceholderSecret(rawRefresh)) {
        throw new Error(
          "FATAL: Production JWT secrets must be >=32 chars and must not use example/dev placeholders.",
        );
      }
      if (rawAccess === rawRefresh) {
        throw new Error("FATAL: JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be distinct.");
      }
      this.accessSecret = rawAccess;
      this.refreshSecret = rawRefresh;
    } else {
      this.accessSecret = rawAccess ?? "supplyflow_dev_access_secret_minimum_32_bytes_key";
      this.refreshSecret = rawRefresh ?? "supplyflow_dev_refresh_secret_minimum_32_bytes_key";
    }

    this.accessTtlSec = options?.accessTtlSec ?? 15 * 60;
    this.refreshTtlSec = options?.refreshTtlSec ?? 7 * 24 * 60 * 60;
  }

  signTokenPair(
    user: ActiveUserSnapshot,
    nowSec = Math.floor(Date.now() / 1000),
  ): { accessToken: string; refreshToken: string; expiresInSec: number } {
    const accessPayload: AuthPrincipal = {
      sub: user.id,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
      tokenType: "access",
      jti: randomUUID(),
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      iat: nowSec,
      exp: nowSec + this.accessTtlSec,
    };
    const refreshPayload: AuthPrincipal = {
      sub: user.id,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
      tokenType: "refresh",
      jti: randomUUID(),
      iss: JWT_ISSUER,
      aud: JWT_AUDIENCE,
      iat: nowSec,
      exp: nowSec + this.refreshTtlSec,
    };

    return {
      accessToken: this.sign(accessPayload, this.accessSecret),
      refreshToken: this.sign(refreshPayload, this.refreshSecret),
      expiresInSec: this.accessTtlSec,
    };
  }

  verifyAccessToken(token: string, nowSec = Math.floor(Date.now() / 1000)): AuthPrincipal {
    const payload = this.verify(token, this.accessSecret, nowSec);
    if (payload.tokenType !== "access") {
      throw new UnauthorizedException("Expected access token");
    }
    return payload;
  }

  async rotateRefreshToken(
    refreshToken: string,
    options?: {
      nowSec?: number;
      revocationStore?: RefreshRevocationStore;
      resolveActiveUser?: (userId: string) => Promise<ActiveUserSnapshot | null>;
    },
  ): Promise<{
    accessToken: string;
    refreshToken: string;
    expiresInSec: number;
    principal: AuthPrincipal;
  }> {
    const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
    const payload = this.verify(refreshToken, this.refreshSecret, nowSec);
    if (payload.tokenType !== "refresh") {
      throw new UnauthorizedException("Expected refresh token");
    }

    const ttlRemaining = Math.max(1, payload.exp - nowSec);
    if (options?.revocationStore) {
      const claimed = await options.revocationStore.claimRevokedJti(payload.jti, ttlRemaining);
      if (!claimed) {
        throw new UnauthorizedException("Refresh token already rotated or revoked");
      }
    } else {
      this.pruneRevokedJtis(nowSec);
      if (this.revokedRefreshJtis.has(payload.jti)) {
        throw new UnauthorizedException("Refresh token already rotated or revoked");
      }
      this.revokedRefreshJtis.set(payload.jti, payload.exp);
      if (this.revokedRefreshJtis.size > MAX_REVOKED_JTIS) {
        const oldestKey = this.revokedRefreshJtis.keys().next().value;
        if (oldestKey) this.revokedRefreshJtis.delete(oldestKey);
      }
    }

    let freshUser: ActiveUserSnapshot = {
      id: payload.sub,
      tenantId: payload.tenantId,
      email: payload.email,
      role: payload.role,
    };

    if (options?.resolveActiveUser) {
      const resolved = await options.resolveActiveUser(payload.sub);
      if (!resolved) {
        throw new UnauthorizedException("User account no longer active");
      }
      freshUser = resolved;
    }

    const pair = this.signTokenPair(freshUser, nowSec);
    return { ...pair, principal: payload };
  }

  private pruneRevokedJtis(nowSec: number): void {
    for (const [jti, exp] of this.revokedRefreshJtis.entries()) {
      if (exp <= nowSec) {
        this.revokedRefreshJtis.delete(jti);
      }
    }
  }

  private sign(payload: AuthPrincipal, secret: string): string {
    const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
    const body = base64UrlEncode(JSON.stringify(payload));
    const signingInput = `${header}.${body}`;
    const sig = createHmac("sha256", secret).update(signingInput).digest();
    return `${signingInput}.${base64UrlEncode(sig)}`;
  }

  private verify(token: string, secret: string, nowSec: number): AuthPrincipal {
    const parts = token.split(".");
    if (parts.length !== 3) {
      throw new UnauthorizedException("Malformed JWT");
    }
    const [headerPart, bodyPart, sigPart] = parts;
    if (!headerPart || !bodyPart || !sigPart) {
      throw new UnauthorizedException("Malformed JWT segments");
    }

    let rawHeader: unknown;
    try {
      rawHeader = JSON.parse(base64UrlDecode(headerPart));
    } catch {
      throw new UnauthorizedException("Invalid JWT header");
    }
    const headerCheck = JwtHeaderSchema.safeParse(rawHeader);
    if (!headerCheck.success) {
      throw new UnauthorizedException("Unsupported JWT algorithm or header");
    }

    const expectedSig = base64UrlEncode(
      createHmac("sha256", secret).update(`${headerPart}.${bodyPart}`).digest(),
    );
    const sigBuf = Buffer.from(sigPart);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
      throw new UnauthorizedException("Invalid JWT signature");
    }

    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(base64UrlDecode(bodyPart));
    } catch {
      throw new UnauthorizedException("Invalid JWT payload");
    }

    const checked = TokenPayloadSchema.safeParse(parsedRaw);
    if (!checked.success) {
      throw new UnauthorizedException("Invalid JWT claims");
    }
    if (checked.data.iat > nowSec + IAT_CLOCK_SKEW_SEC) {
      throw new UnauthorizedException("JWT issued in the future");
    }
    if (checked.data.exp <= nowSec) {
      throw new UnauthorizedException("JWT expired");
    }
    return checked.data;
  }
}
