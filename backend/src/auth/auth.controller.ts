import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpException,
  HttpStatus,
  Inject,
  Post,
  Req,
  ServiceUnavailableException,
  UnauthorizedException,
  UseGuards,
} from "@nestjs/common";
import { z } from "zod";
import { CacheAndQueueService } from "../cache/cache.service";
import { OrdersRepository } from "../orders/orders.repository";
import { MinioStorageService } from "../storage/minio.service";
import { CurrentUser, JwtAuthGuard } from "./auth.guards";
import {
  AuthPrincipal,
  hashPasswordAsync,
  JwtTokenService,
  verifyPasswordAsync,
} from "./jwt.service";

const LoginSchema = z.object({
  email: z.string().trim().email(),
  password: z.string().min(6).max(128),
});

const RefreshSchema = z.object({
  refreshToken: z.string().min(20).max(4096),
});

const LOGIN_WINDOW_MS = 60_000;
const MAX_LOGIN_ATTEMPTS_PER_WINDOW = 10;

@Controller("api/v1")
export class AuthController {
  private readonly loginAttempts = new Map<string, number[]>();
  private readonly dummyHashPromise: Promise<string>;

  constructor(
    @Inject(JwtTokenService) private readonly jwtService: JwtTokenService,
    @Inject(OrdersRepository) private readonly repository: OrdersRepository,
    @Inject(CacheAndQueueService) private readonly cacheQueue: CacheAndQueueService,
    @Inject(MinioStorageService) private readonly minio: MinioStorageService,
  ) {
    if (process.env.NODE_ENV === "production" && process.env.ALLOW_DEMO_AUTH === "true") {
      throw new Error("FATAL: ALLOW_DEMO_AUTH=true is forbidden when NODE_ENV=production.");
    }
    this.dummyHashPromise = hashPasswordAsync("SupplyFlow_Dummy_Timing_Guard!2026");
  }

  private enforceLoginRateLimit(rateKey: string, nowMs = Date.now()): void {
    const windowStart = nowMs - LOGIN_WINDOW_MS;
    const prev = (this.loginAttempts.get(rateKey) ?? []).filter((ts) => ts > windowStart);
    if (prev.length >= MAX_LOGIN_ATTEMPTS_PER_WINDOW) {
      throw new HttpException(
        "Слишком много попыток входа. Повторите через минуту.",
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
    prev.push(nowMs);
    this.loginAttempts.set(rateKey, prev);
    if (this.loginAttempts.size > 5_000) {
      const oldest = this.loginAttempts.keys().next().value;
      if (oldest) this.loginAttempts.delete(oldest);
    }
  }

  @Get("health")
  async health() {
    const dbHealth = await this.repository.checkHealth();
    const redisHealth = await this.cacheQueue.checkHealth();
    const minioHealth = this.minio.getHealthConfig();

    const payload = {
      ok: dbHealth.ok && redisHealth.ok,
      service: "supplyflow-api",
      storage: dbHealth,
      cache: redisHealth,
      objectStorage: minioHealth,
    };

    if (!payload.ok && process.env.NODE_ENV === "production") {
      throw new ServiceUnavailableException(payload);
    }
    return payload;
  }

  @Post("auth/login")
  @HttpCode(200)
  async login(@Body() body: unknown, @Req() req?: { ip?: string }) {
    const parsed = LoginSchema.safeParse(body);
    const rateBucket = `${req?.ip ?? "local"}:${
      parsed.success ? parsed.data.email.toLowerCase() : "invalid"
    }`;
    this.enforceLoginRateLimit(rateBucket);

    if (!parsed.success) {
      const dummyHash = await this.dummyHashPromise;
      await verifyPasswordAsync("invalid_password", dummyHash);
      throw new UnauthorizedException("Неверный логин или пароль.");
    }

    const user = await this.repository.findUserByEmail(parsed.data.email.toLowerCase());
    const hashToCompare = user ? user.passwordHash : await this.dummyHashPromise;
    const valid = await verifyPasswordAsync(parsed.data.password, hashToCompare);

    if (!user || !valid) {
      throw new UnauthorizedException("Неверный логин или пароль.");
    }

    const tokens = this.jwtService.signTokenPair({
      id: user.id,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
    });
    return {
      ...tokens,
      user: {
        id: user.id,
        tenantId: user.tenantId,
        email: user.email,
        role: user.role,
      },
    };
  }

  @Post("auth/refresh")
  @HttpCode(200)
  async refresh(@Body() body: unknown) {
    const parsed = RefreshSchema.safeParse(body);
    if (!parsed.success) {
      throw new UnauthorizedException("Отсутствует refresh token.");
    }
    const rotated = await this.jwtService.rotateRefreshToken(parsed.data.refreshToken, {
      revocationStore: this.cacheQueue,
      resolveActiveUser: async (userId) => {
        const user = await this.repository.findUserById(userId);
        if (!user) return null;
        return {
          id: user.id,
          tenantId: user.tenantId,
          email: user.email,
          role: user.role,
        };
      },
    });
    return {
      accessToken: rotated.accessToken,
      refreshToken: rotated.refreshToken,
      expiresInSec: rotated.expiresInSec,
    };
  }

  @Get("auth/me")
  @UseGuards(JwtAuthGuard)
  me(@CurrentUser() user: AuthPrincipal) {
    return {
      id: user.sub,
      tenantId: user.tenantId,
      email: user.email,
      role: user.role,
    };
  }
}
