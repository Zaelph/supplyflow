import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  HttpCode,
  Inject,
  Param,
  Post,
  Query,
  UseGuards,
} from "@nestjs/common";
import { CurrentUser, JwtAuthGuard, Roles, RolesGuard } from "../auth/auth.guards";
import { AuthPrincipal } from "../auth/jwt.service";
import { CacheAndQueueService } from "../cache/cache.service";
import { OrdersGateway } from "../realtime/orders.gateway";
import { ORDER_STATUSES, type OrderStatus } from "./order.domain";
import { OrdersService } from "./orders.service";

function parseNonNegativeInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  if (!/^\d+$/.test(raw.trim())) {
    throw new BadRequestException(`Некорректный параметр ${name}.`);
  }
  return Number.parseInt(raw.trim(), 10);
}

@Controller("api/v1")
@UseGuards(JwtAuthGuard, RolesGuard)
export class OrdersController {
  constructor(
    @Inject(OrdersService) private readonly ordersService: OrdersService,
    @Inject(CacheAndQueueService) private readonly cacheQueue: CacheAndQueueService,
    @Inject(OrdersGateway) private readonly gateway: OrdersGateway,
  ) {}

  @Get("orders")
  async listOrders(
    @CurrentUser() user: AuthPrincipal,
    @Query("status") status?: string,
    @Query("limit") limitRaw?: string,
    @Query("offset") offsetRaw?: string,
  ) {
    let statusFilter: OrderStatus | undefined;
    if (status) {
      if (!ORDER_STATUSES.includes(status as OrderStatus)) {
        throw new BadRequestException("Неизвестный фильтр статуса заказа.");
      }
      statusFilter = status as OrderStatus;
    }
    const limit = parseNonNegativeInt(limitRaw, 25, "limit");
    const offset = parseNonNegativeInt(offsetRaw, 0, "offset");
    return this.ordersService.listOrders(user, { statusFilter, limit, offset });
  }

  @Get("orders/:id")
  getOrder(@CurrentUser() user: AuthPrincipal, @Param("id") id: string) {
    return this.ordersService.getOrderById(user, id);
  }

  @Get("orders/:id/audit")
  getOrderAudit(@CurrentUser() user: AuthPrincipal, @Param("id") id: string) {
    return this.ordersService.listAuditEvents(user, id);
  }

  @Post("orders")
  @Roles("ADMIN", "MANAGER")
  async createOrder(
    @CurrentUser() user: AuthPrincipal,
    @Body() body: unknown,
    @Headers("idempotency-key") idempotencyKey?: string,
  ) {
    return this.ordersService.createOrder(user, body, idempotencyKey);
  }

  @Post("orders/:id/transition")
  @HttpCode(200)
  @Roles("ADMIN", "MANAGER")
  async transitionOrder(
    @CurrentUser() user: AuthPrincipal,
    @Param("id") id: string,
    @Body() body: unknown,
  ) {
    return this.ordersService.transitionOrder(user, id, body);
  }

  @Post("orders/:id/documents/presign")
  @Roles("ADMIN", "MANAGER")
  presignDocument(
    @CurrentUser() user: AuthPrincipal,
    @Param("id") id: string,
    @Body() body: unknown,
  ) {
    return this.ordersService.createPresignedDocumentUpload(user, id, body);
  }

  @Post("orders/:id/documents/confirm")
  @HttpCode(200)
  @Roles("ADMIN", "MANAGER")
  async confirmDocument(
    @CurrentUser() user: AuthPrincipal,
    @Param("id") id: string,
    @Body() body: unknown,
  ) {
    return this.ordersService.confirmDocumentUpload(user, id, body);
  }

  @Get("telemetry")
  getTelemetry(@CurrentUser() user: AuthPrincipal) {
    return {
      cacheAndQueue: this.cacheQueue.getStats(user.tenantId),
      recentJobs: this.cacheQueue.listTenantJobs(user.tenantId).slice(0, 15),
      realtimeEvents: this.gateway.getTenantEvents(user.tenantId).slice(0, 15),
    };
  }
}
