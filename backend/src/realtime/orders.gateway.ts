import type { IncomingMessage } from "node:http";
import { Inject, Injectable, OnModuleDestroy } from "@nestjs/common";
import {
  OnGatewayConnection,
  OnGatewayDisconnect,
  OnGatewayInit,
  WebSocketGateway,
  WebSocketServer,
} from "@nestjs/websockets";
import type { Server, Socket } from "socket.io";
import { AuthPrincipal, JwtTokenService } from "../auth/jwt.service";

export interface RealtimeOrderEvent {
  event: "order.created" | "order.transitioned" | "document.verified";
  tenantId: string;
  orderId: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

const MAX_EVENTS_PER_TENANT = 50;

export function tenantRoomName(tenantId: string): string {
  return `tenant:${tenantId}`;
}

export function getAllowedOrigins(): string[] {
  const raw = process.env.CORS_ORIGIN ?? "http://127.0.0.1:5173";
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0 && item !== "*");
}

export function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  return getAllowedOrigins().includes(origin);
}

@Injectable()
@WebSocketGateway({
  namespace: "/realtime",
  cors: {
    origin: (
      origin: string | undefined,
      callback: (err: Error | null, allow?: boolean) => void,
    ) => {
      if (isOriginAllowed(origin)) {
        callback(null, true);
      } else {
        callback(new Error("Origin not allowed by CORS policy"));
      }
    },
    credentials: false,
  },
  allowRequest: (
    req: IncomingMessage,
    callback: (err: string | null | undefined, success: boolean) => void,
  ) => {
    const origin = req.headers.origin;
    if (isOriginAllowed(origin)) {
      callback(null, true);
    } else {
      callback("Origin rejected", false);
    }
  },
})
export class OrdersGateway
  implements OnGatewayInit, OnGatewayConnection, OnGatewayDisconnect, OnModuleDestroy
{
  @WebSocketServer()
  server?: Server;

  private readonly tenantEvents = new Map<string, RealtimeOrderEvent[]>();
  private readonly expiryTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor(@Inject(JwtTokenService) private readonly jwtService: JwtTokenService) {}

  afterInit(server: Server): void {
    server.use((socket, next) => {
      const authToken = socket.handshake.auth?.token ?? socket.handshake.headers?.authorization;
      try {
        const principal = this.authenticateSocketHandshake(authToken);
        socket.data.user = principal;
        next();
      } catch {
        next(new Error("Unauthorized WebSocket handshake"));
      }
    });
  }

  authenticateSocketHandshake(rawToken: unknown): AuthPrincipal {
    if (typeof rawToken !== "string" || rawToken.trim().length === 0) {
      throw new Error("Missing WebSocket JWT token");
    }
    const clean = rawToken.startsWith("Bearer ") ? rawToken.slice(7).trim() : rawToken.trim();
    return this.jwtService.verifyAccessToken(clean);
  }

  handleConnection(client: Socket): void {
    const existing = client.data?.user as AuthPrincipal | undefined;
    let principal = existing;
    if (!principal) {
      const authToken = client.handshake.auth?.token ?? client.handshake.headers?.authorization;
      try {
        principal = this.authenticateSocketHandshake(authToken);
        client.data.user = principal;
      } catch {
        client.disconnect(true);
        return;
      }
    }

    void client.join(tenantRoomName(principal.tenantId));

    const msUntilExp = Math.max(0, principal.exp * 1000 - Date.now());
    const timer = setTimeout(() => {
      client.disconnect(true);
      this.expiryTimers.delete(client.id);
    }, msUntilExp);
    timer.unref();
    this.expiryTimers.set(client.id, timer);
  }

  handleDisconnect(client: Socket): void {
    const timer = this.expiryTimers.get(client.id);
    if (timer) {
      clearTimeout(timer);
      this.expiryTimers.delete(client.id);
    }
  }

  onModuleDestroy(): void {
    for (const timer of this.expiryTimers.values()) {
      clearTimeout(timer);
    }
    this.expiryTimers.clear();
  }

  emitTenantEvent(event: Omit<RealtimeOrderEvent, "timestamp">): RealtimeOrderEvent {
    const record: RealtimeOrderEvent = {
      ...event,
      timestamp: new Date().toISOString(),
    };
    const list = this.tenantEvents.get(event.tenantId) ?? [];
    list.unshift(record);
    if (list.length > MAX_EVENTS_PER_TENANT) {
      list.pop();
    }
    this.tenantEvents.set(event.tenantId, list);

    if (this.server) {
      this.server.to(tenantRoomName(event.tenantId)).emit(event.event, record);
    }
    return record;
  }

  getTenantEvents(tenantId: string): RealtimeOrderEvent[] {
    return this.tenantEvents.get(tenantId) ?? [];
  }
}
