import { Module } from "@nestjs/common";
import { AuthController } from "./auth/auth.controller";
import { JwtAuthGuard, RolesGuard } from "./auth/auth.guards";
import { JwtTokenService } from "./auth/jwt.service";
import { CacheAndQueueService } from "./cache/cache.service";
import { OrdersController } from "./orders/orders.controller";
import { OrdersRepository } from "./orders/orders.repository";
import { OrdersService } from "./orders/orders.service";
import { OrdersGateway } from "./realtime/orders.gateway";
import { MinioStorageService } from "./storage/minio.service";

@Module({
  controllers: [AuthController, OrdersController],
  providers: [
    JwtTokenService,
    JwtAuthGuard,
    RolesGuard,
    OrdersRepository,
    CacheAndQueueService,
    MinioStorageService,
    OrdersGateway,
    OrdersService,
  ],
})
export class AppModule {}
