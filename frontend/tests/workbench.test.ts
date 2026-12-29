import { describe, expect, it } from "vitest";
import {
  computeStaleVersion,
  createInitialJobs,
  createInitialOrders,
  createInitialSocketEvents,
  evaluateAccess,
  PERSONAS,
  TENANT_ALPHA,
  TENANT_BETA,
  validateCreateOrderInput,
  validateMinioUpload,
} from "../src/core/workbenchEngine";

describe("SupplyFlow Vue workbench engine", () => {
  it("enforces full RBAC and tenant IDOR matrix (401/403/404/200)", () => {
    const [alphaManager, alphaViewer, betaManager, anonymous] = PERSONAS;
    if (!alphaManager || !alphaViewer || !betaManager || !anonymous) {
      throw new Error("Expected 4 personas in PERSONAS");
    }

    expect(evaluateAccess(anonymous, "READ", TENANT_ALPHA).status).toBe(401);
    expect(evaluateAccess(alphaViewer, "READ", TENANT_ALPHA).status).toBe(200);
    expect(evaluateAccess(alphaViewer, "MUTATE", TENANT_ALPHA).status).toBe(403);
    expect(evaluateAccess(betaManager, "READ", TENANT_ALPHA).status).toBe(404);
    expect(evaluateAccess(betaManager, "MUTATE", TENANT_ALPHA).status).toBe(404);
    expect(evaluateAccess(alphaManager, "MUTATE", TENANT_ALPHA).status).toBe(200);
  });

  it("seeds strictly isolated data for both Tenant Alpha and Tenant Beta", () => {
    const orders = createInitialOrders();
    const events = createInitialSocketEvents();
    const jobs = createInitialJobs();

    expect(orders.filter((o) => o.tenantId === TENANT_ALPHA).length).toBeGreaterThan(0);
    expect(orders.filter((o) => o.tenantId === TENANT_BETA).length).toBeGreaterThan(0);
    expect(events.filter((e) => e.tenantId === TENANT_BETA).length).toBeGreaterThan(0);
    expect(jobs.filter((j) => j.tenantId === TENANT_BETA).length).toBeGreaterThan(0);
  });

  it("computes stale optimistic lock version strictly below current version even for v1", () => {
    expect(computeStaleVersion(1)).toBe(0);
    expect(computeStaleVersion(2)).toBe(1);
    expect(computeStaleVersion(5)).toBe(4);
  });

  it("matches backend CreateOrderSchema validation without silent coercions", () => {
    expect(
      validateCreateOrderInput({ code: "PO-2026-100", supplierName: "", totalRub: 5000 }).ok,
    ).toBe(false);
    expect(
      validateCreateOrderInput({ code: "PO-2026-100", supplierName: "ООО Тест", totalRub: -100 })
        .ok,
    ).toBe(false);
    expect(
      validateCreateOrderInput({ code: "PO-2026-100", supplierName: "ООО Тест", totalRub: 500.5 })
        .ok,
    ).toBe(false);
    expect(
      validateCreateOrderInput({
        code: "PO-2026-100",
        supplierName: "ООО Тест",
        totalRub: 600_000_000,
      }).ok,
    ).toBe(false);
    expect(
      validateCreateOrderInput({
        code: "PO-2026-100",
        supplierName: "ООО Тест",
        totalRub: 500,
        idempotencyKey: "short",
      }).ok,
    ).toBe(false);

    const ok = validateCreateOrderInput({
      code: "po-2026-100",
      supplierName: "ООО КамСвет",
      totalRub: 500,
      idempotencyKey: "idem-key-100",
    });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.normalized.code).toBe("PO-2026-100");
      expect(ok.normalized.totalRub).toBe(500);
    }
  });

  it("blocks path traversal, dotfiles, empty/disallowed MIME, and oversize uploads", () => {
    expect(
      validateMinioUpload({
        fileName: "../secret.pdf",
        mimeType: "application/pdf",
        sizeBytes: 100,
      }).ok,
    ).toBe(false);
    expect(
      validateMinioUpload({ fileName: ".env", mimeType: "application/pdf", sizeBytes: 100 }).ok,
    ).toBe(false);
    expect(validateMinioUpload({ fileName: "spec.pdf", mimeType: "", sizeBytes: 100 }).ok).toBe(
      false,
    );
    expect(
      validateMinioUpload({
        fileName: "malware.exe",
        mimeType: "application/x-msdownload",
        sizeBytes: 100,
      }).ok,
    ).toBe(false);
    expect(
      validateMinioUpload({
        fileName: "huge.pdf",
        mimeType: "application/pdf",
        sizeBytes: 11 * 1024 * 1024,
      }).ok,
    ).toBe(false);
    expect(
      validateMinioUpload({
        fileName: "spec_2026.pdf",
        mimeType: "application/pdf",
        sizeBytes: 42_000,
      }).ok,
    ).toBe(true);
  });
});
