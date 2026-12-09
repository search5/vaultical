---
description: Clean-Room CE development guardrails and Full-Feature Spec-First checklist for this repository
---

# CE Clean-Room & Spec-First Guardrails

## 1. Clean-Room Boundary (`ee/` Never Access)
- Never read, list (`ls`/`find`), grep, or reference any file under any `ee/` directory in this repository.

## 2. Spec-First Discipline
- When the user asks to write, update, or expand a specification ("명세 업데이트", "명세 확장", etc.), ONLY edit specification documents under `specs/` — never modify application source code until the user explicitly approves implementation.

## 3. Full-Feature Specification Checklist
Every feature or enhancement spec under `specs/` MUST cover all of the following without omission:
1. **Data Model & Migrations**: Tables, columns, unique/FK constraints (`ON DELETE`), indexes, KMS encryption key scope, and rollback (`down`) behavior.
2. **API & Security Contracts**: v1/v4 mirrored routes, Zod validation, RBAC permission checks, standard error codes (`400`/`401`/`403`/`404`/`409`/`429`), and common `auditLogService` events.
3. **Frontend v3 & v4 Parity + i18n**: All affected v3 and v4 pages, v4 adapter contracts (`v4/data/<domain>/{contract,live,demo}.ts`), and `en`/`ko` `translations.json` keys.
4. **Background Workers & Async Queues**: Every policy (retention, expiration, rotation, periodic sync, S3 upload, quota alerts, session TTL enforcement) MUST specify its corresponding Cron job or BullMQ worker, Redis distributed lock, per-item error isolation, retry/fallback policy, and alert deduplication.
5. **Post-Save Runtime Semantics**: Every configuration create/update/delete MUST specify immediate runtime effects — cache invalidation, lockout prevention guards (e.g., `enforceSso` validation and auto-disable), preserving existing KMS-encrypted secrets when omitted on partial update, immediate enforcement on active sessions, and backward compatibility on storage backend switches (e.g., DB <-> S3).
6. **Verification Plan**: Unit tests, real-container/Playwright E2E scenarios, and expected screenshot list.
