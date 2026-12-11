# 09. 업스트림 공용 모듈 재사용 기반 재설계 (v3.2)

> 작성일: 2026-12-11 · 개정: v3.2 · 대상: 명세 01~08의 "눈에 보이지 않는" 백엔드 동작(감사 로그, 비동기 처리, 스케줄러, 승인, 스토리지, 권한 캐시, 세션 무효화, 알림)과 공식 저장소 대조 결과(보안, 호환, 게이트웨이)
>
> **문서 지위**: 이 문서와 [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md)의 결정이 01~08의 본문과 충돌하면 이 문서가 우선합니다. 01~08 본문은 이 설계에 맞춰 갱신되어 있으며, 구현은 **아직 시작하지 않았습니다**(각 명세의 '완료'는 이전 구현을 뜻합니다).

## 0. 목적, 근거 자료, 클린룸 경계

1~8단계 구현은 감사 로그, 비동기 큐, 승인 엔진, S3 클라이언트, 알림 같은 **횡단 관심사를 기능별로 독자 설계**했습니다. 업스트림에는 같은 역할을 하는 공용 모듈이 이미 있고, 공식 문서가 "새 기능은 이 모듈에 붙이고 기능별로 새로 만들지 말 것"이라고 명시한 곳도 많습니다. 이 문서는 독자 설계를 공용 모듈 위로 옮기는 설계를 정의하고, 01~08 각 명세의 해당 문장을 대체합니다.

**열람한 자료 (이것만 근거로 삼음)**
- 공식 매뉴얼: `docs/documentation/**` (PITR, SCIM, 접근 요청, 자동 승인, PAM 아키텍처·감사·외부 스토리지, Agent Vault 로그·훅·외부 로그 스토리지, MCP 서버 `mcp-server.mdx`, Agent Vault `mcp-servers.mdx` 등)
- `ee/` 밖에 있는 `AGENTS.md` 문서: 루트, `backend/`, `backend/src/domains/**`, `backend/src/services/user-alias/`
- 공식 MCP 저장소 `Infisical/infisical-mcp-server`(Apache-2.0, npm `@infisical/mcp`): README, `package.json`, `LICENSE`, `src/index.ts`(구조 확인), 그리고 MCP TypeScript SDK 공식 문서
- 의존성 선언: `backend/package.json`의 `@modelcontextprotocol/server` 존재 여부(이름과 버전만 확인)
- 라이선스: 루트 `LICENSE` (MIT Expat, `ee/` 디렉터리만 별도 라이선스라고 명시)
- 공개 저장소(v3.1~v3.2): `Infisical/agent-vault`, `Infisical/cli`(둘 다 MIT, `ee/` 디렉터리 없음 확인), `ai-skills`(MIT), SDK 3종, `terraform-provider-infisical`(MPL-2.0, 계약만 참고), 로컬 매뉴얼 `agent-vault/**`, `gateways/**`. 라이선스별 재사용 판정은 7.1

**추가 열람 (OQ-008 해소, 2026-12-11)**: 사용자 승인에 따라 `ee/` 밖의 형제 모듈 소스 코드(`services/folder-commit`, `services/approval-policy`, `services/object-storage`, `services/alert`, `domains/platform/audit-log/ce`, `domains/platform/access-control/ce`, `server/routes/mcp`, `services/oauth-client`)를 읽고 6장에 결과를 정리했습니다.

**열람하지 않은 자료**: `ee/` 하위 일체(코드, 문서, `ee/LICENSE` 포함). 형제 모듈 소스 중 `ee/` 경로를 import하는 줄은 import 대상 파일을 열지 않았습니다.

**제외 대상**: 매뉴얼이 유료(Enterprise)로 안내한 기능의 동작을 *재현*하는 것은 기존 클린룸 방침대로 명세 우선으로 진행하며, 이 문서는 "어떤 공용 모듈 위에 얹을 것인가"만 다룹니다.

## 1. 재설계 요약 (독자 설계 → 공용 모듈)

| # | 영역 | 현재 독자 설계 | 재설계 (재사용 대상) | 근거 |
|---|---|---|---|---|
| R1 | 감사 로그 | 명세의 `auditLogService`, `EventType.UPDATE_ORG name:"ce-..."` 우회, 신규 `CE_*` 이벤트 | `auditLogRecorderService.record(actor, { event, projectId? })` (Audit Log 도메인 `ce/`) + 이벤트 카탈로그에 페이로드 타입 추가 | `domains/platform/audit-log/AGENTS.md` |
| R2 | 부수 효과·비동기 | 기능별 BullMQ 큐 3종, 요청 안에서 인라인 처리 | 트랜잭셔널 아웃박스(`eventEmitterService.within(tx).emit`) + 소비자 | `domains/platform/events/AGENTS.md`, `backend/AGENTS.md` |
| R3 | 스케줄러 | "분산 락 적용" 문구, 일부는 프로세스 로컬 상태까지 크론으로 처리 | Cron Manager 규칙 준수(락 문구 삭제), 프로세스 로컬 작업은 `startLocalRefresh` | `backend/AGENTS.md` (Scheduled Jobs) |
| R4 | 알림 | AV `alertWebhookUrl` 컬럼 + Redis 중복 억제, SCIM/SAML 만료 경고 자체 발송 | `services/alert`의 `IResourceAlertProvider` 등록 | `backend/AGENTS.md` (Alerting), 루트 `AGENTS.md` |
| R5 | 승인 | `ce_approval_*`, `ce_pam_approval_*`, AV 승인 훅 각자 리뷰 API | `services/approval-policy`의 `TApprovalResource`로 통합: `secret-access` 재사용(레지스트리 등록은 CE가 직접), `secret-change`(기존 enum 값, CE가 레지스트리에 등록)·`ce-pam-access`·`ce-agent-vault-request` 신설. 기존 CE 승인 데이터는 이관 없이 삭제(OQ-010), 정책 비활성화 없음(OQ-022) | 루트 `AGENTS.md` (Approvals), 7.6 |
| R6 | 객체 스토리지 | PAM 녹화, AV 세션 로그가 각자 S3 클라이언트와 자격 증명 컬럼 보유 | `services/object-storage`를 **확장**(`s3-compatible`, `azure-blob`; GCS는 S3 상호운용 먼저) + App Connection 참조 | 루트 `AGENTS.md` (Object Storage), 매뉴얼 external-storage 2종, OQ-015 |
| R7 | 권한·세션 | "권한 캐시 즉시 무효화" 호출, 임시 권한 만료 Cron이 정합성 담당 | Access Control 도메인의 지문 기반 캐시와 `active(now)` 필터에 위임 | `domains/platform/access-control/AGENTS.md` |
| R8 | 사용자 식별·SSO | `ce_scim_external_ids`, 로그인 시 자체 매핑 | `user_aliases` 규칙(`services/user-alias`) 준수 | `services/user-alias/AGENTS.md`, 매뉴얼 SCIM |
| R9 | PITR | 신규 `ce_pitr_commits` 2테이블 | `ce_pitr_*`와 `secret-pitr-ce-dal.ts` **삭제**, `folderCommitService` 재사용(확정, 6장 V1) | 매뉴얼 `pit-recovery.mdx` |
| R10 | 매뉴얼 정합 | PAM 역할, 감사 이벤트명, AV 로그 형식·훅 프로토콜·보존 기간이 독자 정의 | 매뉴얼의 용어·형식·기본값으로 정렬 | 매뉴얼 PAM·AV 문서 |
| R11 | MCP | 백엔드에 JSON-RPC를 직접 구현한 `/proxy/mcp` 엔드포인트, 도구 4종 하드코딩 | **공식 `@infisical/mcp`를 수정 없이 그대로 사용(stdio)**, 백엔드 MCP 엔드포인트 제거. AV의 "MCP 서버 서비스 유형"은 별도(R11-C) | `Infisical/infisical-mcp-server`, 매뉴얼 `mcp-server.mdx`, `agent-vault/mcp-servers.mdx`, OQ-017·018 |
| S | Agent Vault 보안 | 리다이렉트 추종, TOCTOU SSRF, 헤더 우선순위 결함, 훅 fail-open, 빈 `allowedHosts` 허용 등 10건(S1~S10) | 연결 시점 IP 검사, 수동 리다이렉트, 주입 헤더 우선, 훅 fail-closed, 기본 거부 등 | `agent-vault`·`cli` 공식 소스(7.2) |
| G | PAM 사설망 | 백엔드 직접 브로커링만 | 공식 MIT `cli` 게이트웨이를 데이터 플레인으로 사용, 백엔드는 플랫폼 API 계약 구현(OQ-020, 스파이크 OQ-023) | 7.4, 7.8 |
| A | AV 공식 API 정렬 | `/api/v1\|v4/ce/agent-vault/projects/:pid/...` | 공식 `/api/v1/agent-vault/...` 경로로 정렬, 기존 경로는 별칭(OQ-019) | 7.3 |

## 2. 상세 설계

### R1. 감사 로그 — Recorder 단일 경로

- **현황(6장 V4)**: CE 라우터는 현재 `server.services.auditLog.createAuditLog`(레거시 어댑터)를 호출합니다. 어댑터는 계속 동작하므로 **신규·수정 코드부터 Recorder로 옮기고** 일괄 치환은 하지 않습니다. 이벤트 카탈로그에는 `AGENT_VAULT_*` 45종, `PAM_*`(세션, 계정, 폴더, 템플릿, 멤버십, 접근 요청, 승인 설정, 정책 우회, 자동 승인 등 매뉴얼 표와 같은 이름)이 이미 있으므로 의미가 같으면 **기존 `EventType`을 재사용**하고 `CE_*`는 업스트림에 없는 것(PITR 롤백, SCIM, SSO 설정 등)만 추가합니다.
- 모든 CE 서비스는 `auditLogService`(레거시) 대신 **`auditLogRecorderService.record(actor, { event, projectId? })`** 만 호출합니다. 실패해도 던지지 않고(드롭 카운트만 증가) 요청을 실패시키지 않습니다. 재시도가 필요한 호출자만 `recordOrThrow`를 씁니다.
- **트랜잭션 커밋 후** `run` 바깥에서 기록합니다. 롤백된 쓰기의 감사 레코드는 허위 기록이고, 기록은 Redis 호출입니다.
- 보존 기간, 이벤트 클래스 스위치, 프로젝트 이름은 Recorder가 직접 조회하지 않고 **액터 컨텍스트의 `audit` 키**에서 옵니다. CE 서비스는 이벤트와(프로젝트 이벤트일 때) `projectId`만 넘깁니다.
- 다른 조직의 `projectId`는 거부됩니다(`recording_refused`). 조직 ID를 신뢰하지 말고 컨텍스트에서 받은 값만 사용합니다.
- **이벤트 카탈로그가 페이로드를 소유**합니다. `ce_*` 이벤트는 카탈로그(`ce/models/catalog/`)에 *서비스 DTO를 import하지 않는 스냅샷 타입*으로 추가하고, 열거형은 문자열 리터럴 유니온으로 둡니다. 서비스 DTO를 바꿔도 저장되는 로그 형식은 변하지 않아야 합니다.
- **이벤트 이름은 매뉴얼의 표기를 따릅니다**(R10). `CE_PAM_*` 같은 임의 이름 대신 "Start PAM Session", "Rotate PAM Account Credentials" 등 매뉴얼 `pam/auditing.mdx` 표의 이벤트를 우선 사용하고, 매뉴얼에 없는 CE 전용 이벤트만 신규 추가합니다.
- 권한 거부는 `permission.assert(...)`로 던집니다(`ForbiddenRequestError` 금지). 그래야 permission-denied 감사 이벤트가 자동 기록됩니다.
- 자체 호스팅에서 감사 보존이 없으면 이벤트가 드롭됩니다. 중요 보안 이벤트(SSO 프로비저닝 채택, SCIM 비활성화, 세션 강제 종료)는 `logger.info`를 최소 보장선으로 함께 남깁니다.
- 테스트: 카탈로그 타입이 생산자 DTO와 호환되는지 컴파일 타임 테스트, Recorder는 `testing/build-audit-log.ts` 계열 인메모리 구성(⚠ 구현 전 확인).

### R2. 트랜잭셔널 아웃박스 — 비동기 부수 효과

BullMQ는 "요청 처리 후 페이로드를 전달하는 이벤트성 작업"에만 쓰고, 쓰기와 *같은 트랜잭션*에서 이벤트를 남겨야 하는 부수 효과는 아웃박스를 씁니다(`emit`은 `within(sealKnexTransaction(tx))`로 호출자 트랜잭션에 합류).

| 부수 효과 | 이벤트 | 소비자 동작 |
|---|---|---|
| PAM 녹화 S3 업로드 (`ce-pam-recording-async-uploader`) | `ce.pam.recording.upload-requested.v1` | 업로드, 실패 시 `Retry`, `isFinalAttempt`에서 DB(`storageBackend:'db'`)로 폴백 후 `Delivered` |
| AV 세션 로그 S3 업로드 (`ce-av-s3-log-uploader`) | `ce.agent-vault.session-log.upload-requested.v1` | 위와 동일, 멱등 키는 `logId` |
| AV 쿼터 임계치 알림 (`ce-av-quota-alert-dispatcher`) | `ce.agent-vault.quota.threshold-crossed.v1` | R4의 알림 엔진이 소비 |
| SCIM 비활성화 → 세션 무효화 | `ce.scim.user.deactivated.v1` | 세션 무효화, 멱등 |
| 계정·리소스 삭제 → 활성 세션 종료 | `ce.pam.account.deleted.v1` | 각 파드가 자기 소켓 종료(R3 참조) |
| 승인 완료 → 임시 그랜트 생성 | 승인 모듈의 `postApprovalRoutine` (R5) | 승인 모듈 규칙을 따름 |

- 소비자 규약: 이벤트별로 `Delivered`/`Retry`/`Failed`를 반환하고, **한 이벤트의 실패가 `handle` 밖으로 새면 배치 전체가 재시도**되므로 이벤트 단위로 catch합니다. 재시도 시 건너뛸 상태는 소비자 자체 기록에 `TEvent.id`로 남깁니다.
- 전달은 **적어도 한 번**이고 순서는 보장되지 않습니다. 소비자는 멱등이어야 합니다.
- 서드파티(S3, 웹훅)를 이벤트마다 호출하는 소비자는 `runEventsConcurrentlyByKey`(키=프로젝트/조직)를 써서 한 테넌트의 지연이 배치를 막지 않게 합니다.
- 소비자 이름은 행에 저장되고 flush 잡 ID의 일부이므로 **한번 정하면 바꾸지 않습니다**(`ce-` 접두 고정).
- 기형 이벤트는 emit 시점에 던져 쓰기를 실패시킵니다. 이벤트 스키마(zod)는 소비자의 `dataSchema`와 같은 것을 씁니다.
- 큐/크론 이름 동결: 롤링 배포 중 구 파드와 공유하므로 이름을 바꾸지 않습니다.

### R3. 스케줄러 — Cron Manager 규칙 정렬

- 현재 `CronJobName.Ce*` 17종은 이미 Cron Manager에 등록되어 있습니다. 명세의 **"분산 락 적용" 문구는 삭제**합니다. Cron Manager가 파드 간 슬롯 선출과 실행별 redlock으로 *정확히 한 번* 실행을 보장하므로 핸들러 내부 락은 불필요합니다(단 `runNow`는 예외).
- **프로세스 로컬 상태를 만지는 작업은 크론이 아니라 `startLocalRefresh`** 를 씁니다.
  - `ce-sso-oidc-jwks-refresh`: 구현 결과 JWKS 영속 캐시가 없어 **삭제**했습니다(2026-12-11). `ce-av-approval-expiry-sweep`도 승인 만료가 아닌 세션 정리를 호출하던 오결선이라 삭제했습니다(승인은 R5로 공용 모듈 이관).
  - **`ce-pam-session-ttl-enforcer`**: 열린 WebSocket/TCP 소켓은 *브로커링한 파드의 메모리*에만 있습니다. 크론은 플릿에서 한 번만 돌아 다른 파드의 소켓을 닫지 못합니다. 따라서 (a) 크론은 DB 상태(`status:'terminated'`, 만료 세션 전이)만 갱신하고, (b) 각 파드가 `startLocalRefresh`로 **자기 소켓 레지스트리**를 DB 상태와 대조해 닫습니다. 계정 삭제·관리자 강제 종료도 같은 경로(DB 상태 + R2 이벤트)로 전파합니다.
- 크론 틱은 **빠르게** 끝내고, 테넌트별 작업(보존 정리, 로테이션, 헬스체크, 탐색)은 이벤트/큐로 분산합니다(크론이 테넌트 순회 → 개별 작업 enqueue).
- 크론 이름은 `CronJobName` 레지스트리에만 추가하고 문자열 리터럴을 쓰지 않습니다. `*/1`(매 분) 작업은 발화 지터가 간격의 25%(최대 5분)까지 생길 수 있음을 전제로 만료 판정을 `expiresAt <= now()` 비교로 구현해 "정확히 만료 시각" 의존을 없앱니다.
- 포크 환경이므로 업스트림 인프라 저장소의 알람 등록(모든 크론에 알람 필수)은 해당 없음. 대신 `oldest_pending_age` 등 아웃박스 메트릭과 크론 실패 로그를 운영 점검 항목에 포함합니다.

### R4. 알림 — 공용 Alert 모듈의 Provider로 등록

기능별 알림 발송기를 만들지 않고 `services/alert/providers/<name>-alert-provider.ts`에 `IResourceAlertProvider`를 구현해 `alertProviderRegistry.register(...)` 합니다. 그러면 채널(이메일, Slack, 웹훅, PagerDuty), 수신자 해석, 채널 설정 KMS 암호화, 중복 억제, 이력, 보존, 테스트 발송이 공짜로 따라옵니다.

| Provider (`resourceType`) | 트리거 | 대체하는 독자 설계 |
|---|---|---|
| `agent-vault.quota` | Event (`findEventTargets`) | `ce_av_session_log_storage.alertWebhookUrl`, Redis 1시간 Dedup, `ce-av-quota-alert-dispatcher` 큐 |
| `scim.token` | Scheduled (`findScheduledTargets`, 만료 14일/3일 전) | `ce-scim-token-expiry-sweep`의 자체 경고 메일 |
| `saml.certificate` | Scheduled | `ce-saml-cert-expiry-monitor`의 자체 경고 |
| `pam.resource-health` | Event | 헬스체크 실패 시 로그/상태만 갱신하던 부분 |
| `ldap.connection-health` | Event | `ce-ldap-health-check` 로그 전용 |

- 이벤트 트리거는 **중복 억제를 하지 않습니다**(발생한 이벤트는 다시 발견되지 않음). 쿼터 임계치(80%/100%)는 "넘는 순간 한 번"이므로 이벤트 발행 측에서 한 번만 emit되게(이전 값 < 임계치 ≤ 현재 값) 판정합니다. 쿼터를 상향/삭제하면 새 임계치 기준으로 다시 발화합니다(기존 Redis 키 무효화 로직 삭제).
- `alerts.resourceId`에는 FK가 없으므로 **알림 대상 리소스를 삭제·분리하는 모든 경로**(자격 증명/쿼터/SCIM 토큰/SAML 설정/PAM 리소스 삭제)는 `alertService.deleteAlertsForDeletedResource`(행이 사라졌을 때) 또는 `deleteAlertsForResource`(스코프만 벗어났을 때)를 호출해야 합니다. 명세 PAM 8.8의 "연결된 알림 Reap"은 이 함수 호출로 구체화합니다.
- **라이선스(6장 V6)**: 알림 모듈 본체는 플랜을 확인하지 않고, 개별 Provider가 필요하면 확인합니다(예: PAM 폴더는 `PamEnterpriseAlerting`). CE Provider는 플랜 검사를 넣지 않습니다. `supportsMultipleAlertsPerEvent`를 쓰는 Provider는 `alert_unique_single_per_event` 인덱스의 `NOT IN` 목록에 `resourceType`을 추가하는 마이그레이션이 필요합니다.

### R5. 승인 — `approval-policy` 모듈로 통합

> **OQ-014 확인(2026-12-11)**: `secret-access` 리소스 팩토리는 `ee/`에 의존하지 않아 재사용하지만, 레지스트리에 등록되어 있지 않다. CE가 `approvalResources[SecretAccess]` 등록과 정책·요청 생성 서비스를 직접 만든다. 상세는 OPEN_QUESTIONS.md OQ-014.

공식 문서: "per-product 승인 서비스, 요청 테이블, 리뷰 엔드포인트를 새로 만들지 말 것. 승인 유형은 하나의 확장점(`TApprovalResource`)으로 등록한다."

- 대상: 시크릿 접근 요청(`secret_access`), 시크릿 변경 요청(`secret_change`), PAM 접근 요청, AV `approval` 훅 승인.
- 각 유형을 `TApprovalResource`로 구현해 `server/routes/index.ts`의 `approvalResources` 맵에 등록합니다. 그러면 정책 CRUD, 요청 생성, 승인/거부, 그랜트 철회가 공용 `/v1/approval-policies/<type>/...` 엔드포인트로 제공됩니다.
- **유형 결정(6장 V2)**: `ApprovalPolicyType`은 닫힌 enum이며 정책 행의 `type`은 문자열 컬럼입니다. ① **시크릿 접근은 기존 `secret-access` 유형을 그대로 재사용**합니다(`secret-access-policy-factory`가 `ee/` 밖에 있고 이미 서비스에 주입되어 있음, `ce-secret-access`를 만들지 않음). ② **시크릿 변경은 `ee/` 밖에 리소스 구현이 없으므로** `secret-change`(CE 리소스 등록)를 enum에 추가해 직접 구현합니다. ③ PAM은 업스트림 `pam-access`가 업스트림 PAM 폴더/계정 테이블에 묶여 있어 CE의 `ce_pam_*`와 맞지 않으므로 `ce-pam-access`를 추가합니다. ④ AV 승인 훅은 `ce-agent-vault-request`.
- 제품 전용 서비스는 **제품 어휘**(리소스 해석, 알림, 읽기 모델)만 담당하고 *"허용 여부" 규칙은 리소스 구현에 둡니다*. 안 그러면 제품 API와 공용 API가 서로 다른 답을 냅니다.
- **`postApprovalRoutine`은 절대 던지면 안 됩니다**(승인이 이미 커밋된 뒤 실행되므로 던져도 취소 불가). 실패 시 감사 로그에 기록하고 `approvalPolicyService.notifyApprovedActionFailed`로 요청자와 승인자에게 알립니다.
- 요청을 취소/만료로 확정하는 경로는 같은 트랜잭션에서 `$emitClosures`를 호출하는 서비스 메서드(`cancelRequest`, `reapScope`, `reapSubject`, `expireOverdueRequests`)만 사용하고, `approval_requests`를 직접 UPDATE하지 않습니다. 따라서 `ce-approval-request-expiry-sweep`, `ce-pam-approval-expiry-sweep`는 `expireOverdueRequests` 호출로 축소됩니다.
- 승인자 Slack DM, 자동 승인 규칙(Jira/Linear/incident.io, AI 조건, 디바이스 포스처), 브레이크 글래스는 모듈이 제공하므로 **CE 자체 구현 범위에서 제외**합니다. 자동 승인 규칙을 노출할지는 `*_AUTO_APPROVAL_AVAILABILITY` 상수에 *명시적으로 나열한 것만* 허용하는 규칙을 따릅니다.
- 매뉴얼 정렬(R10): 접근 정책 옵션을 `Require Justification`, `Max Time Period`, `Request Expiration`, `Secret Path`(glob), `Environments`, 다단계(순차) 승인 체인으로 맞춥니다. 승인된 변경 요청은 자동 병합하지 않고 **요청자가 병합**합니다.
- 마이그레이션: `ce_approval_policies/requests/reviews`, `ce_access_grants`, `ce_pam_approval_policies`, `ce_pam_access_request_reviews`는 **이관 없이 삭제**합니다(OQ-010 결정: 로컬·데모 데이터뿐). 정책 비활성화(`isActive`)는 지원하지 않고 삭제로 대체하며 열린 요청은 소진합니다. `secret-change`(CE 리소스 등록)의 변경 커밋은 기존 `secret_approval_requests_secrets_v2`를 재사용합니다(OQ-022). 필드 대조는 7.6.

### R6. 객체 스토리지 + App Connection (모듈 확장)

- PAM 녹화와 AV 세션 로그의 외부 S3 저장은 각자 S3 클라이언트를 쓰지 않고 `services/object-storage`에 **네임스페이스를 등록**합니다(레코드 우선 경로, 부팅 시 충돌 검사).
  - PAM: `sessions/{sessionId}/recording/{file}`
  - AV: `sessions/{sessionId}/logs/{file}`
- **제약(6장 V3)과 확장 결정(2026-12-11)**: 업스트림 모듈은 `Default`와 `External`(AWS 연결 전용)뿐이고 네임스페이스는 `product: ProjectType`에 묶입니다. CE는 모듈을 **확장**합니다(업스트림에 공헌하지 않으므로 우리 포크에서 자유롭게 바꾸되, 병합 충돌을 줄이려 기존 파일은 분기만 추가하고 새 구현은 새 파일에 둡니다). 상세는 아래 R6-확장.
- 저장소 종류는 `default`(인스턴스 버킷), `external`(AWS 연결), **`s3-compatible`**(MinIO, GCS 상호운용 등), **`azure-blob`**, 그리고 DB 저장소(CE 기본값)입니다. 이 이름을 UI, API, 문서에서 일관되게 씁니다.
- 자격 증명은 `ce_pam_settings.encryptedS3Credentials`, `ce_av_session_log_storage.encryptedS3Credentials` 대신 **App Connection ID 참조**로 바꿉니다(AWS, S3 호환, Azure Blob Storage 연결). AWS 연결은 *Assume Role*(권장)이며, AV는 **ExternalId로 프로젝트 ID**를 보냅니다(매뉴얼의 신규 규칙).
- 저장 시 검증: 버킷 존재 확인과 쓰기 권한 확인. 실패하면 설정을 저장하지 않고 오류를 보여 줍니다. 브라우저가 직접 읽지 못하면 저장 후 경고(CORS 안내)를 표시합니다.
- 다운로드는 **서명된 링크(5분 만료)** 로 브라우저에 직접 제공합니다(`GET .../payload`가 복호화 프록시 역할을 하지 않음). 필요한 CORS 규칙을 UI에서 복사 가능하게 안내합니다.
- 보존: `DeleteObject` 루프(`ce-pam-recording-retention-sweep`) 대신 모듈이 붙이는 **보존 태그(retention tag)** + 버킷 라이프사이클을 사용합니다. DB 저장 행의 보존 정리는 크론으로 유지합니다.
- 연결 삭제 규칙: **사용 중인 AWS 연결은 삭제할 수 없고**, 사용 해제 후에만 삭제합니다.
- 암호화: 매뉴얼은 프록시/게이트웨이가 업로드 전 암호화하지만, CE는 서버가 브로커링하므로 **업로드 전 조직 KMS로 암호화**를 유지합니다(`.enc`).
- 기본 스토리지의 일일 업로드 상한(Infisical Cloud 전용 규칙)은 자체 호스팅 CE에는 적용하지 않습니다.
- 새 환경 변수가 필요하면 `upgrade-impact/changes/<name>.yaml` 조각을 추가합니다(루트 `AGENTS.md`의 Self-Hosted Upgrade Impact 규칙).

#### R6-확장. 객체 스토리지 공급자 추상화 (사용자 결정, 2026-12-11)

`lib/aws/s3.ts`의 `TS3Bucket`이 서비스에 요구하는 연산은 `presignGet`, `presignCreateOnlyPut`, `listPage`, `checkListAccess`, `writeTestObject` 다섯 개뿐이다. 이를 `IObjectStore`로 일반화하고 `TStorageConfig`에 종류를 추가한다.

| 종류 | 구현 | 연결 | 비고 |
|---|---|---|---|
| `default`, `external` | 기존 S3 구현 | AWS | 변경 없음 |
| `s3-compatible` | 같은 S3 구현 + `endpoint`, path-style | 기존 `s3-compatible` App Connection | `buildS3Client`가 이미 `endpoint`를 받는다. MinIO와 **GCS 상호운용(HMAC 키)** 을 이 종류로 처리한다(사용자 결정: GCS는 (a) 먼저) |
| `azure-blob` | `@azure/storage-blob`(이미 의존성에 있음)의 SAS URL | 기존 `azure-blob-storage` App Connection 재사용(사용자 결정) | 새 파일 `object-storage-azure-fns.ts` |

- **GCS 네이티브(V4 서명, `gcp` 연결 재사용)** 는 지금 만들지 않는다. 수요가 확인되면 `@google-cloud/storage` 추가(7일 릴리스 연령, FIPS 호환 확인)와 함께 별도 구현으로 추가한다.
- **구현 순서**: (1) `IObjectStore` 일반화와 `s3-compatible` 추가, (2) PAM 녹화와 AV 세션 로그를 모듈로 이전(자체 S3 클라이언트 제거), (3) `azure-blob`. GCS 상호운용은 (1)과 함께 열린다.
- **공급자별 차이를 인터페이스가 흡수해야 하는 것**:
  - **create-only 업로드**: S3는 서명에 조건을 넣는다. Azure SAS는 `If-None-Match: *`를 서명에 포함하지 못하고 클라이언트가 보내야 하므로, 서버가 강제할 수 없으면 경로 규칙(레코드 ID 포함 경로)과 사전 `exists` 확인으로 대체한다. GCS 상호운용의 S3 헤더 호환은 **미확인**이다.
  - **보존**: `default`에서만 `retention=Nd` 태그를 붙인다. `s3-compatible`은 태그를 지원하지 않을 수 있어 태그 시도 후 거부되면 태그 없이 저장하고 수명 주기 규칙 안내를 표시한다. Azure는 blob 태그(SAS에 태그 권한 필요) 또는 수명 주기 규칙, GCS는 수명 주기 규칙(경과 일수·접두사)만 있다. 인터페이스에 "보존 알림 방식"을 구현별 메서드로 둔다.
  - **CORS 검사(`presignCorsProbe`)** 와 브라우저 직접 다운로드는 공급자별 CORS 설정 안내가 다르다.
  - **SSRF**: 고객이 지정하는 `endpoint`는 연결 단계에서 검증한다(기존 `s3-compatible` 연결의 검증 범위는 미확인, 구현 시 확인하고 부족하면 Agent Vault S2의 연결 시점 IP 검사를 재사용).
  - **FIPS 이미지**: 비-AWS 엔드포인트의 TLS와 서명 해시 동작은 구현 시 확인한다.
- **진행(2026-12-11)**: 구현 순서 (1) 중 `s3-compatible` 종류를 추가했다(`ObjectStorageType.S3Compatible`, 기존 `s3-compatible` 연결의 엔드포인트·SSRF 방어 에이전트 재사용, 보존 태그는 `default`에만 붙임). `azure-blob`도 추가했다(`TObjectBucket` 인터페이스로 일반화, `object-storage-azure-fns.ts`): 기존 `azure-blob-storage` 연결의 계정 키는 공유 키 SAS, 클라이언트 시크릿은 사용자 위임 SAS로 서명한다. 업로드 링크는 생성(`c`) 권한만 줘서 기존 blob을 덮어쓸 수 없다(본문 크기·해시는 서명하지 못한다). 업로드하는 쪽은 `x-ms-blob-type: BlockBlob`를 보내야 한다. 보존 태그는 붙이지 않고 수명 주기 규칙에 맡긴다. 오류는 `RestError` 상태·코드로 분류한다. 아직 실제 Azure/Azurite에는 호출해 보지 않았다. `TObjectBucket`에 서버측 `putObject`(create-only)와 `getObject`를 더했고 폴더에 `put`/`get`을 노출한다. **PAM 녹화는 이전 완료**: `pam.session-recordings` 네임스페이스, 조직별 설정(`ce_pam_settings.recordingStorageType`, 앱 연결 ID, 버킷/컨테이너), 기존 S3 컬럼과 `CE_PAM_RECORDING_S3_*` 환경 변수는 제거하고 마이그레이션 `20261211120000`이 S3 설정 조직을 DB로 되돌린다. 기존 `s3` 녹화는 열 수 없다. AV 세션 로그는 이벤트 단위 DB 행이라 이전하지 않고 OQ-024로 남긴다.
- **미확인**: 기존 `azure-blob-storage` 연결의 인증 방식(계정 키 또는 서비스 주체)과 SAS 발급 권한 범위, Azure와 GCS의 create-only 동작.
- **PAM 녹화 이전 전까지**: PAM 녹화는 현재 S3 클라이언트(엔드포인트, path-style)를 유지한다. 이전은 (1) 이후에 한다.

### R7. 권한과 임시 접근 — 도메인 규칙에 위임

- **권한 캐시 무효화 호출 삭제**: Access Control의 `ActorGrantsCache`는 멤버십, 역할 할당, 커스텀 역할, 프로젝트 추가 권한, 속성의 **지문**이 바뀌면 자동으로 새로 읽습니다. 명세의 "권한 캐시를 즉시 무효화" 요구사항은 *호출*이 아니라 *결과*("다음 요청부터 0초 지연")로 다시 쓰고, 별도 무효화 코드를 두지 않습니다.
- **임시 접근 만료의 정합성은 읽기 시점이 보장**합니다(`ActorGrants.active(now)`가 만료된 임시 역할/권한을 매 읽기마다 제외). 따라서 `ce-access-temp-expiry-sweep`은 정합성 장치가 아니라 **행 정리와 만료 감사 이벤트 기록용 하우스키핑**입니다. 이 크론이 늦어도 권한은 만료됩니다.
- 쓰기는 `membershipService`, `roleService`, `privilegeService`(Access Control `ce/`)를 통해서만 합니다. 이 서비스들이 마지막 관리자 보호 락, 조직 접근 재조정 락, 규칙 템플릿 검증(`{{identity.*}}`만 허용), 사용 중 역할 삭제 방지를 이미 가지고 있으므로 CE 쪽에서 재구현하지 않습니다. **현황(6장 V7)**: `access-control-ce`는 이미 코어 테이블(`memberships`, `membership_roles`, `roles`, `groups`, 그룹 멤버십, `additional_privileges`)을 쓰고 CE 전용 테이블은 승인 계열과 `ce_org_additional_privileges`뿐입니다. 후자는 업스트림 `privilegeService`가 *프로젝트* 범위만 다루므로 **유지**합니다. 다만 코어 테이블을 DAL로 직접 읽고 쓰므로, 쓰기를 도메인 서비스로 옮기는 작업이 남아 있습니다.
- 그룹은 매뉴얼/문서상 EE 영역이므로 **CE 그룹은 독자 구현을 유지**하되, 멤버십 변경은 위 서비스의 `within(tx)` 합류를 따르고 제거 시 `access-control.membership.removed.v1`/`organization.membership.removed.v1` 이벤트가 *중복 발행되지 않도록* 합니다(`emitRemovalEvent:false` 규칙).
- 역할 의미 정렬(R10):
  - PAM: 폴더/계정 역할은 `admin`, `operator`, `connector`, `auditor`, 제품 수준 `Product Admin`. 프로젝트 역할은 `admin` 또는 member만. 제품 관리자는 역할이 없는 폴더/계정에는 아무 권한도 갖지 않음(거부는 아님).
  - Agent Vault: 프로젝트 `admin`/`member`, 접근 번들 역할은 `consumer`만, `admin` 슬러그 역할은 모든 번들에 접근.
- 권한 거부는 `permission.assert`로 던집니다(R1).

### R8. 사용자 식별·SSO·SCIM

- `ce_scim_external_ids`는 **`user_aliases`** 규칙을 따릅니다. SSO 로그인이 `externalId`를 `user_aliases`에 저장하므로, SCIM `userName` 매칭은 사용자의 **모든 alias**에 대해 `EXISTS`로 수행합니다(최신 alias만 비교하면 사용자가 목록에서 사라져 IdP가 재프로비저닝함).
- 해석 규칙: 정확한 `username` 조회가 *실패한 뒤에만* alias로 해석, `orgId`와 조직 범위 alias 유형으로 스코프, `externalId`는 **대소문자 구분 정확 일치**, 모호하면 오류(추측 금지), 결과는 `id`로 중복 제거.
- **프로비저닝된 placeholder 채택**(OIDC): placeholder가 로그인 조직 멤버십을 가진 경우에만 채택, 사람이 이미 점유한 계정(수락·이메일 인증·비밀번호 보유)은 거부, 비활성 멤버십은 `ForbiddenRequestError`로 거부(`null` 반환 시 새 계정이 활성 멤버십으로 생기는 사고 방지), 유니크 위반 복구는 savepoint 안에서.
- **프로필 동기화는 로그인을 절대 실패시키지 않음**: 조직이 SSO를 강제하고 도메인을 소유한 경우에만, 소유 도메인 → 소유 도메인으로만 이메일 변경, 점유된 주소에는 이름만 동기화하고 건너뛴 사유를 감사 기록. SCIM 이메일 변경은 SSO 강제 조직에서만 허용하고 점유 시 `409`(매뉴얼).
- **SCIM 그룹→조직 역할 매핑은 최초 프로비저닝 시에만 적용**(매뉴얼). 기존 사용자의 역할은 덮어쓰지 않습니다. 현재 명세의 "로그인마다 그룹 역할 재동기화"와 다르므로, `manageGroupMemberships`(그룹 소속 동기화)와 *역할 매핑*을 분리해 서술합니다.
- 조직 SSO 정책은 인증 플러그인이 **요청당 한 번** 세션에 대해 검사합니다. `sso-ce-session-service`는 이 검사와 중복되는 `enforceSso` 판정을 두지 않고, 로그인 시점 정책(`sso-ce-policy-fns`)만 담당합니다.
- 매뉴얼 전제: SCIM은 이메일 도메인 인증이 선행되고 SAML 또는 OIDC가 설정된 조직에서만 활성화. CE도 동일하게 적용하며 LDAP 단독은 불충족입니다(OQ-011, 사용자 결정 2026-12-11).
- 요청 한도: 공개 로그인/콜백/ACS/SCIM 라우트는 `readLimit`/`writeLimit` 프리셋 대신 로그인 전용 한도를 사용합니다(인증 토큰이 없으므로).

### R9. PITR / 시크릿 버전

- 매뉴얼의 커밋 모델: 환경·폴더 범위, 폴더 변경(이름, 설명)과 시크릿 변경(값, 코멘트, 태그, 메타데이터, 멀티라인), 커밋 해시, **Revert changes**(그 커밋 변경만 되돌림)와 **Roll back to this commit**(폴더 전체를 그 시점 상태로), **개인 오버라이드는 커밋과 롤백에서 제외**(롤백이 삭제하는 폴더 안의 것만 함께 삭제), 목록 검색(메시지, 시크릿 키, 폴더명)과 작성자 필터·정렬.
- 이 모델은 현재 명세의 `to_commit`/`revert_commit`, `SecretType.Personal` 제외와 일치합니다. 추가 정렬 항목: **커밋 해시 식별자, 검색(메시지·키·폴더), 작성자 필터, 폴더 변경 카테고리, "전체 상태 펼치기"**.
- **재사용 확정(6장 V1)**: 커밋은 커뮤니티 쓰기 경로(`secret-v2-bridge-fns`, `secret-folder-service`)가 이미 매 쓰기마다 `folderCommitService.createCommit`으로 기록합니다. 따라서 **`ce_pitr_commits`/`ce_pitr_commit_changes`와 `secret-pitr-ce-dal.ts`를 삭제**하고(현재는 같은 변경을 *이중 기록*), CE 라우터는 권한 검사 후 `folderCommitService`의 조회(`getCommitsForFolder`, `getCommitById`, `getCommitChanges`, `getCommitAuthorsForFolder`, `getCommitsCount`), 비교(`compareFolderStates`, `deepCompareFolder`), 복원(`revertCommitChanges`, `applyFolderStateDifferences`, `deepRollbackFolder`)을 호출하는 얇은 계층만 둡니다. `to_commit`은 롤백 계열, `revert_commit`은 `revertCommitChanges`에 대응합니다.
- 버전 보존 정리(`ce-secret-version-retention-sweep`)는 R3 규칙(틱은 빠르게, 프로젝트별 작업 분산)을 따르고, 최신 버전 1건·폴더별 최신 커밋 1건 보호 불변식은 유지합니다.

### R10. 매뉴얼 정합 (PAM / Agent Vault)

**PAM**
- 감사 이벤트명을 매뉴얼 표로 정렬(R1). 세션, 자격 증명 조회/로테이션, 계정·폴더·템플릿 CRUD, 멤버십, 접근 요청(생성/리뷰/자동 승인/그랜트 철회/정책 우회)을 포함.
- 감사 로그와 녹화의 역할 분리: 감사 로그는 "무슨 일이 있었나", 녹화는 "세션에서 무엇을 했나".
- 감사 로그 조회 범위: 폴더/계정 `admin`·`auditor`는 하위 계정 포함 조회, `Product Admin`은 폴더/계정에 속하지 않는 이벤트(템플릿, 제품 멤버).
- Windows/Windows AD 계정은 **외부 스토리지 필수**(템플릿이 외부 스토리지를 쓰기 전에는 계정은 만들 수 있으나 세션 시작 불가). 현재 RDP 녹화의 DB 10MB 제한을 이 규칙과 합쳐, 한도 초과 시 외부 스토리지 요구를 안내하는 400으로 처리합니다.
- 템플릿이 정책(사유 필수, MFA, 세션 최대 시간)과 녹화 저장소를 결정합니다. 현재 `ce_pam_settings` 조직 단일 설정은 **템플릿 단위 저장소 선택의 기본값**으로 격하합니다.
- 네트워크 경계: 업스트림 PAM은 항상 게이트웨이를 요구합니다. CE는 두 경로를 둡니다. `gatewayId`가 없는 리소스는 서버 직접 브로커링을 유지하고(의도적 편차), 사설망 대상은 공식 MIT `cli` 게이트웨이를 데이터 플레인으로 씁니다(OQ-020, 7.8, 07 §9).

**Agent Vault**
- 세션 로그 레코드 형식을 매뉴얼에 정렬: `ts`, `seq`, `proxyId`, `method`, `host`, `port`, `path`, `status`, `decision`(소문자: `brokered` 외 `discovery`, `skills`는 UI에서 **Passthrough**로 묶어 표시), `service`, `accessBundle`, MCP 요청이면 `serviceType:"mcp"`와 `mcp` 호출 객체. 로그는 *청크(암호화 배치)* 단위로 저장·조회하고 커서 페이지네이션(`nextCursor`)을 지원합니다.
- 기본 보존 **30일**(매뉴얼). 현재 90일 기본값은 30일로 낮추고 외부 스토리지에서만 더 길게 보관할 수 있게 합니다.
- 로그를 읽을 수 없을 때 오류 코드는 `AgentVaultSessionLogStorageUnavailable`로 통일하고 메시지에 이유를 담습니다.
- **웹훅 훅 프로토콜**을 매뉴얼에 맞춰 교체: 프록시가 **서명된 요청 설명**을 훅 서버로 보내고 서버는 **3초 안에** `allow`/`deny`로 답하며, 응답이 없거나 해석 불가면 **거부(fail-closed)**. 훅 URL에는 사용자명, 비밀번호, 쿼리, 프래그먼트를 허용하지 않습니다. 서명 비밀은 KMS로 암호화 저장하고, 서버는 자격 증명을 받지 않습니다. 훅은 서비스에 하나만 연결할 수 있고 하나의 훅을 여러 서비스에 쓸 수 있습니다. 자체 정책(트래픽 정책, 메서드/경로, 허용 도구)을 *먼저* 평가하고 위반 시 훅을 호출하지 않습니다. 변경은 다음 호출부터 적용됩니다.
- 세션 만료/취소, 접근 번들 규칙은 매 호출 DB 조회로 즉시 반영(현행 8.8 유지).
- 위임/오케스트레이터 개념(세션은 오케스트레이터가 번들을 결정하고 에이전트는 못 바꿈)을 문서화하고, 머신 아이덴티티가 세션을 만들 수 있는 번들 범위를 번들 접근 권한으로 제한합니다.

### R11. MCP — 공식 `infisical-mcp-server`를 수정 없이 사용

**결정 (OQ-017, OQ-018)**: 공식 `@infisical/mcp`(Apache-2.0)를 **포크하지 않고 그대로** 쓰며 stdio만 제공한다. 백엔드의 MCP HTTP 엔드포인트는 구현 단계에서 제거한다(사용자 승인).

**공식 서버가 제공하는 것 (재구현 금지)**
- `Infisical/infisical-mcp-server`: `src/index.ts` 한 파일의 stdio 서버(`@modelcontextprotocol/sdk` 1.x, `axios`, `zod`). 포트를 열지 않고 `INFISICAL_HOST_URL`로 REST만 호출하며 서버 자체는 권한을 강제하지 않는다(Infisical이 머신 아이덴티티 권한을 호출마다 강제).
- 도구 11종: `create-secret`, `update-secret`, `delete-secret`, `list-secrets`, `get-secret`, `create-project`, `create-environment`, `create-folder`, `list-folders`, `invite-members-to-project`, `list-projects`. 호출 엔드포인트는 `/api/v1/auth/universal-auth/login`, `/api/v4/secrets`, `/api/v1/workspace`, `/api/v1/folders` 등 표준 REST다.
- 인증은 `universal-auth`(토큰 자동 갱신)와 `access-token`. 운영 통제는 `INFISICAL_ENABLED_TOOLS`(허용 목록, 알 수 없는 이름이나 빈 값은 기동 실패, 꺼진 도구는 `tools/list`에서 숨김), `INFISICAL_MASK_SECRET_VALUES`(값을 `<masked>`로 바꾸고 값 자체를 요청하지 않음), `INFISICAL_AUDIT_LOG`(호출마다 JSON 한 줄을 stderr로, 값·시크릿·토큰은 기록하지 않음). 텔레메트리 없음, `HTTPS_PROXY` 준수, 도구 실패는 `isError` 결과.

**CE 작업은 이것뿐이다**
1. 원본이 호출하는 엔드포인트 11종이 CE 백엔드에서 막히지 않는지(플랜 게이트, 응답 형태) **호환 확인 테스트**로 검증한다(가짜 서버가 아니라 CE 백엔드 상대).
2. 백엔드의 `POST /api/v4/ce/agent-vault/proxy/mcp`, `handleMcpJsonRpc`, `BUILTIN_AGENT_VAULT_MCP_TOOLS`, `skillsToMcpToolList`를 제거한다(S3 관련 함수는 `agent-vault-ce-mcp-s3-fns.ts`에서 분리하고 파일 이름에서 `mcp`를 뺀다).
3. 로컬 가이드의 `.mcp.json` 예시를 `npx -y @infisical/mcp` 형태로 바꾼다(LOCAL_DEPLOYMENT_AND_AGENT_SKILLS.md).

**만들지 않는 것**: Agent Vault·PITR용 MCP 도구, 세션 토큰 인증 모드, HTTP 전송, 플랫폼 `/api/mcp`(OAuth, Secrets Management 전용)에 CE 도구 등록(새 `OauthScope`가 필요하고 같은 기능을 공식 stdio 서버가 머신 아이덴티티 기준으로 제공). 원격 에이전트가 HTTP만 쓸 수 있으면 에이전트 쪽 `mcp-remote` 같은 브리지를 쓴다. Agent Vault는 프록시(`HTTPS_PROXY`, 08 포워드 프록시)와 공식 경로로 정렬한 REST로 쓴다. 필요가 확인되면 포크 대신 별도의 작은 패키지로 만든다.

**(C) Agent Vault의 "MCP 서버 서비스" 유형** (에이전트가 원격 MCP 서버를 자격 증명 없이 사용)
- 매뉴얼의 서비스 모델에 정렬합니다: 전송은 **Streamable HTTP**(기본) 또는 **SSE**, 서버 URL은 `https://`만 허용하며 사용자명·비밀번호·쿼리·프래그먼트 금지. 서비스는 서버 URL **호스트 전체**를 덮고(기본 포트 443 외 포트를 쓰면 그 포트만), **같은 번들 안에서 같은 호스트를 덮는 서비스 둘은 만들 수 없습니다**(호스트 충돌 규칙, HTTP API 서비스와 공통).
- 자격 증명 유형: OAuth(공급자가 refresh token을 주면 만료 전 갱신, 안 주면 재승인), OAuth 변수, Bearer 토큰(헤더 이름·접두 변경 가능). **멤버 제공(Member provided)** 모드에서는 세션을 만든 멤버의 자격 증명을 쓰고, 머신 아이덴티티가 *사용자 대신* 만든 세션은 그 사용자의 자격 증명을, 설정 전에는 요청을 거부합니다. 머신 아이덴티티는 OAuth 계정을 연결할 수 없으므로 자기 세션에서 멤버 제공 OAuth 서비스는 쓸 수 없습니다.
- **허용 도구(Allowed tools)**: 기본은 서버의 모든 도구 허용이며, 선택한 도구만 허용하도록 제한할 수 있습니다. SDK 문서의 게이트웨이 항목은 연결 재사용만 다루고 `tools/call` 가로채기·중계 API는 제공하지 않으므로, 구현은 프록시되는 JSON `POST` 본문을 **직접 JSON-RPC로 파싱**해 `method === "tools/call"`이면 `params.name`을 허용 목록과 비교하고 밖이면 업스트림 호출 전에 거부합니다(배치 배열이면 모든 요소를 검사하고 하나라도 밖이면 전체 거부). SDK의 클라이언트 쪽 `StreamableHTTPClientTransport`는 이 경로에 쓰지 않습니다(프록시는 바이트 단위 중계). 훅은 서비스당 하나이며 특정 도구에만 적용할 수 있습니다.
- 사용자 지정 헤더(조직 ID 등)는 자격 증명 헤더 및 프록시가 직접 설정하는 헤더(`Host`, `Content-Length` 등)와 같은 이름이면 저장을 거부합니다.
- 세션 로그: MCP 서비스 요청은 `serviceType:"mcp"`와 호출 목록(`mcp`)을 남깁니다(R10 형식).
- 이 유형은 기존 `ce_av_credentials`(인증 유형별), `ce_av_oauth_*`, `ce_av_variables`를 재사용하고 서비스 종류 컬럼과 허용 도구 목록만 추가합니다.

## 3. 마이그레이션 계획 (신규, 모두 `down` 포함)

| 파일(예정) | 내용 |
|---|---|
| `2026121100xxxx_ce-approvals-drop.ts` | R5: `ce_approval_*`, `ce_access_grants`, `ce_pam_approval_policies`, `ce_pam_access_request_reviews` **삭제**(이관 없음, OQ-010). 공용 승인 테이블은 업스트림 기존 것을 쓴다 |
| `..._ce-object-storage-refs.ts` | R6: `ce_pam_settings`/`ce_av_session_log_storage`의 S3 자격 증명 컬럼 제거, `connectionId`(App Connection)와 저장소 종류 추가 |
| `..._ce-av-log-chunks.ts` | R10: 로그 청크 저장 형식, 보존 30일 |
| `..._ce-pitr-drop.ts` | R9: `ce_pitr_commits`, `ce_pitr_commit_changes` 제거(업스트림 `folder_commits` 사용). `secret-pitr-ce-dal.ts`와 쓰기 경로의 이중 기록 호출도 삭제 |
| `..._ce-scim-aliases.ts` | R8: `ce_scim_external_ids` → `user_aliases` 정렬 |
| `..._ce-av-mcp-service-type.ts` | R11-C: 서비스 종류(`http`/`mcp`/`postgres`/`mysql`/`ssh`), `transport`, `allowedTools`, 번들 내 호스트 유일성 제약 |
| `..._ce-av-traffic-policy.ts` | S5·7.3: 프록시/볼트 트래픽 정책(`any-host`/`service-hosts`, 기본 `service-hosts`), Exceptions, 훅 서명 비밀 |
| `..._ce-av-proxies.ts` | 08 포워드 프록시: `ce_av_proxies`(토큰 해시, 프록시 단위 CA와 KMS 암호화 키, 지문, 하트비트), 기존 프로젝트 단위 `ce_av_proxy_cas` 대체 |
| `..._ce-pam-gateway.ts` | 7.8: 게이트웨이/릴레이, CA, 세션 업로드 토큰, 녹화 세션 키(스파이크 OQ-023 이후 확정) |

테이블을 제거하거나 컬럼을 바꾸는 마이그레이션과 동작이 바뀌는 보안 수정(S1, S4, S5)은 자체 호스팅 운영자가 알아야 하므로 `upgrade-impact` 조각(`database`, `breaking`)을 함께 추가합니다(사용자 승인: 외부 배포 없음, 전부 적용).

## 4. 테스트 계획 (재설계분)

- **R1**: 카탈로그 스냅샷 타입 컴파일 테스트, 커밋 후 기록(롤백 시 미기록) 단위 테스트, 타 조직 `projectId` 거부.
- **R2**: 소비자 컨트랙트(`Retry` → 백오프 → `isFinalAttempt` DB 폴백), 같은 이벤트 중복 전달 시 멱등, 롤백 시 이벤트 미기록(통합 테스트, Postgres).
- **R3**: 다중 파드 시나리오(파드 A가 연 소켓을 파드 B의 크론 틱이 DB에서 종료 처리 → 파드 A의 로컬 스위퍼가 소켓을 닫음), 만료 판정이 지터에 둔감함.
- **R4**: 쿼터 임계치 교차 시 정확히 1회 발화, 한도 상향 후 재발화, 대상 삭제 시 알림 정리.
- **R5**: `postApprovalRoutine` 예외 비전파, 만료/취소 시 클로저 이벤트, 자가 승인 금지, 변경 요청 병합 원자성.
- **R6**: 저장 시 버킷 검증 실패면 미저장, 사용 중 연결 삭제 거부, 서명 링크 5분 만료, 업로드 실패 폴백.
- **R7**: 임시 역할이 크론 없이도 만료 시각 이후 즉시 거부됨(읽기 시점 필터).
- **R8**: 다중 alias 사용자의 `GET /Users?filter=userName eq` 가시성, 모호 alias 오류, 비활성 멤버십 채택 거부, 점유 주소 `409`.
- **R11**: 공식 `@infisical/mcp`를 CE 백엔드에 붙여 11개 도구가 동작하는지 호환 확인 테스트, 허용 목록 밖 도구 숨김. (C) 허용 도구 밖 `tools/call` 거부(배치 포함), 같은 호스트 서비스 중복 생성 거부, 멤버 제공 자격 증명 미설정 시 거부는 백엔드 단위/통합 테스트.
- **S1~S10**: 각 결함마다 먼저 실패하는 재현 테스트(리다이렉트 비추종, `[::1]`·hex-mapped·100.64/10 차단과 DNS 실패 거부, 소문자 `x-api-key` 중복 헤더 제거, 훅 파싱 실패 거부, 빈 `allowedHosts` 거부, 본문/응답 상한, 로그에서 쿼리 제거, CRLF 치환 거부, OAuth refresh 합치기, 인증 실패 throttle). 08 §보안 요구사항에 케이스를 둔다.
- **R6 확장**: `s3-compatible`(MinIO)·`azure-blob` 서명/목록/create-only 동작, 보존 태그 거부 시 폴백, 엔드포인트 SSRF 검사.
- **G (게이트웨이)**: 스파이크(OQ-023)에서 실제 공식 `cli` 게이트웨이 바이너리로 enroll → 접속 → 녹화 업로드 e2e, 계약 회귀 테스트(버전 고정).
- **E2E(Playwright)**: 기존 스크린샷 시나리오는 유지하되 승인/스토리지 설정 화면이 공용 모듈 연결로 바뀐 부분만 갱신.

## 5. 적용 순서 (권장)

0. **S1~S10 (Agent Vault 보안 수정)**: 설계 선택이 아니라 현재 코드의 결함이므로 가장 먼저, 변경 단위마다 테스트를 붙인다(사용자 승인).
1. R1(감사) → R3(스케줄러 정리) → R7(캐시 무효화 호출 제거) → R11(백엔드 MCP 엔드포인트 제거와 호환 확인 테스트) → R2(아웃박스) → R4(알림) → R6(스토리지 확장 후 PAM·AV 이전) → R5(승인, 가장 큼) → R8 → R9 → R10 → R11-C(MCP 서버 서비스 유형).
2. 병행: AV 공식 API 경로 정렬(7.3), 포워드 프록시(08), PAM 정책 규칙·접근 단계 계약(7.4), **PAM 게이트웨이 스파이크(OQ-023)**.

앞 단계일수록 되돌리기 쉽고 뒤 단계가 의존합니다(R4·R6는 R2의 소비자에 의존).

## 6. 검증 결과 (형제 모듈 소스 확인, 2026-12-11)

`ee/`를 제외한 소스를 읽어 확인한 사실입니다. 아래가 위 설계의 근거입니다.

- **V1 PITR**: `folderCommitService.createCommit`을 `secret-v2-bridge-fns`(생성/수정/삭제/벌크 5곳)와 `secret-folder-service`(폴더 생성/이름 변경/삭제 등 5곳 이상)가 호출합니다. 서비스는 조회, 비교, 체크포인트, 복원(`revertCommitChanges`, `applyFolderStateDifferences`, `deepRollbackFolder`)까지 갖췄고 `pitRecovery` 플랜 검사는 서비스에 없습니다(리소스 한도 조회만 `licenseService.getPlan`). 플랜 게이트는 `ee/`의 PIT 서비스에 있을 것으로 보이며 열람하지 않았습니다. **결론**: 현재 `ce_pitr_*`는 업스트림과 같은 변경을 따로 한 번 더 기록하는 중복입니다.
- **V2 승인**: `ApprovalPolicyType`에 `secret-access`, `secret-change`, `pam-access` 등이 있고, `approval-policy-routers`(`/v1/approval-policies`)에는 플랜 검사가 없으며 서비스는 PKI 승인에만 `PkiApprovals`를 확인합니다. `secret-access` 리소스 팩토리는 `ee/` 밖에 있고 서비스에 주입되지만, 레지스트리(`approvalResources`) 등록 위치는 이번에 끝까지 추적하지 못했습니다. **구현 시 첫 확인 항목**: `ApprovalPolicyType.SecretAccess` 항목이 레지스트리에 있는지, 없다면 한 줄로 추가. `secret-change`는 `ee/` 밖에 리소스 구현이 없습니다.
- **V3 객체 스토리지**: 모듈에 라이선스 참조 없음. `TStorageConfig`는 `Default`와 `External`(AWS 연결 ID, 버킷, `AWSRegion`, 키 접두, `projectType`)뿐이고, `at(config).forOrg(orgId)`가 검사(`check`), 서명 PUT/GET, 목록, CORS 프로브를 제공합니다. 보존 태그(`retention=<N>d`, 기본 30일)는 **기본 저장소에만** 붙고 고객 버킷은 고객이 관리합니다. 등록된 네임스페이스는 AV 세션 로그(`ee/` 파일에서 정의) 하나입니다. 기본 저장소는 `OBJECT_STORAGE_S3_*` 환경 변수가 없으면 "미설정"(`Unconfigured`)입니다.
- **V4 감사 로그**: Recorder 모듈(`ce/`)의 내보내기 목록 확인. 이벤트 카탈로그에 `AGENT_VAULT_*`와 `PAM_*`가 이미 있음(위 R1). CE 라우터는 아직 레거시 `createAuditLog` 호출.
- **V5 MCP**: 공식 저장소 `infisical-mcp-server`는 stdio 서버(포트 없음, 머신 아이덴티티, REST 호출)이고 플랫폼 서버(`/api/mcp`)는 OAuth 사용자용입니다. 후자의 구현은 `createMcpHandler(() => createMcpServer(...), { maxSubscriptions: 0 })`를 요청마다 만들고 `mcpHandler.fetch($toWebRequest(req, mcpResource), { parsedBody: req.body })` 후 `close()`를 호출하며, 라우트 한도는 `mcpLimit`입니다. `server/routes/mcp/tools/`에는 `secret-manager.ts` 하나, `PRODUCT_TOOLS` 항목도 하나입니다. 서버는 요청마다 `McpServer`를 만들고 `capabilities: { tools: { listChanged: false } }`로 둡니다(토큰의 도구 목록은 불변).
- **V6 알림**: 레지스트리 등록(`alertProviderRegistry.register`)은 `server/routes/index.ts` 상단에 모여 있고 기존 Provider(게이트웨이, 허니 토큰, 아이덴티티 자격 증명, PAM 폴더, 시크릿 로테이션/동기화/스캐닝/리마인더, 감사 로그 스트림, 인증서 3종). 모듈 본체에 플랜 검사 없음.
- **V7 접근 제어**: 위 R7. `ce_org_additional_privileges`는 유지, `ce_approval_*`/`ce_access_grants`는 R5로 제거 대상.

### 설계 변경 요약 (확인 결과 반영)
| 항목 | 변경 |
|---|---|
| PITR | `ce_pitr_*` 테이블과 DAL **삭제**로 확정, 얇은 라우터 계층만 유지 (이중 기록 제거) |
| 시크릿 접근 승인 | `ce-secret-access` 신설 **취소**, 기존 `secret-access` 유형 재사용 |
| 시크릿 변경 승인 | 기존 enum 값 `secret-change`에 CE 리소스를 직접 등록(레지스트리에 항목 없음, 사용자 결정 A). 새 `ce-` 유형을 만들지 않음 |
| 스토리지 | 공유 모듈을 확장: `s3-compatible`(MinIO, GCS 상호운용), `azure-blob` 추가. 이전에 명세한 S3 엔드포인트/경로 스타일 옵션은 `s3-compatible`로 유지(R6-확장) |
| 감사 | 기존 `PAM_*`/`AGENT_VAULT_*` 이벤트 재사용, 라우터의 레거시 호출은 점진 이전 |
| MCP | 포크 없이 공식 `@infisical/mcp`를 그대로 사용(R11) |

---

## 7. 별도 공식 저장소 대조 결과 (v3.1, 2026-12-11)

조사 대상은 Infisical 조직의 공개 저장소 중 우리 기능과 겹치는 것들입니다. `ee/` 경로는 열지 않았고, 응답 필드 등 일부는 SDK 모델 기준입니다. 정적 읽기만 했으며 실행 검증은 하지 않았습니다.

### 7.1 저장소별 라이선스와 재사용 판정

| 저장소 | 라이선스 (LICENSE 확인) | 우리와의 관계 | 판정 |
|---|---|---|---|
| `infisical-mcp-server` | Apache-2.0 | R11 | 포크해 사용 (R11 본문) |
| `agent-vault` (독립 OSS) | MIT, `ee/` 예외 (트리에 `ee/` 없음) | 08 명세, `agent-vault-ce` | **설계만 차용**. README가 "플랫폼 내장 Agent Vault를 쓰라"고 하며 더는 권장·유지보수되지 않음. 코드를 가져오면 저작권 고지 유지 필요, 번역·포팅은 clean-room 훼손 |
| `cli` (PAM 게이트웨이 핸들러, Agent Vault 프록시) | MIT, `ee/` 예외 (트리에 `ee/` 없음) | 07, 08 | 전략 C(7.4)의 근거. 코드 차용은 고지 유지 |
| `ai-skills` | MIT | LOCAL 가이드 | 보조 경로로 병기 (7.5) |
| `claude-plugins`, `codex-plugins` | LICENSE 파일 없음 | 무관(시크릿 스캐너 훅) | 참고만, 재사용 금지 |
| `terraform-provider-infisical` | MPL-2.0 (파일 단위 copyleft) | 경로 호환 | 코드 복사 금지, 계약만 참고 |
| 각 언어 SDK, `kubernetes-operator` | LICENSE 있으나 SPDX 미판정 | 경로 호환 | 본문 미확인, 재사용 전 직접 확인 |

### 7.2 Agent Vault 보안 결함 (우리 코드에서 직접 확인함)

공식 `agent-vault`의 `netguard`, `broker`, `mitm`, `oauth`, `ratelimit` 설계와 대조해 아래를 확인했고, 모두 **구현 단계의 필수 수정**으로 둡니다. 번호는 보안 영향 순입니다.

| # | 결함 (확인 위치) | 요구사항 |
|---|---|---|
| S1 | `fetch`가 리다이렉트를 기본으로 따라감(서비스 코드에 `redirect` 지정 없음). 이동 대상에 SSRF·`allowedHosts` 재검사가 없고, 쿼리/커스텀 헤더 인증이 다른 호스트로 샐 수 있음 | `redirect: "manual"`로 3xx를 그대로 반환. 따라가는 기능을 넣으면 hop마다 SSRF, `allowedHosts`, 자격 증명 재검증 |
| S2 | SSRF 검사가 `dns.lookup` 사전 검사 후 `fetch`가 다시 resolve(TOCTOU, rebinding 가능). `new URL("http://[::1]/").hostname`이 `[::1]`이라 `net.isIP`가 0을 반환(실행 확인), 이후 `dns.lookup` 실패를 허용으로 처리하는 경로가 있음. `::ffff:7f00:1`(hex mapped)와 100.64/10(CGN) 미차단, `startsWith("fc")`는 도메인명에도 걸림 | 연결 시점 검사(undici `Agent`의 `connect.lookup` 또는 소켓 `connect` 훅)에서 **실제 접속 IP**를 판정. 대괄호 제거, `Unmap`, 파싱 불가·DNS 실패는 거부(fail-closed). 차단 대역에 100.64/10, `fe80::/10`, `fc00::/7`, `0.0.0.0`, `::` 포함, 메타데이터 주소는 항상 차단 |
| S3 | 에이전트 헤더 중 `host/authorization/content-length`만 제거. `x-api-key`처럼 대소문자가 다르면 주입 헤더와 둘 다 남음. `Connection`, `Transfer-Encoding`, `Cookie`, `Proxy-Authorization`, `X-Forwarded-*`도 통과 | 주입할 헤더 키를 **대소문자 무시로 먼저 제거**하고, hop-by-hop과 `Connection:`에 나열된 헤더, `Proxy-Authorization`, `Cookie`, `X-Forwarded-*`를 제거한 뒤 마지막에 설정해 "주입값이 항상 이긴다" 보장 |
| S4 | webhook 훅이 응답 JSON 파싱에 실패하면 `allow: true`(fail-open, 서비스 코드 `resp.json().catch(() => ({ allow: true }))`). 3초 타임아웃과 URL 검증이 없음 | 09 §R10 규칙대로 fail-closed. 3초 안에 명시적 `allow`/`deny`가 아니면 거부, 훅 URL에 SSRF 가드(S2)와 userinfo/쿼리 금지, 로그에는 `scheme://host`만. 서명은 Standard Webhooks(`webhook-id`, `webhook-timestamp`, `webhook-signature`, `v1,base64(HMAC-SHA256(secret, id.ts.body))`)로 맞추고 본문 prefix와 응답 크기 상한(공식: 1 MiB, 64 KiB) |
| S5 | `allowedHosts`가 비어 있으면 모든 호스트 허용 | 비어 있으면 **거부**. 공식의 `unmatched_host_policy`(`passthrough`/`deny`)에 해당하는 설정을 두되 CE 기본값은 `deny` |
| S6 | 요청·응답 크기 상한과 업스트림 타임아웃이 없고 응답을 `text()`로 통째로 읽음(MCP S3 HEAD만 4초 타임아웃) | 요청 본문 상한, 응답 상한, 연결·헤더·전체 타임아웃을 설정값으로 두고 응답은 스트리밍. 마스킹이 필요하면 상한 안에서만 수행하고 초과 시 거부 |
| S7 | 세션 로그에 `targetUrl` 전체 저장(`query_param` 인증 키가 로그에 남을 수 있음) | 쿼리 문자열은 저장하지 않거나 값을 마스킹. 공식은 method/host/path/status/latency/서비스/자격 증명 키 이름만 기록 |
| S8 | `{{credential.*}}`, `{{var.*}}` 치환에 CRLF 가드와 표면별 인코딩이 없는 것으로 보임(정독하지 못함, 구현 시 확인) | 치환 표면(`path`/`query`/`header`/`body`)을 선언하게 하고, 헤더 값의 CR/LF 거부, path는 `PathEscape`, query는 `QueryEscape`, JSON/form 본문은 형식별 인코딩 |
| S9 | OAuth refresh에 동일 키 동시 실행 방지가 없고 `tokenUrl`에 SSRF 가드·타임아웃이 없음. 호스트 와일드카드 `*.`가 여러 단계를 허용, 경로 패턴을 RegExp로 변환(backtracking 위험) | 동일 키 refresh를 하나로 합침(만료 5분 전 갱신), `tokenUrl`에 S2·S6 적용, `*.x.y`는 한 단계만, 경로 glob은 RegExp 없이 구현하고 `**`는 금지 |
| S10 | 프록시 인증 실패 throttle과 동시성 제한이 없음 | IP별 인증 실패 슬라이딩 윈도(공식: 5분 50회), 세션·볼트별 토큰 버킷과 동시 요청 상한, 초과 시 429와 `Retry-After` |

**우리가 공식보다 앞선 부분(유지)**: 응답 속의 자격 증명 echo 마스킹(`redactLeakedSecrets`, 단 6자 미만과 인코딩 변형은 못 잡으므로 한계를 문서화), HTTP 메서드 allow-list, 훅, PII, 스킬, 월간·토큰 쿼터. 공식에는 이 기능들이 없습니다.

**명세와 구현의 불일치**: 08의 8.6-3(프로젝트 CA 기반 CONNECT 포워드 프록시)은 `tools/agent-vault-ce-cli`에 `CONNECT`, `forward`, `tls.` 코드가 없어 **미구현**입니다(grep 확인). 명세에 "미구현"으로 표기하고, 구현할 때는 다음을 요구사항에 넣습니다: 루트 CA는 `MaxPathLenZero`와 1년 유효기간(공식 독립판 루트는 NameConstraints 없이 10년, NameConstraints는 MITM CA에 쓸 수 없어 철회, 08 항목 12 참조), leaf는 SNI 검증과 24시간 TTL, 인증(`Proxy-Authorization`) 후에 hijack, ALPN은 `http/1.1` 고정, CONNECT 목적지를 클로저에 고정(이후 `Host` 변경 무효), 업스트림은 시스템 trust store로 엄격 검증, `isValidHost`가 `@ ? # / \ %`와 공백 거부.

### 7.3 Agent Vault: 공식 플랫폼 API와의 모델 차이

- 공식 플랫폼 Agent Vault는 **별도 proxy 프로세스**(`infisical agent-vault proxy`)가 proxy token으로 서버를 폴링하는 구조이고(`bootstrap`, `heartbeat`, `resolve`, `usage`, `credential-refresh`, `sessions/{id}/logs/chunks`), 우리 CE는 **백엔드 내장 브로커 + `av_sess_` 토큰** 구조입니다. 그래서 공식 Go/Node/Python SDK, CLI, `agent-reference-architectures`는 우리 백엔드에서 동작하지 않습니다(404).
- 세션·번들·위임 REST는 SDK 3종이 같은 경로를 쓰므로 **주 경로를 공식 형태로 맞추는 안**이 가장 이득이 큽니다: `POST/GET /api/v1/agent-vault/sessions`, `GET/PATCH /sessions/{id}`, `POST /sessions/{id}/revoke`, `/api/v1/agent-vault/access-bundles`(+`/{id}/members`, `/members/available`), `/api/v1/agent-vault/delegations`. 공식 세션 요청은 `projectId`, `accessBundle` 또는 인라인 `services[]`, `ttl`(예: `"1h"` 문자열), `label`, `metadata`, `onBehalfOf{userEmail|userId}`이고 응답은 `{session:{id, projectId, token(생성 시 1회), expiresAt, accessBundle, services, metadata}}`입니다. 우리 세션 API에 없는 `onBehalfOf`, `metadata`, `label`을 추가합니다. 기존 `/api/v1|v4/ce/agent-vault/projects/:pid/...`는 별칭으로 남깁니다.
- 공식 계약 중 우리 명세에 반영할 것: 서비스 유형 `http|mcp|postgres|mysql|ssh`, 자격 증명 유형 `bearer|basic|passthrough|ssh-key`, 치환 표면 `path|query|header|body`, `trafficPolicy` `any-host|service-hosts`, 멤버 유형 `user|machineIdentity|group`(grant/revoke 본문 `{userIds, machineIdentityIds, groupIds}`), 위임 `scope: all-members|selected`, 세션 `status: active|revoked|expired`와 목록 `scope=mine|all`.
- **재시도 안전성**: 세션 생성, 토큰 회전, grant/revoke, 삭제는 SDK가 재시도하지 않는 호출입니다. 우리도 멱등 키 또는 409 계약을 명세에 정합니다.
- 공식 proxy 프로세스와 `INFISICAL_AGENT_VAULT_PROXY_TOKEN` 흐름은 **지원하지 않는다**고 명세에 명시합니다.
- 공식 hook 계약(`services[].hook`의 `methods`, `paths`, `tools` 좁힘, method override 헤더·`_method`·폼 POST를 해당 메서드로 간주하는 보수적 매칭)을 훅 명세에 반영합니다. 세션 로그 청크 메타(`chunkId`, `ciphertextSha256`, `recordCount`, `decisionCounts`, `llmUsage`)와 resolve 응답의 `session.actor/onBehalfOf/metadata`도 로그 레코드 필드에 반영합니다. 공식은 로그 암호화를 클라이언트(프록시)가 하고(AES-256-GCM, AAD `SHA256("sessionID|chunkID|v1")`) 서버는 ciphertext만 보관하지만, 우리는 서버 직접 브로커링이라 org KMS 암호화를 유지합니다.

### 7.4 PAM: 공식 `cli` 게이트웨이와의 차이와 전략

공식은 CLI가 `POST /v1/pam/accounts/access`로 mTLS 인증서 두 벌(relay, gateway)을 받아 로컬 터널을 열고, 게이트웨이가 `GET /v1/pam/sessions/{id}/credentials`로 자격 증명과 `policyRules`와 녹화 키를 받아 프로토콜 핸들러가 집행하는 구조입니다. 핸들러는 postgres, mysql, mssql, oracledb, mongodb, redis, clickhouse, snowflake, ssh, kubernetes, aws-iam, gcp-service-account, azure-cli, windows(RDP)입니다. 우리 `pam-ce-broker.ts`는 백엔드가 직접 연결하므로 사설망 대상에 닿지 못하고 와이어 프로토콜 수준 정책이 없습니다(07 §9의 의도된 편차).

**결정(2026-12-11, OQ-020)**: 사설망 대상이 필요하므로 게이트웨이를 구현 범위에 포함한다(방안은 7.8). 단계는 (1) 아래 1~5(정책 규칙, 접근 단계 계약, 녹화 청크, 대상 TLS, TTL)를 **백엔드 직접 브로커링에 먼저 적용**하고, (2) 게이트웨이 최소 계약과 mTLS PKI를 `gatewayId`가 있는 리소스에 구현한다.

1. **정책 규칙 모델**(현재 가장 큰 공백): 계정 단위 `command-blocking`(정규식, 차단 이벤트를 `[BLOCKED]`로 기록), `output-masking`(패턴, 계정 자격 증명, 신용카드), `session-log-masking`(패턴, 내장 탐지). 브로커가 집행하고, 공식 `policyRules` 응답 형태를 따른다. SSH 출력 마스킹 계정은 포트 포워딩과 파일 전송을 차단한다.
2. **접근 단계 계약**: `PAM_APPROVAL_REQUIRED` 오류명, 응답의 `accessStatus: none|pending|granted`와 `grantExpiresAt`, 승인 정책 경로 `/api/v1/approval-policies/pam-access`(제네릭 형태, R5와 일치), 디바이스 검증 단계.
3. **녹화 청크**: AES-256-GCM, AAD `SHA-256("{projectId}|{sessionId}|{chunkIndex}|{storageBackend}|v1")`, 오프셋 재개(`event-batches?startOffset`), 업로드 실패 시 디스크 큐 재시도. 이벤트에는 `elapsedTime`과 `Blocked` 플래그.
4. **대상 TLS**: `sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`(대상별 CA)까지 확장하고 기본은 검증 켜짐.
5. **TTL**: 만료 시 소켓 단위 종료와 `OnActivity` 기반 idle 종료(09 R3의 소켓 스위퍼에 포함). 클라우드 토큰(GCP/Azure) 계정은 토큰 최대 수명을 별도 제한.
6. **게이트웨이**: 계약 전체(엔드포인트, PKI, 자격 증명 응답, 녹화)는 [07 §9 PAM 게이트웨이](./07-pam.md)와 7.8에 있다. `gatewayId`가 지정된 리소스에만 적용하고 그 외는 직접 브로커링을 유지한다.
7. CLI 래퍼의 오류 출력을 공식 `CLI.md` 규약 `{"error":{"code","message","next"}}`에 맞춘다.

확인하지 못한 것: 핸들러 내부(쿼리 로깅, MySQL/MSSQL의 정책 적용 여부), 게이트웨이 enroll와 PKI 발급 세부, 우리 `pam-ce-service.ts`와 녹화·디스커버리 구현.

### 7.5 그 밖의 호환성과 문서

- **승인 정책 경로**: terraform provider는 `POST /api/v1/access-approvals/policies`(본문 `projectSlug, environments, secretPath, approvers[{type,id|username}], bypassers, approvals, enforcementLevel, allowedSelfApprovals, maxTimePeriod, requestExpirationTime`)와 `POST /api/v1/secret-approvals`를 씁니다. R5의 제네릭 `approval-policy` 통합 위에 이 경로들이 얇은 호환 계층으로 얹히도록 02 명세에 필드 대응표를 추가합니다(구현 시 02의 필드와 대조 필요, 이번엔 정독하지 못함).
- **호환 대상이 아닌 것**: PITR/커밋, SCIM, SSO(OIDC/SAML/LDAP) 설정은 공식 SDK와 terraform에 계약이 없으므로(terraform에는 `email_domain`만 있음, 파일명 기준) "공식 클라이언트 호환 대상 아님"으로 01, 03~06 명세에 명시합니다. operator, CSI provider, agent injector는 코어 경로(`/api/v4/secrets`, `/api/v2/folders`, 인증 방식들)만 쓰고 enterprise 전용 엔드포인트 의존은 찾지 못했으므로 영향이 없습니다.
- **스킬 용어 분리**: 우리 `ce_av_skills`는 서버에 저장되는 호출 템플릿(`{{credential.*}}` 치환, `skills/:skillName/execute`)이고, 공식 `ai-skills`의 SKILL.md는 에이전트가 읽는 지침 문서(frontmatter `name`/`description` + 본문)입니다. 이름만 같은 별개이므로 LOCAL 가이드에 구분을 적고, `npx skills add Infisical/ai-skills`(MIT)를 제품 지식용 보조 설치 경로로 병기합니다. `ai-skills`에는 Agent Vault skill이 없어 가이드와 겹치지 않습니다.
- **MCP**: 공식 `infisical-mcp-server` 방향(R11)과 일치합니다.

### 7.6 승인 필드 대조 (02 명세 대 공유 승인 모듈 대 terraform 계약)

비교 기준은 우리 02 §6.1.2의 `ce_approval_*`, 업스트림 `services/approval-policy`(`BaseApprovalPolicySchema`, `secret-access` 스키마, 비-ee 소스), SDK/terraform 에이전트가 보고한 공식 계약입니다. terraform 쪽 필드는 provider 소스 기준이며 서버 구현은 읽지 못했습니다.

| 우리 02 필드 | 공유 승인 모듈 | terraform 계약(access/secret approval) | 판정 |
|---|---|---|---|
| `policyType` `secret_access`/`secret_change` | `secret-access`는 있음. `secret-change`는 비-ee 리소스 구현 없음 | 두 경로로 분리 | `secret_access`는 재사용, `secret_change`는 `secret-change`(CE 리소스 등록) 신설(R5 그대로) |
| `envSlug` (단일) | `conditions`가 비어 있음. 환경은 요청 입력(`envId`)과 정책의 scope로 다룸 | `environments[]` (**다중**) | **불일치**. 정책 하나가 여러 환경을 가질 수 있어야 함. `secret-change` 리소스의 `conditions`에 `environments[]`로 담음 |
| `secretPath` (glob) | 입력 `secretPath`만 있고 정책 조건에는 없음 | `secretPath` | `secret-change` 조건에 포함. `secret-access`는 정책 조건이 비어 있으므로 경로 매칭 규칙을 어디서 하는지 구현 시 확인(OQ-014) |
| `approverUserIds`, `approverGroupIds` | `steps[].approvers[{type: user|group, id}]` | `approvers[{type, id|username}]` | 단계 구조로 변환. 우리 단일 단계는 `steps` 길이 1로 표현. 공식 `username` 지정은 호환 계층에서 id로 해석 |
| `approvalsRequired` (>=1) | `steps[].requiredApprovals` (1~100) | `approvals` | 이름만 다름. 호환 계층에서 매핑 |
| `allowSelfApproval` | `constraints.allowedSelfApprovals` (`secret-access`) | `allowedSelfApprovals` | **이름 변경**(`allowSelfApproval` → `allowedSelfApprovals`) |
| `enforcementLevel` hard/soft | `enforcementLevel` (기본 hard) | `enforcementLevel` | 일치 |
| `bypassForMachineIdentities` | 같은 이름(생성/수정 스키마) | 같은 이름 | 일치 |
| (없음) | `bypassers[{type: user|group, id}]` (최대 100) | `bypassers` | **우리 명세에 없음**. soft 정책에서 break-glass를 쓸 수 있는 주체. 02에 추가 |
| (없음) | `constraints.maxTimePeriod` | `maxTimePeriod` | **우리 명세에 없음**. 임시 접근 최대 기간. `maxRequestTtl`(1시간~30일)과 구분됨 |
| `expiresAt` 요청 만료(스케줄러 일괄) | `constraints.requestExpirationTime` + `maxRequestTtl` | `requestExpirationTime` | **우리 명세에 정책 단위 필드가 없음**. 02에 추가 |
| (없음) | `constraints.requireJustification` | (없음) | 공유 모듈 전용. 02의 `justification` 필수 여부를 이 값으로 표현 |
| `isActive` | 정책 행에 해당 개념이 없음(삭제로 처리) | 없음 | **결정(OQ-022)**: 비활성화는 지원하지 않고 삭제로 대체, 열린 요청은 소진 |
| `ttlMinutes`, `isTemporary` | 요청 `requestData.isTemporary`, `temporaryRange`(문자열, 예: `"1h"`) | 같은 문자열 형식 | `ttlMinutes`(정수) 폐기, `temporaryRange` 문자열로 통일 |
| `requestType`, `status` open/approved/rejected/merged/expired | `pending/approved/rejected/expired/cancelled/open/close` | 별도 | 상태 이름이 다름. `merged`는 `secret-change`의 병합 완료를 `approved` + 별도 병합 기록으로 표현. UI 상태 배지 매핑 필요 |
| `ce_approval_reviews` 리뷰 1회당 1행, UNIQUE | 단계별 `approvals` | 해당 없음 | 공유 모듈이 단계·승인을 이미 보유하므로 폐기 |
| `encryptedCommits` (변경 요청) | `secret_approval_requests_secrets_v2`(변경 요청 커밋 저장, AGENTS.md가 명시한 예외) | 해당 없음 | **결정(OQ-022)**: 기존 테이블 재사용, 자체 `encryptedCommits` 폐기 |
| 정책 CRUD 권한 `ProjectPermissionSub.SecretApproval` | 같은 주체 사용 | 같은 | 일치 |

**02 명세에 추가할 항목**: `bypassers`, `maxTimePeriod`, `requestExpirationTime`(정책 단위), `environments[]`(다중), `allowedSelfApprovals` 이름, `requireJustification`. **폐기할 항목**: `ttlMinutes`, `ce_approval_reviews`.

**호환 계층**: 공식 경로(`/api/v1/access-approvals/policies`, `/api/v1/secret-approvals`)는 OQ-021로 보류했으므로 지금은 만들지 않습니다. 위 필드 이름은 나중에 그 계층을 얹기 쉽도록 공식 이름으로 맞춰 둡니다.

### 7.7 v3.1 결정 반영 요약 (2026-12-11)

| 항목 | 결정 | 영향 |
|---|---|---|
| OQ-010 | 기존 `ce_approval_*` 삭제 가능 | 이관 스크립트 불필요. R5 마이그레이션은 삭제만 |
| OQ-011 | SCIM에 이메일 도메인 인증 요구 | R8에서 SCIM 토큰 생성 전 검증 |
| OQ-015 | 공유 모듈 확장(`s3-compatible`, `azure-blob`; GCS는 상호운용 먼저) | PAM 녹화는 모듈 확장 후 이전. 확장 전까지는 현 S3 클라이언트 유지 (R6-확장) |
| OQ-017/018 | stdio만, 포크 없음 | R11 단순화(위) |
| OQ-019 | 공식 경로 정렬 | 08 세션·번들·위임 REST |
| OQ-020 | 게이트웨이 구현 포함 | 07 §7.4 |
| OQ-021 | 보류 | terraform 호환 계층 없음 |
| OQ-022 | 비활성화는 삭제로 대체, 커밋은 `secret_approval_requests_secrets_v2` 재사용 | 02의 `isActive` 폐기, `secret-change`(CE 리소스 등록)가 기존 커밋 테이블 사용(CE 전용 `encryptedCommits` 폐기) |

OQ-015: 처음에는 "현재 유지"를 "기존 S3 클라이언트 유지"로 읽었으나, 이후 사용자가 공유 모듈 확장과 GCP·Azure 지원을 결정해 R6-확장으로 대체되었다.

### 7.8 PAM 게이트웨이 방안 결정 (OQ-020 하위, 2026-12-11)

공식 `Infisical/cli` 바이너리를 데이터 플레인으로 쓰는 **방안 (a)** 을 명세 방향으로 정한다(상세는 [07 §9](./07-pam.md)). 근거는 계약 크기(엔드포인트 약 21개)와 공수 차이(약 2~3주 대 8~12주), MIT 라이선스, 클라이언트 쪽 게이트 부재다. 단 서버 쪽 비공개 의미론(로그인 `method` 값, 세션 키 형식, 인증서 수명과 SAN 규칙 등)은 클라이언트 코드에서 역추정한 것이므로, **구현 첫 주에 실제 바이너리를 붙이는 스파이크로 확정**한 뒤 (a)를 계속할지 판단한다. 스파이크가 실패하면 (b)로 되돌리되 정책 규칙·접근 단계 계약(§7.4-1~5)은 그대로 유효하다. 릴레이는 후속 단계, 첫 단계는 직접 모드.

### 7.9 추가 결정 (2026-12-11, 사용자 "제안대로")

| 구분 | 결정 | 반영 위치 |
|---|---|---|
| A | 시크릿 변경 승인은 새 `ce-secret-change`가 아니라 기존 enum 값 `secret-change`에 CE 리소스를 등록한다. 비활성 상태로 공존하는 라이선스 게이트 서비스가 같은 값의 행을 읽지 않는지는 구현 시 확인 | 02, R5 |
| B | soft 정책의 break-glass는 `bypassers`로 지정된 주체만 가능(업스트림 의미) | 02 |
| C | PAM 승인 유형은 내부 `ce-pam-access`, 공식 경로 `/api/v1/approval-policies/pam-access`는 OQ-021과 함께 보류 | 07 |
| D | `ce_pam_access_requests`와 PAM 그랜트 테이블도 다른 구 CE 승인 테이블과 함께 삭제(OQ-010) | 07, §3 |
| AV-1 | CE 자체 프록시 엔티티(`ce_av_proxies`: 토큰 해시, 프록시 단위 CA, 지문, 하트비트), 경로는 공식 `/api/v1/agent-vault/proxies...` 형태. 공식 `infisical agent-vault proxy` 바이너리는 여전히 미지원 | 08 |
| AV-2 | 세션은 단일 `accessBundle` 또는 인라인 `services[]`(다중 `bundleIds` 폐기) | 08 |
| AV-3 | 위임은 공식 `scope: all-members\|selected`, `maxCalls`는 CE 확장 필드 | 08 |
| AV-4 | 훅은 서비스당 하나(다중 `priority` 폐기) | 08 |
| AV-5 | 자격 증명 유형은 공식 4종, 나머지는 부가 속성 | 08 |
| AV-6 | 멱등 키 없음, 자연 키가 있는 생성은 `409`, 나머지는 재시도 금지 문서화 | 08 |
| AV-7 | `postgres\|mysql\|ssh` 서비스는 HTTP 서비스와 같은 정의 모델, 문 단위 로그(행 데이터 제외), 연결은 CLI `connect` | 08 |
| SCIM-1 | SCIM 활성화 전제(OQ-011): 검증된 이메일 도메인 + 활성 SAML 또는 OIDC(`protocolMode: "oidc"`만). LDAP 단독이나 비활성이면 불충족. 전제가 나중에 깨져도 발급된 토큰은 유지하고 관리자에게 경고, 새 토큰 발급만 400으로 거부 | 06 |
| SCIM-2 | SCIM이 만든 계정은 SCIM alias로 매칭하고, placeholder 채택은 초대만 된 placeholder에만 적용 | 06, 03 |
| SCIM-3 | SCIM 라우트는 로그인 전용 한도와 분리한 더 높은 별도 요청 한도 | 06 |

#### R5-secret-change 범위 확인 (2026-12-11)

- secret-change 승인은 `ee/`의 정책·요청 서비스를 `secret`, `secret-v2-bridge`, `secret-folder`, `secret-import`, `external-migration`, `webhook` 등 약 10개 비-ee 파일이 직접 import한다(`shouldApplyPolicy`, `InternalMetadataType`, `RequestState`, 두 서비스의 타입). 공용 승인 모듈의 `TApprovalRequestData`도 `ee` 타입을 쓴다.
- 따라서 CE secret-change는 "리소스 하나 등록"이 아니라 **CE 소유 대체 구현**이다: (1) CE 정책 서비스(`getSecretApprovalPolicy`, `...ByPaths`, `...OfFolder`와 `shouldApplyPolicy` 대응 함수), (2) CE 요청 서비스(`createSecretApprovalRequestV2Bridge` 대응, 커밋 저장, 병합 시 비밀 적용), (3) 위 소비자 파일의 import 교체와 `routes/index.ts`·`fastify.d.ts` 배선, (4) `ApprovalPolicyType.CeSecretChange` 추가와 `TApprovalRequestData` 유니온에 CE 타입 추가, (5) 프런트엔드 v3/v4. 소비자 호출부에서 요구되는 시그니처만 보고 `ee/`는 열지 않고 만든다.
- 사용자 결정: 방안 2(CE 전용 정책 타입 추가) 수용. 위 (1)~(5)를 단계별로 진행한다.


### 7.10 PAM 승인 구현 현황 (2026-12-11)

- `ce-pam-access` 유형을 `ApprovalPolicyType.CePamAccess`로 추가하고 `services/pam-ce-approval/`에 리소스(`matchPolicy`: 계정 정책이 리소스 정책보다 우선, `canAccess`: 활성 그랜트의 `attributes.accountId`와 `expiresAt` 확인, `postApprovalTxRoutine`: `ttlMinutes` 만큼의 그랜트 발급)와 제품 서비스를 두었다. 승인 권한은 조직 권한(`orgPermissionService`)으로 판정한다.
- 프로젝트는 조직당 암묵 PAM 프로젝트(`projectDAL.findOne({orgId, type: PAM})`, 없으면 `bootstrapPamProject`)로 해석한다.
- 경로: `/api/v1|v4/ce/pam-approval/{policies,requests}`(정책 CRUD, 요청 목록·생성). 승인·거절은 제네릭 `/api/v1/approval-policies/ce-pam-access/requests/:id/(approve|reject)`를 쓴다.
- `pamCe.issueSessionTicket`은 `requireApproval` 계정에서 `pamApproval.findActiveGrant`로 활성 그랜트를 확인하고 세션 `accessRequestId`에 공용 요청 ID를 기록한다. 세션 TTL은 그랜트 만료로 제한된다.
- 마이그레이션 `20261211130000`: `ce_pam_access_requests`, `ce_pam_access_request_reviews`, `ce_pam_approval_policies` 삭제, `ce_pam_sessions.accessRequestId` FK를 `approval_requests`로 교체(기존 값 NULL). 브레이크 글래스는 정책의 `bypassers`로만 가능하다(PAM 화면의 체크박스 제거). `ce-pam-approval-expiry-sweep` 크론은 삭제했다(공용 모듈의 `expireOverdueRequests`가 담당).
- 미구현: PAM 정책의 자동 승인·Slack DM, 승인자 선택 UI(현재는 사용자 ID 입력), 브레이크 글래스 UI.

### 7.11 Agent Vault 승인 훅 구현 현황 (2026-12-11)

- `ce-agent-vault-request` 유형을 `ApprovalPolicyType.CeAgentVaultRequest`로 추가하고 `services/agent-vault-ce-approval/`에 리소스·서비스를 두었다. 승인 권한은 조직 권한으로 판정한다(AV CE의 기존 권한 모델과 같음).
- 브로커(`runBrokeredRequest`)는 `evaluateGuardrailHooks`가 돌려준 `approvalHook`을 보고 승인 요청을 만들고 202를 반환한다. 다른 훅의 차단(`regex_block` 등)이 승인 훅보다 우선한다. 세션 로그 `decision`에 `pending_approval`을 추가했다(컬럼은 문자열이라 마이그레이션 없음).
- `X-Agent-Vault-Approval-Id` 재요청은 같은 지문의 활성 그랜트를 한 트랜잭션에서 소비(`revoked`)해야 통과한다. 기본 그랜트 유효 시간은 30분이다.
- 미구현: 정책·훅 UI(v3/v4), 정책의 `grantTtlMinutes` 반영(현재 리소스는 기본 30분 고정), 자동 승인·Slack DM, 아웃박스·Alert.

### 7.12 PAM 감사 이벤트 Recorder 전환 현황 (2026-12-11)

- `pam-ce-router.ts`의 레거시 `auditLog.createAuditLog` + `UPDATE_ORG` 우회 2건을 `auditLogRecorderService.record`로 교체했다. 업스트림에 없는 리소스 생성만 CE 전용 이벤트 `CE_PAM_RESOURCE_CREATE`(`ce-pam-resource-create`)로 추가했고, 로테이션(`PAM_ACCOUNT_ROTATE_CREDENTIALS`), 세션 시작(`PAM_SESSION_START`, 티켓 발급 시점), 세션 강제 종료(`PAM_SESSION_TERMINATE`)는 기존 매뉴얼 이벤트를 쓴다.
- 미구현: 세션 종료(`PAM_SESSION_END`), 멤버십, 접근 요청 생성·리뷰(공용 승인 모듈 이벤트와의 대응), 디바이스 포스처 검사, 탐색 소스 이벤트.
- 폴더 생성·수정·삭제(`PAM_FOLDER_*`)와 템플릿 생성·수정·삭제(`PAM_ACCOUNT_TEMPLATE_*`)도 Recorder로 기록한다. 삭제 응답에 삭제된 이름(`name`)을 추가했다(이벤트 페이로드용, 호환 가능한 추가 필드).
- 계정 생성·수정·삭제는 CE 계정 모델에 `folderId`·`templateId`가 없어 업스트림 `PAM_ACCOUNT_*`의 필수 필드와 맞지 않으므로 CE 전용 이벤트 `CE_PAM_ACCOUNT_CREATE|UPDATE|DELETE`로 기록한다. 삭제 응답에도 `name`을 추가했다. **결정(2026-12-11, 사용자): 계정 모델에 `folderId`·`templateId`를 추가하지 않고 현재 데이터 모델(계정 → 리소스 → 폴더)에 맞춰 CE 전용 이벤트를 유지한다.** 폴더는 리소스(`ce_pam_resources.folderId`)로 얻을 수 있다.

