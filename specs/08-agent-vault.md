# 08. Agent Vault (CE Clean-Room 명세서)

- **버전**: v1.3 (OAuth 자동 주입·Webhook 훅·스킬 기반 패스워드/변수 무노출 실행 `POST /proxy/skills/:skillName/execute` + 전 페이지·CLI 완비)
- **작성일**: 2026-12-08 (갱신: 2026-12-09)
- **상태**: 구현 및 실전 E2E 검증 완료 (v1.3 누락 0건 — 단위 테스트 6건 + CLI 3건 + Mock LLM/OAuth/Webhook/Skill/CLI Playwright E2E + 스크린샷 6장)
- **범위**: Infisical CE(Community Edition) 환경에서 AI 에이전트가 외부 API·사내 도구를 호출할 때 **실제 API 키·토큰을 에이전트에 노출하지 않고 브로커 프록시가 정책 검증 후 자격 증명을 자동 주입**하며, 접근 번들·권한 위임·사용자 OAuth·스킬/훅 가드레일·LLM/브로커 사용량 계량 및 쿼터 통제까지 제공하는 Full-Feature Agent Vault 모듈(Phase 1-4 단계화).
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, HTTP/HTTPS Forward & Reverse Proxy, OAuth 2.0 (RFC 6749), OpenAI/Anthropic 호환 LLM Usage 헤더·응답 계량 표준 및 기존 CE 프로젝트·KMS·RBAC 인프라 위에 독자 설계한다.

---

## 1. 목적 및 아키텍처 개요

1. AI 에이전트(코딩 에이전트, 사내 자동화 봇, MCP/도구 실행기 등)에 장기 API 키나 OAuth 토큰을 환경변수로 직접 넘기는 보안 위험을 제거한다.
2. 에이전트는 **단기 Agent Session Token**으로 Infisical CE Agent Vault 프록시(`/api/v1/ce/agent-vault/proxy/...`)를 호출하고, 서버가 **허용 도메인·HTTP 메서드·경로·스킬·훅·사용량 쿼터**를 검증한 뒤 KMS 복호화된 자격 증명을 업스트림 요청에 주입한다.
3. Agent Vault는 사용자가 생성하는 독립 프로젝트 타입(`/organizations/$orgId/projects/agent-vault/$projectId/...`)으로 운영하며, v1/v4 API 및 v3/v4 UI(한국어 `ko` i18n 포함) 패리티를 유지한다.

---

## 2. Phase별 Full-Feature 요구사항

### Phase 1 — 에이전트 볼트, 자격 증명 저장 및 HTTP 요청 브로커 프록시 (Core Broker)
1. **프로젝트·멤버·에이전트 아이덴티티 관리**:
   - Agent Vault 프로젝트 내 `admin` / `member` 역할 관리 및 에이전트 아이덴티티(Machine Identity 연동) 등록.
2. **외부 API 연결 및 자격 증명 볼팅 (`ce_av_credentials`, `ce_av_personal_values`)**:
   - 지원 인증 방식: `api_key_header` (예: `X-API-Key`), `bearer_token`, `basic_auth`, `query_param`, `custom_headers`, `oauth2_client_credentials`.
   - 허용 대상 정책(`allowedHosts`, `allowedMethods`, `allowedPathPatterns`): 지정된 호스트·메서드·경로 외의 업스트림 요청은 즉시 `403 Forbidden` 차단.
   - **SSRF 방어 정책 (확정)**: 클라우드 메타데이터 IP(`169.254.169.254`, `fd00:ec2::254` 등)는 항상 차단하고, 사설/루프백 대역(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `::1`)은 **기본 차단**한다. 사내 내부 API 호출이 필요한 경우에만 자격 증명 설정에서 `allowPrivateNetwork: true`를 명시적으로 활성화하고 `allowedHosts`에 대상을 등록해야 허용한다(DNS Rebinding 방어를 위해 리졸브된 실제 IP 기준 재검증).
   - **개인 오버라이드 값(`ce_av_personal_values`)**: 팀 공용 자격 증명 대신 사용자별 개인 토큰을 KMS 암호화 저장해 사용자 대리 실행 시 자동 적용.
   - 모든 자격 증명은 조직 KMS 키로 AES-256-GCM 암호화 저장, 조회 API에는 평문 미노출.
3. **자격 증명 무노출 HTTP 브로커 프록시 (`POST /proxy/execute` 및 투명 경로 프록시 `/proxy/:credentialSlug/*`)**:
   - 에이전트가 단기 세션 토큰(`av_sess_...`)으로 요청 → 정책 검증 → KMS 복호화 및 자격 증명 주입 → 업스트림 호출 → 응답에서 주입한 자격 증명 문자열이 우연히 에코(echo)되는 경우 자동 마스킹(Leak Prevention) 후 에이전트에 반환.

### Phase 2 — 접근 번들(Access Bundles), 권한 위임(Delegation) 및 3-Legged OAuth 연동
1. **접근 번들 (`ce_av_access_bundles`)**:
   - 여러 API 자격 증명·메서드·경로 규칙을 하나의 논리적 묶음(예: `"PR Review Bundle": GitHub GET/POST reviews + Linear GET issues`)으로 정의해 에이전트에 일괄 할당.
2. **권한 위임 (`ce_av_delegations`)**:
   - 사용자가 특정 에이전트에게 **스코프·시간 제한(`expiresAt`)·최대 호출 횟수(`maxCalls`)** 조건으로 자신의 권한(개인 자격 증명·OAuth 토큰 포함)을 위임 및 즉시 철회(Revoke).
3. **3-Legged OAuth 2.0 연동 (`ce_av_oauth_connections`, `ce_av_oauth_user_tokens`)**:
   - GitHub, Slack, Google, Linear 등 외부 OAuth 앱 설정 → 사용자 동의(Authorize → Callback) → Access/Refresh Token KMS 암호화 저장 → 만료 5분 전 자동 Refresh 후 브로커 요청에 자동 주입.
4. **에이전트 변수 (`ce_av_variables`) 및 프록시 CA 인증서 (`ce_av_proxy_cas`)**:
   - 비비밀 설정 변수(기본 모델명, 엔드포인트 URL 등) 관리 및 HTTPS Forward Proxy(CONNECT) 환경용 조직 전용 프록시 CA 인증서 발급·다운로드.

### Phase 3 — 스킬(Skills), Pre/Post 훅(Hooks) 및 세션 감사 로그
1. **스킬 레지스트리 및 자격 증명 무노출 실행 (`ce_av_skills`)**:
   - 에이전트가 호출할 수 있는 도구/엔드포인트의 JSON Schema 입력 정의, 위험도 등급(`low` | `medium` | `high`), 승인 필요 여부 등록.
   - `POST /api/v1/ce/agent-vault/proxy/skills/:skillName/execute` (및 v4)로 에이전트가 인자(`args`)만 전달하면, 서버가 연결된 자격 증명(패스워드/사용자명/API 키/토큰)과 프로젝트 변수(`{{credential.password}}`, `{{credential.username}}`, `{{var.KEY}}`)를 서버 측에서만 치환·주입해 실행하고 응답 내 유출된 패스워드는 자동 마스킹한다.
2. **실시간 가드레일 훅 (`ce_av_hooks`)**:
   - **Pre-Request Hook**:
     - 요청 본문/헤더 내 PII·시크릿 패턴 탐지 및 차단/마스킹.
     - 고위험 작업(`DELETE`, 프로덕션 쓰기 등) 시 7단계/공통 승인 모듈 연동(승인 대기 → 승인 후 실행) 또는 외부 Webhook 검증.
   - **Post-Response Hook**:
     - 업스트림 응답 내 민감 정보/주입 자격 증명 마스킹 및 크기 제한.
3. **세션 단위 호출 감사 로그 (`ce_av_sessions`, `ce_av_session_logs`)**:
   - 에이전트 작업 세션별 브로커 호출 체인(`timestamp`, `credentialId`, `method`, `targetUrl`, `statusCode`, `latencyMs`, `hookDecision`, `redactedRequestSummary`) 기록 및 필터 검색 UI.

### Phase 4 — LLM·브로커 사용량 계량, 쿼터 통제 및 이상 탐지
1. **브로커 요청 및 LLM 토큰 사용량 계량 (`ce_av_usage_records`)**:
   - 모든 브로커 호출 건수(`brokered_requests`) 집계.
   - OpenAI / Anthropic / Gemini 호환 업스트림 응답의 `usage`(`prompt_tokens`, `completion_tokens`, `total_tokens`)를 자동 파싱하여 에이전트·모델·프로젝트별 토큰 수 및 추정 비용(USD) 누적 기록.
2. **쿼터 및 레이트 리밋 (`ce_av_quotas`)**:
   - 에이전트/번들/프로젝트별 분당 요청 수(RPM), 일일/월간 최대 요청 수, 최대 토큰/비용 한도 설정.
   - 한도 초과 시 브로커 프록시가 즉시 `429 Too Many Requests`로 차단하고 알림 발송.
   - **백그라운드 자동 스케줄러 (`agent-vault-ce-scheduler.ts`)**: `ce-av-session-cleanup` (만료된 세션·위임 자동 정리) 및 `ce-av-oauth-refresh` (만료 5분 전 OAuth 토큰 자동 갱신) Cron 워커를 서버 부팅 시 자동 등록.
   - **로컬 프록시/CLI 래퍼 (`tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs`)**: AI 에이전트가 `av_sess_...` 토큰만으로 사용할 수 있는 무의존성 CLI 래퍼 제공:
     - `list`: 프로젝트 자격 증명·번들·스킬 조회
     - `exec --credential <slug> --method <M> --path <P> [--body <json>]`: 브로커 프록시 단발 호출
     - `skill --name <skillName> [--args <json>] [--body <template>]`: 등록된 스킬 호출(패스워드/변수 서버 측 자동 치환)
     - `serve --credential <slug> [--port 18080]`: 로컬 HTTP 브로커 프록시 서버 기동(`OPENAI_BASE_URL=http://127.0.0.1:18080` 등으로 기존 AI 에이전트/SDK에 코드 변경 없이 연결)
3. **사용량 대시보드 및 알림**:
   - 기간별 브로커 호출 추이, 상위 에이전트/도구, LLM 토큰·비용 차트 및 80%/100% 임계치 도달 시 Webhook/Slack/이메일 알림.

---

## 3. 데이터 모델 (Phase별 마이그레이션 계획)

- **Phase 1 (`20261210010000_ce-agent-vault-core.ts`)**:
  - `ce_av_credentials` (`id`, `projectId`, `orgId`, `name`, `slug`, `authType`, `encryptedPayload` bytea, `allowedHosts` jsonb, `allowedMethods` jsonb, `allowedPathPatterns` jsonb, `allowPrivateNetwork`, `timestamps`)
  - `ce_av_personal_values` (`id`, `credentialId`, `userId`, `encryptedPayload` bytea, `timestamps`, UNIQUE `(credentialId, userId)`)
  - `ce_av_sessions` (`id`, `projectId`, `orgId`, `actorType`, `actorId`, `tokenPrefix`, `tokenHash` UNIQUE, `bundleIds` jsonb, `expiresAt`, `revokedAt`, `lastUsedAt`, `timestamps`)
- **Phase 2 (`20261210020000_ce-agent-vault-bundles-oauth.ts`)**:
  - `ce_av_access_bundles` (`id`, `projectId`, `name`, `description`, `rules` jsonb, `timestamps`)
  - `ce_av_delegations` (`id`, `projectId`, `delegatorUserId`, `delegateeIdentityId`, `bundleId`, `maxCalls`, `usedCalls`, `expiresAt`, `revokedAt`, `timestamps`)
  - `ce_av_oauth_connections`, `ce_av_oauth_user_tokens`, `ce_av_variables`, `ce_av_proxy_cas`
- **Phase 3 (`20261210030000_ce-agent-vault-governance.ts`)**:
  - `ce_av_skills` (`id`, `projectId`, `name`, `credentialId`, `method`, `pathTemplate`, `inputSchema` jsonb, `riskLevel`, `requireApproval`, `timestamps`)
  - `ce_av_hooks` (`id`, `projectId`, `name`, `stage` `'pre'|'post'`, `hookType` `'pii_redact'|'regex_block'|'webhook'|'approval'`, `config` jsonb, `isActive`, `priority`, `timestamps`)
  - `ce_av_session_logs` (`id`, `sessionId`, `projectId`, `orgId`, `credentialId`, `method`, `targetUrl`, `statusCode`, `latencyMs`, `decision`, `hookNotes`, `createdAt`)
- **Phase 4 (`20261210040000_ce-agent-vault-metering.ts`)**:
  - `ce_av_quotas` (`id`, `projectId`, `scopeType`, `scopeId`, `rpmLimit`, `dailyRequestLimit`, `monthlyTokenLimit`, `monthlyCostCentsLimit`, `timestamps`)
  - `ce_av_usage_records` (`id`, `projectId`, `orgId`, `sessionId`, `credentialId`, `provider`, `model`, `promptTokens`, `completionTokens`, `totalTokens`, `estimatedCostMicroUsd`, `createdAt`)

---

## 4. API 명세 (v1 대시보드 & v4 공개/SDK API 미러링)

- **자격 증명·세션·브로커 프록시 (Phase 1)**:
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/credentials`, `PATCH/DELETE .../credentials/:id`
  - `PUT/DELETE /api/v1/ce/agent-vault/projects/:projectId/credentials/:id/personal-value`
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/sessions`, `DELETE .../sessions/:id`
  - `POST /api/v1/ce/agent-vault/proxy/execute`, `ALL /api/v1/ce/agent-vault/proxy/:credentialSlug/*`, `POST /api/v1/ce/agent-vault/proxy/skills/:skillName/execute` (인증: `Authorization: Bearer av_sess_...`)
- **번들·위임·OAuth·변수·CA (Phase 2)**:
  - `GET/POST/PATCH/DELETE /api/v1/ce/agent-vault/projects/:projectId/access-bundles`
  - `GET/POST/DELETE /api/v1/ce/agent-vault/projects/:projectId/delegations`
  - `GET/POST/DELETE /api/v1/ce/agent-vault/projects/:projectId/oauth-connections`, `GET .../authorize`, `GET /api/v1/ce/agent-vault/oauth/callback`
  - `GET/POST/PATCH/DELETE /api/v1/ce/agent-vault/projects/:projectId/variables`
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/proxy-ca`
- **스킬·훅·세션 로그 (Phase 3)**:
  - `GET/POST/PATCH/DELETE /api/v1/ce/agent-vault/projects/:projectId/skills`
  - `GET/POST/PATCH/DELETE /api/v1/ce/agent-vault/projects/:projectId/hooks`
  - `GET /api/v1/ce/agent-vault/projects/:projectId/session-logs`
- **사용량 계량 및 쿼터 (Phase 4)**:
  - `GET/PUT/DELETE /api/v1/ce/agent-vault/projects/:projectId/quotas`
  - `GET /api/v1/ce/agent-vault/projects/:projectId/usage/summary` (기간·모델·에이전트별 집계)
- 관리·조회·프록시 엔드포인트는 모두 `/api/v4/ce/agent-vault/...`에도 미러링.

---

## 5. 백엔드 모듈 구조

- `backend/src/services/agent-vault-ce/`
  - `agent-vault-ce-types.ts`, `agent-vault-ce-fns.ts` (호스트/경로 정책 매칭, SSRF IP 차단, 응답 시크릿 에코 마스킹, PII/정규식 훅 평가, LLM `usage` 파서 및 비용 계산, CSV 리포트 생성 순수 함수)
  - `agent-vault-ce-dal.ts` (12개 테이블 CRUD)
  - `agent-vault-ce-service.ts` (Phase 1-4 통합 오케스트레이션: KMS 볼팅·개인값·번들·위임·3-Legged OAuth·변수·Proxy CA·스킬·Pre/Post 훅·브로커 프록시·사용량/쿼터·감사 리포트)
  - `agent-vault-ce-scheduler.ts` (`ce-av-session-cleanup`, `ce-av-oauth-refresh` Cron 워커)
- `backend/src/server/routes/ce/agent-vault-ce-router.ts` (v1 & v4 미러링 등록)
- `tools/agent-vault-ce-cli/` (`agent-vault-ce-cli.mjs` + `agent-vault-ce-cli.test.mjs` 단위 테스트)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/agentVaultCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/agent-vault/` (`contract.ts`, `live.ts`, `demo.ts`)
- 페이지 구성 (`/organizations/$orgId/projects/agent-vault/$projectId/...` 및 v4 대응 경로 — 사이드바 개별 페이지 전체 연동):
  - **Services (`AgentVaultServicesPage`)**: API 자격 증명 CRUD, 허용 호스트·메서드·경로·SSRF 설정, 개인 오버라이드 입력, 3-Legged OAuth 연결·동의 버튼.
  - **Access Bundles (`AgentVaultAccessBundlesPage`)**: 접근 번들 구성기 및 규칙 편집.
  - **Sessions (`AgentVaultSessionsPage`)**: 1회용 Agent Session Token(`av_sess_...`) 발급/철회, 활성 세션 목록 및 실시간 브로커 테스트 콘솔.
  - **Skills (`AgentVaultSkillsPage`)**: 스킬 레지스트리 및 JSON Schema·위험도 관리.
  - **Hooks (`AgentVaultHooksPage`)**: Pre/Post 가드레일 훅(`pii_redact`, `regex_block`, `webhook`, `approval`) 편집기.
  - **Variables (`AgentVaultVariablesPage`)**: 에이전트 비비밀 변수 CRUD.
  - **Proxies (`AgentVaultProxiesPage`)**: 조직 전용 Proxy CA PEM 발급/다운로드 및 `agent-vault-ce-cli serve` 연동 가이드.
  - **Audit Logs & Usage (`AgentVaultAuditLogsPage`)**: 세션 호출 감사 로그(차단/마스킹 배지), CSV/JSON 리포트, LLM 토큰·비용·브로커 사용량 대시보드 및 쿼터 설정.
  - **Access Control (`AgentVaultAccessControlPage`)**: 에이전트 권한 위임(`ce_av_delegations`) 발급/철회 UI.
  - **Settings (`AgentVaultSettingsPage`)**: 프로젝트 기본 쿼터·SSRF 정책 설정.
- 모든 UI 문자열은 `ce.agentVault.*` 키로 `en` 및 `ko` 번역 리소스 동시 반영.

---

## 7. 테스트 및 검증 계획

- **단위 테스트 (Vitest)**: `agent-vault-ce-fns.test.ts` (SSRF 차단, 호스트/경로 매칭, 응답 시크릿 에코 마스킹, PII 마스킹, LLM 토큰/비용 계산), `agent-vault-ce-broker-service.test.ts`, `agent-vault-ce-router.test.ts`.
- **실전 통합 & Playwright E2E (`e2e/tests/ce-agent-vault.spec.ts`)**:
  - 로컬 Mock 업스트림 API + Mock OpenAI-호환 LLM 서버를 띄워 검증:
  - Phase 1: 자격 증명 생성 → Agent Session Token 발급 → 브로커 프록시 호출 시 업스트림에 실제 API 키가 자동 주입되고, 업스트림이 키를 에코해도 응답에서 자동 마스킹됨을 검증 + 미허용 호스트/메서드 403 차단 + 스크린샷.
  - Phase 2: Access Bundle + Delegation(최대 호출 2회 제한) + 3-Legged OAuth 자동 주입 검증 + 스크린샷.
  - Phase 3: Pre-Hook(PII 마스킹/금지 패턴 차단) 동작 및 Session Logs UI 반영 확인 + 스크린샷.
  - Phase 4: Mock LLM 응답의 `usage` 자동 계량, 쿼터 초과 시 `429` 차단 및 Usage 대시보드 UI 확인 + 스크린샷.


---

## 8. 프론트엔드 및 README.md 정밀 감사 Full-Feature 보완 명세 (v2.0)

> 2026-12-09 `README.md` 및 v3/v4 프론트엔드 전수 감사 결과를 반영한 Full-Feature 확장 명세입니다.

### 8.1 Session Logs 외부 Amazon S3 버킷 암호화 저장 (`README.md:106`)
- **데이터 모델 (신규 마이그레이션: `ce_av_session_log_storage`)**:
  - `ce_av_session_log_storage`: `id` (uuid PK), `projectId` (uuid UNIQUE FK), `orgId` (uuid), `storageBackend` (`'db' | 's3'`, 기본 `'db'`), `s3Bucket` (text nullable), `s3Region` (text nullable), `s3Endpoint` (text nullable), `s3Prefix` (text 기본 `'agent-vault-logs/'`), `s3ForcePathStyle` (boolean), `encryptedS3Credentials` (bytea nullable, KMS 암호화 `{ accessKeyId, secretAccessKey }`), `alertWebhookUrl` (text nullable, 80%/100% 쿼터 임계치 알림용), `timestamps`.
  - `ce_av_session_logs` 컬럼 추가: `storageBackend` (text 기본 `'db'`), `storageUri` (text nullable).
- **동작 명세**:
  - `storageBackend === 's3'` 활성화 시 브로커 요청/응답 감사 레코드를 JSON 직렬화 → 조직 KMS AES-256-GCM 암호화 → `s3://<bucket>/<prefix><projectId>/<YYYY-MM-DD>/<logId>.enc`에 업로드하고 DB에는 메타데이터와 `storageUri`만 저장한다.
  - 로그 상세 조회(`GET .../session-logs/:logId/payload`) 및 CSV/JSON 내보내기 시 S3 오브젝트를 자동 복호화해 반환한다.
- **API 명세 (v1 & v4 미러링)**:
  - `GET /api/v1|v4/ce/agent-vault/projects/:projectId/session-log-storage`
  - `PUT /api/v1|v4/ce/agent-vault/projects/:projectId/session-log-storage`
  - `POST /api/v1|v4/ce/agent-vault/projects/:projectId/session-log-storage/test` (S3 버킷 연결 테스트)
  - `GET /api/v1|v4/ce/agent-vault/projects/:projectId/session-logs/:logId/payload` (S3 암호화 로그 복호화 조회)
- **프론트엔드 UI**:
  - v3 `AgentVaultSettingsPage/components/SessionLogSection.tsx` 및 v4 `AgentVaultSettingsPage/session-logs/session-logs.tsx`를 CE S3 세션 로그 설정 API와 연동하여 버킷·리전·엔드포인트·프리픽스·자격 증명 저장 및 연결 테스트 UI를 제공한다.

### 8.2 프론트엔드 훅·CRUD·세부 폼 및 미연동 페이지 완비
1. **누락 훅 6종 추가 (`frontend/src/hooks/api/agentVaultCe/index.ts`)**:
   - `useUpdateCeAvCredential` (`PATCH /credentials/:id`), `useDeleteCeAvPersonalValue` (`DELETE /credentials/:id/personal-value`), `useUpdateCeAvAccessBundle` (`PATCH /access-bundles/:id`), `useUpdateCeAvSkill` (`PATCH /skills/:id`), `useUpdateCeAvHook` (`PATCH /hooks/:id`), `useDeleteCeAvQuota` (`DELETE /quotas/:id`), 및 `useCeAvSessionLogStorage`/`useUpsertCeAvSessionLogStorage`/`useTestCeAvSessionLogStorage`.
2. **리소스별 전체 필드 입력·수정(`PATCH`) UI 완비**:
   - **Credentials**: v3에 `allowedMethods`(다중 체크박스)·`allowedPathPatterns`(줄바꿈/콤마 편집기) 및 인증 타입별 전용 입력(`api_key_header`: `headerName`+`apiKey`, `basic_auth`: `username`+`password`, `query_param`: `queryParamName`+`apiKey`, `custom_headers`: 키-값 행 편집기, `oauth2_client_credentials`: `tokenUrl`+`clientId`+`clientSecret`) 추가 + 수정 모달. v4 `ce-agent-vault-panel.tsx`에도 인증 타입 선택, SSRF 정책, **Personal Value 저장/삭제 UI**, **3-Legged OAuth 연결·Authorize·삭제 UI**를 v3와 동일하게 구현.
   - **Access Bundles**: v3/v4에 다중 규칙(`+ Add Rule` / 행 삭제, 규칙별 `credentialId`, `methods[]`, `pathPatterns[]`) 구성기 및 `PATCH` 편집 모달.
   - **Skills**: v3/v4에 HTTP `method` 선택(`GET`/`POST`/`PUT`/`PATCH`/`DELETE`), `inputSchema` JSON Schema 텍스트에어리어(JSON 유효성 검증 포함), `requireApproval` 체크박스, `riskLevel` 선택기(v4 추가) 및 `PATCH` 편집 모달.
   - **Hooks**: v4에 `stage` (`pre` / `post`) 선택기 추가, v3/v4 모두 `priority` 숫자 입력, `isActive` 활성/비활성 토글 및 `PATCH` 편집 지원.
   - **Sessions (v4)**: `ce-agent-vault-v4-panels.tsx`에 `ttlMinutes`, `bundleIds`(다중 선택), `delegationId` 선택기 및 **Live Broker Test Console** 추가.
   - **Proxies**: v3/v4에 Proxy CA `.pem` 파일 즉시 다운로드 버튼(`infisical-av-proxy-ca-<projectId>.pem`) 추가 및 v4에 `agent-vault-ce-cli serve` 연동 가이드 표시.
3. **Access Bundle Detail & OAuth Callback 페이지 CE 연동 (v3 & v4)**:
   - `AgentVaultAccessBundleDetailPage` (v3 & v4): CE Access Bundle 상세 조회, 규칙 추가/수정/삭제, 연결된 세션 목록 표시, 번들 목록에서 상세 페이지 링크 연결.
   - `AgentVaultOAuthCallbackPage` (v3 & v4): URL 쿼리의 `code`/`state`를 받아 CE `/api/v1/ce/agent-vault/oauth/callback`을 호출하고 성공/실패 결과를 사용자 친화적으로 표시한 뒤 Services 페이지로 복귀 버튼 제공.
4. **v4 Audit Logs & Access Control(Delegations) 페이지 마운트**:
   - `v4/project/AuditLogsPage/agent-vault/route.tsx`: CE 세션 로그·사용량·쿼터 대시보드 패널 마운트.
   - `v4/project/AccessControlPage/agent-vault/route.tsx`: CE 위임(`ce_av_delegations`) 발급·목록·철회 패널 마운트.
   - v3 `CeAvDelegationsSection`: `bundleId` 선택 드롭다운 및 `ttlMinutes` 입력 추가.
   - v3/v4 Audit Logs: 세션 로그 `decision`/`method`/키워드 필터 검색 입력 및 **JSON 내보내기** 링크(`?format=json`) 추가.

### 8.3 사용량 대시보드 차트·모델별 비용 분석 및 스코프별 쿼터·알림
- **API 확장 (`GET .../usage/summary?days=7|30|90`)**: 기존 `byModel`에 더해 일별 추이 `byDay: Array<{ date: string; requests: number; totalTokens: number; costUsd: number }>` 및 상위 세션/크리덴셜 `byCredential` 집계를 반환한다.
- **대시보드 UI (v3 & v4)**:
  - 기간 필터(`7d` / `30d` / `90d`), 일별 호출·토큰 추이 차트, `byModel` 모델별 요청 수·토큰·추정 비용(USD) 분석 테이블.
  - 쿼터 편집기: `scopeType` (`project` / `session` / `bundle`) 및 대상 선택, `rpmLimit`, `dailyRequestLimit`, `monthlyTokenLimit`, `monthlyCostCentsLimit` (USD 입력), 삭제(`DELETE /quotas/:id`) 및 80%/100% 임계치 Webhook 알림 URL 설정 UI.

### 8.4 v4 어댑터(`useV4Adapter`) 아키텍처 준수 및 `ko` i18n 전면 적용
- **v4 어댑터 통합 (`AGENTS.md` 준수)**:
  - `frontend/src/pages/v4/data/agent-vault/{contract,live,demo}.ts`에 CE Agent Vault 전체 쿼리·뮤테이션 메서드와 데모 모드 픽스처를 등록한다.
  - `ce-agent-vault-panel.tsx` 및 `ce-agent-vault-v4-panels.tsx`에서 `@app/hooks/api/agentVaultCe` 직접 임포트를 제거하고 `useV4Adapter("agentVault")`를 경유하도록 리팩터링한다.
- **`ko` i18n 전면 적용**:
  - `CeAgentVaultSections.tsx`, `ce-agent-vault-panel.tsx`, `ce-agent-vault-v4-panels.tsx` 및 신규 상세/콜백/설정 컴포넌트의 모든 버튼, 플레이스홀더, 배지, 통계 카드 라벨, 토스트 메시지를 `ce.agentVault.*` `en`/`ko` 번역 키로 전면 전환한다.

### 8.5 보완 검증 계획
- **단위 테스트**: `agent-vault-ce-s3-logs.test.ts` (S3 암호화 로그 업로드·복호화·Webhook 80%/100% 알림), `agent-vault-ce-usage.test.ts` (`byDay`/`byModel`/`byCredential` 집계).
- **Playwright E2E (`e2e/tests/ce-agent-vault.spec.ts` 확장)**:
  1. RustFS S3 버킷 대상 Session Logs 외부 S3 저장 설정·연결 테스트 → 브로커 호출 → S3 암호화 저장 및 복호화 조회 확인 + 스크린샷(`07-av-s3-session-logs.png`).
  2. Credentials/Bundles/Skills/Hooks `PATCH` UI 편집, Access Bundle Detail 페이지, 모델별(`byModel`) 비용 분석 대시보드, v4 페이지 패리티 및 `ko` 로케일 렌더링 확인 + 스크린샷(`08-av-usage-charts-and-v4-ko.png`).

### 8.6 교차 감사 추가 README 기능·Forward Proxy·CLI 세션·MCP·운영 계약 (v2.1)
1. **에이전트별 연동 가이드 UI & 스니펫 (`README.md:103`)**:
   - Proxies 및 Sessions 페이지에 **Claude Code, Codex, OpenCode, Custom Agent**별 원클릭 복사 설정 탭(환경변수 `OPENAI_BASE_URL`/`ANTHROPIC_BASE_URL`/`HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `AGENT_VAULT_SESSION_TOKEN` 및 실행 커맨드)을 제공한다.
2. **CLI 세션 발급·목록·폐기 명령 (`README.md:105`)**:
   - `tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs`에 CI/cron/컨테이너 자동화용 세션 관리 서브커맨드를 추가한다:
     - `session create --project-id <id> --bundle <bundleId> [--ttl 60] [--name <name>] --token <jwt>` (1회용 `av_sess_...` 출력)
     - `session list --project-id <id> --token <jwt>`
     - `session revoke --project-id <id> --session-id <id> --token <jwt>`
3. **네트워크 경계 HTTPS Forward Proxy (`CONNECT`) 실제 동작 (`README.md:103`)**:
   - `agent-vault-ce-cli serve --mode forward --ca-cert <pem> --port 18080` 모드에서 HTTP/HTTPS `CONNECT` 터널을 수락하고, 프로젝트 Proxy CA(`ce_av_proxy_cas`)로 대상 호스트별 임시 Leaf 인증서를 동적 서명하여 요청 호스트(`allowedHosts`)에 매칭되는 자격 증명을 자동 주입하는 다중 호스트 Forward Proxy를 제공한다(E2E에서 `HTTPS_PROXY` 기반 실전 검증 포함).
4. **MCP 서버·도구 브로커 연동 (`specs/08-agent-vault.md:13`)**:
   - `POST /api/v4/ce/agent-vault/proxy/mcp` (JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call`) 엔드포인트를 제공한다.
   - 기본 내장 MCP 도구 4종(`agent_vault_list_credentials`, `agent_vault_proxy_request`, `agent_vault_list_skills`, `agent_vault_list_variables`)을 항상 노출하며, 프로젝트에 등록된 커스텀 `ce_av_skills`를 동적 MCP 도구로 함께 노출한다.
   - 모든 도구 호출은 원문 자격 증명(비밀번호/API 키/토큰)을 절대 반환하지 않으며, `agent_vault_proxy_request` 및 커스텀 스킬 호출은 `executeBrokeredRequest` 파이프라인(SSRF/로컬 네트워크 허용 여부·Access Bundle·Guardrail Hook·Leak Masking·Quota·Audit Log)을 통과한다.
5. **Pre-Hook `approval` 타입 프로토콜 계약**:
   - Pre-Hook 중 `hookType === "approval"`에 매칭되면 브로커는 업스트림을 호출하지 않고 승인 요청을 생성한 뒤 `202 Accepted` (`{ status: "pending_approval", approvalRequestId, pollUrl }`)를 반환한다. 관리자가 승인 후 에이전트가 `X-Agent-Vault-Approval-Id: <id>` 헤더로 재요청하면 1회성으로 실행을 허용한다.
6. **전 엔드포인트 RBAC · 에러 코드 · 감사 로그 · S3 폴백 · v4 어댑터 목록**:
   - RBAC: 프로젝트 멤버 조회, `admin`만 Credential/Bundle/OAuth/Skill/Hook/Quota/S3설정 변경, 프록시/스킬/MCP 실행은 유효한 `av_sess_...` Bearer 토큰 필수.
   - 표준 에러 코드: 잘못된 입력/스킬 필수 인자 누락 `400`, 세션 미인증 `401`, SSRF/번들/훅/승인 차단 `403`, 리소스 미존재 `404`, 쿼터·위임 한도 초과 `429`.
   - 공통 감사 로그: `auditLogService`에 `CE_AV_CREDENTIAL_*`, `CE_AV_SESSION_ISSUE/REVOKE`, `CE_AV_DELEGATION_*`, `CE_AV_S3_STORAGE_UPDATE`, `CE_AV_QUOTA_EXCEEDED` 기록.
   - S3 Session Log 폴백 정책: `ce_av_session_log_storage` 자격 증명은 조직 KMS(`orgId`) 암호화, S3 업로드 실패 시 브로커 호출을 중단하지 않고 DB(`storageBackend: "db"`, `hookNotes: "S3 upload failed; fell back to DB"`)로 안전 폴백하며 경고 로그를 남긴다. `ce_av_session_logs`에 `(projectId, createdAt DESC)` 인덱스 및 `down` 마이그레이션 명시.
   - `v4/data/agent-vault/{contract,live,demo}.ts` 전체 메서드 목록: Credentials(CRUD+PersonalValue), Sessions(CRUD+ProxyExecute), AccessBundles(CRUD+Detail), Delegations(CRUD), OAuthConnections(CRUD+Authorize+Callback), Variables(CRUD), ProxyCa(Get+Generate), Skills(CRUD), Hooks(CRUD), SessionLogs(List+Payload+S3Storage), Quotas(CRUD), UsageSummary(`days`, `byModel`, `byDay`, `byCredential`) 및 데모 픽스처 완비.


### 8.7 백그라운드 스케줄러 및 비동기 큐 명세 (기존 2종 + 추가 4종)
- **기존 구현 완료 (2종)**: `ce-av-session-cleanup` (만료된 세션·위임 정리), `ce-av-oauth-refresh` (만료 5분 전 OAuth 토큰 자동 갱신).
- **추가 필수 백그라운드 워커 (4종)**:
  1. **`ce-av-s3-log-uploader`** (BullMQ 비동기 큐, 멱등성 키 `logId`, 지수 백오프 재시도 최대 3회):
     - 브로커 프록시 응답 지연을 없애기 위해 S3 암호화 세션 로그 업로드를 비동기 워커로 처리한다. 3회 실패 시 DB(`storageBackend: 'db'`)에 안전 폴백 기록하고 `hookNotes` 및 `logger.warn`을 남긴다.
  2. **`ce-av-quota-alert-dispatcher`** (BullMQ 비동기 큐 + Redis 1시간 중복 발송 억제 Dedup):
     - 80%/100% 쿼터 임계치 도달 시 `ce_av_session_log_storage.alertWebhookUrl` 및 공통 Alerting 채널로 알림을 브로커 요청 경로와 분리해 비동기 발송한다.
  3. **`ce-av-approval-expiry-sweep`** (Cron: 매 5분 `*/5 * * * *`, 분산 락 적용):
     - `hookType: "approval"`로 `202 Accepted` 승인 대기 중인 프록시 요청이 대기 TTL(기본 30분)을 초과하면 자동으로 `expired` 처리한다.
  4. **`ce-av-logs-and-usage-retention-sweep`** (Cron: 매일 03:00 UTC, 분산 락 적용):
     - 보존 기간(기본 세션 로그 90일, 사용량 레코드 365일)을 초과한 `ce_av_session_logs`(연동된 S3 오브젝트 포함) 및 `ce_av_usage_records`를 배치 정리하여 조회 성능(`byDay`/`byModel`)을 유지한다.


### 8.8 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **자격 증명(`PATCH`) · Personal Value(`PUT`/`DELETE`) · 변수(`PUT`/`DELETE`) 저장 직후**:
  - 브로커 프록시·스킬·MCP 실행은 매 호출마다 DB에서 최신 정책(`allowedHosts`, `allowedMethods`, `allowedPathPatterns`, `allowPrivateNetwork`)과 최신 KMS 암호화 페이로드를 조회하므로 **0초 지연으로 즉시 반영**된다(세션 재발급 불필요).
  - `payload`가 생략된 자격 증명 `PATCH`는 기존 KMS 암호화 페이로드를 보존한다. 자격 증명 삭제 시 해당 자격 증명을 호출하는 프록시/스킬 요청은 즉시 `404`로 차단한다.
- **세션 폐기(`DELETE /sessions/:id`) · 위임 철회(`DELETE /delegations/:id`) 직후**:
  - 다음 브로커 프록시·스킬·MCP 요청(로컬 `agent-vault-ce-cli serve` 경유 포함)부터 **즉시 `403 Forbidden`** 으로 차단된다.
- **Access Bundle(`PATCH`) · Skill(`PATCH`) · Hook(`PATCH` — `isActive`/`priority`/`config`) 저장 직후**:
  - 진행 중인 활성 `av_sess_...` 세션의 **다음 호출부터 즉시 새 번들 규칙·스킬 스키마·훅 우선순위 및 활성 상태가 적용**된다.
- **Quota(`PUT`/`DELETE /quotas`) 저장 직후**:
  - 한도를 낮추어 현재 누적 사용량이 이미 초과된 경우 다음 호출부터 즉시 `429 Too Many Requests`를 적용한다. 한도를 높이거나 쿼터를 삭제하면 즉시 호출이 재개되고, 해당 프로젝트의 80%/100% 알림 Redis Dedup 키를 무효화해 새 한도 기준으로 알림을 재평가한다.
- **S3 Session Log Storage(`PUT /session-log-storage`) 저장 직후**:
  - `db` ↔ `s3` 전환 시 각 로그 행(`ce_av_session_logs.storageBackend`/`storageUri`)을 유지해 과거 로그 조회·내보내기가 중단되지 않으며, **저장 이후 발생하는 신규 프록시 호출부터** 새 스토리지 백엔드와 새 `alertWebhookUrl`이 즉시 적용된다(S3 자격 증명 미전송 시 기존 KMS 암호화 값 보존).
