# 08. Agent Vault (CE Clean-Room 명세서)

- **버전**: Draft v1.1 (SSRF 기본 차단 + 자격 증명별 `allowPrivateNetwork` 명시적 허용 정책 확정)
- **작성일**: 2026-12-08
- **상태**: 검토 대기 (승인 전 구현 금지)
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
1. **스킬 레지스트리 (`ce_av_skills`)**:
   - 에이전트가 호출할 수 있는 도구/엔드포인트의 JSON Schema 입력 정의, 위험도 등급(`low` | `medium` | `high`), 승인 필요 여부 등록.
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
  - `ce_av_quotas` (`id`, `projectId`, `scopeType`, `scopeId`, `rpmLimit`, `dailyRequestLimit`, `monthlyTokenLimit`, `monthlyCostUsdLimit`, `timestamps`)
  - `ce_av_usage_records` (`id`, `projectId`, `orgId`, `sessionId`, `credentialId`, `provider`, `model`, `promptTokens`, `completionTokens`, `totalTokens`, `estimatedCostMicroUsd`, `createdAt`)

---

## 4. API 명세 (v1 대시보드 & v4 공개/SDK API 미러링)

- **자격 증명·세션·브로커 프록시 (Phase 1)**:
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/credentials`, `PATCH/DELETE .../credentials/:id`
  - `PUT/DELETE /api/v1/ce/agent-vault/projects/:projectId/credentials/:id/personal-value`
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/sessions`, `DELETE .../sessions/:id`
  - `POST /api/v1/ce/agent-vault/proxy/execute` & `ALL /api/v1/ce/agent-vault/proxy/:credentialSlug/*` (인증: `Authorization: Bearer av_sess_...`)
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
  - `agent-vault-ce-types.ts`, `agent-vault-ce-fns.ts` (호스트/경로 정책 매칭, SSRF IP 차단, 응답 시크릿 에코 마스킹, PII/정규식 훅 평가, LLM `usage` 파서 및 비용 계산 순수 함수)
  - `agent-vault-ce-dal.ts`
  - `agent-vault-ce-credential-service.ts` (KMS 암호화, 개인값, OAuth 자동 갱신)
  - `agent-vault-ce-broker-service.ts` (세션 토큰 검증, 번들·위임·쿼터·Pre-Hook 평가, 자격 증명 주입 업스트림 호출, Post-Hook·Leak 마스킹, 사용량·세션 로그 기록)
  - `agent-vault-ce-governance-service.ts` (스킬, 훅, 쿼터, 사용량 집계)
- `backend/src/server/routes/ce/agent-vault-ce-router.ts` (v1 & v4 등록)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/agentVaultCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/agent-vault/` (`contract.ts`, `live.ts`, `demo.ts`)
- 페이지 구성 (`/organizations/$orgId/projects/agent-vault/$projectId/...` 및 v4 대응 경로):
  - **Credentials & Personal Values**: API 자격 증명 CRUD, 허용 호스트·메서드·경로 정책 설정, 개인 오버라이드 입력.
  - **Access Bundles & Delegations**: 번들 구성기, 에이전트 권한 위임 발급/철회, 1회용 Agent Session Token 발급 배너.
  - **OAuth, Variables & Proxy CA**: 3-Legged OAuth 연결·동의 버튼, 변수 테이블, 프록시 CA PEM 다운로드.
  - **Skills, Hooks & Session Logs**: 스킬/가드레일 훅 편집기, 실시간 브로커 호출 감사 로그 테이블(차단/마스킹 배지).
  - **Usage & Quotas**: 브로커 요청 수·LLM 토큰·비용 요약 카드 및 쿼터 한도 설정 UI.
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
