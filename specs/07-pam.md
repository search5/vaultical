# 07. PAM — Privileged Access Manager (CE Clean-Room 명세서)

- **버전**: Draft v1.1 (웹 우선 + 네이티브 TCP 브로커 필수 지원, DB/S3 이중 녹화 스토리지 어댑터 확정)
- **작성일**: 2026-12-08
- **상태**: 검토 대기 (승인 전 구현 금지)
- **범위**: Infisical CE(Community Edition) 환경에서 데이터베이스(PostgreSQL/MySQL), SSH, 내부 웹 콘솔, RDP 등 특권 인프라에 대해 **자격 증명 무노출(Zero-Standing-Privilege) 세션 브로커링, JIT 승인, 자격 증명 볼팅·로테이션, 세션 녹화·재생, 자동 탐색 및 디바이스 보안 상태 검증**을 제공하는 Full-Feature PAM 모듈(Phase 1-4 단계화).
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, PostgreSQL Wire Protocol, SSHv2, HTTP Reverse Proxy, RDP(WebAssembly 디코더), asciicast v2 표준 및 기존 CE 조직·KMS·RBAC(`access-control-ce`)·승인(`approval-policy`) 인프라 위에 독자 설계한다.

---

## 1. 목적 및 아키텍처 개요

1. 운영자·개발자가 프로덕션 DB나 서버의 실제 비밀번호/SSH 개인키를 직접 조회하거나 로컬에 저장하지 않고, Infisical CE PAM 프록시를 경유해 **시간·정책이 통제된 임시 세션**으로만 접속하게 한다.
2. 모든 특권 접속의 요청·승인·쿼리·명령어·화면을 감사 로그 및 녹화본으로 남겨 규제 준수와 사고 추적을 보장한다.
3. 조직당 1개의 암묵적 PAM 프로젝트 스코프(`/organizations/$orgId/pam/...`)로 운영하며, 모든 v1 대시보드 API와 v4 공개/CLI API, v3/v4 UI(한국어 `ko` i18n 포함) 패리티를 유지한다.

---

## 2. Phase별 Full-Feature 요구사항

### Phase 1 — 특권 리소스·계정 볼팅, 헬스체크 및 로테이션 (Core Vaulting)
1. **폴더 및 리소스 계층 관리**:
   - 폴더(`ce_pam_folders`): 조직 내 트리 구조(`parentId`), 이름·설명 CRUD.
   - 리소스(`ce_pam_resources`): 타입(`postgres` | `mysql` | `ssh` | `web` | `rdp`), 접속 호스트·포트·TLS 설정(CA PEM, `tlsRejectUnauthorized`), 데이터베이스명/기본 URL 등 타입별 연결 메타데이터 저장.
2. **특권 계정 볼팅 (`ce_pam_accounts`)**:
   - 리소스당 다수의 특권 계정 저장(사용자명, 인증 방식 `password` | `ssh_key` | `token`, 자격 증명 본문).
   - 모든 비밀번호·개인키·토큰은 조직 KMS 키(`KmsDataKey.Organization`)로 AES-256-GCM 암호화 저장하며, 일반 조회 API에는 평문을 절대 반환하지 않고 `hasCredentials: true`만 반환.
3. **계정 템플릿 (`ce_pam_account_templates`)**:
   - 반복되는 리소스·계정 생성 규칙(기본 포트, 권한 범위, 기본 세션 TTL, 로테이션 정책)을 템플릿으로 저장·재사용.
4. **헬스체크 (Heartbeat) 및 자격 증명 로테이션 (`ce_pam_rotations`)**:
   - 수동/주기적(Cron) 연결 점검으로 리소스·계정 유효성(`healthy` | `unhealthy` + 오류 메시지 + `lastCheckedAt`) 기록.
   - 수동/스케줄 자격 증명 로테이션: 신규 고엔트로피 비밀번호/키 생성 → 대상 서버(Postgres `ALTER ROLE`, MySQL `ALTER USER`, SSH `authorized_keys`/API)에 반영 → 성공 시에만 KMS 암호화 DB 갱신(실패 시 기존 자격 증명 유지 및 알림).
5. **역할·정책 기반 접근 제어**:
   - `admin` / `member` 기본 역할 + 2단계 `access-control-ce` 그룹·커스텀 정책과 연동하여 폴더·리소스·계정 단위 `read` / `access` / `manage` 권한 통제.

### Phase 2 — JIT 임시 접근 승인 및 DB/SSH 세션 브로커링
1. **JIT 접근 요청 및 승인 (`ce_pam_access_requests`)**:
   - 사용자가 대상 계정, 사유(`justification`), 요청 기간(`ttlMinutes`, 최대 정책 한도)을 지정해 접근 요청 생성.
   - 다단계 승인자(사용자/CE 그룹) 승인·거절 처리, 승인 시 시간 제한 그랜트(`ce_pam_access_grants`, `expiresAt`) 발급 및 만료 시 자동 회수.
   - 긴급 장애 대응용 **Break-Glass** 즉시 접근(사유 필수, 즉시 관리자 알림 및 고위험 감사 로그 기록).
2. **PostgreSQL / MySQL / SSH 세션 브로커 프록시 (웹 우선 → 네이티브 TCP 필수 지원)**:
   - 단기 일회용 세션 티켓(`ce_pam_session_tickets`, TTL 60초) 발급 → 프록시 접속 시 티켓 검증.
   - 프록시가 백엔드에서 KMS 복호화한 실제 자격 증명으로 대상 DB/SSH 서버에 대신 인증(클라이언트에는 실제 비밀번호 미노출).
   - **Step 2A (웹 우선)**: 브라우저 내 WebSocket 기반 SQL 쿼리 콘솔 및 웹 SSH 터미널(`xterm.js` + `ssh2`)을 추가 포트 개방 없이 단일 컨테이너에서 먼저 제공.
   - **Step 2B (네이티브 TCP 프록시 필수 지원)**: 로컬 `psql` / `mysql` / `ssh` 네이티브 클라이언트가 직접 접속할 수 있는 전용 TCP 브로커 리스너 포트(환경변수로 포트 범위 설정)와 티켓 인증 핸드셰이크를 이어서 필수 구현.
   - **PostgreSQL / MySQL**: Wire Protocol 파싱을 통해 실행되는 SQL 쿼리문 추출 및 위험 명령(예: 정책상 금지된 `DROP DATABASE`) 차단 옵션.
   - **SSH**: `ssh2` 기반 서버-클라이언트 브릿지, PTY 크기 조절 및 실시간 명령어 스트림 캡처.
3. **활성 세션 관리 (`ce_pam_sessions`)**:
   - 진행 중인 세션 목록 실시간 조회(`actor`, `account`, `startedAt`, `expiresAt`, `status`).
   - 만료 시각 도달 시 또는 관리자의 **Force Terminate(강제 종료)** 클릭 시 프록시 소켓 즉시 차단.

### Phase 3 — 웹 콘솔·RDP 브로커링 및 세션 녹화·재생
1. **내부 웹 콘솔 역방향 프록시 (Web Access)**:
   - 내부 관리 콘솔(예: Grafana, K8s Dashboard, Admin UI)을 Infisical PAM 세션 URL로 프록시하고, 로그인 헤더/쿠키/Basic/Bearer 인증을 서버 측에서 자동 주입.
2. **브라우저 기반 RDP 게이트웨이**:
   - 저장소 내 기존 `wasm/ironrdp-decoder`를 활용한 브라우저 내 RDP 뷰어/입력 전달, 서버 측 RDP 자격 증명 자동 주입.
3. **세션 녹화 및 재생 (`ce_pam_session_recordings`, `ce_pam_session_activities`)**:
   - **이중 스토리지 아키텍처 (`TPamRecordingStorage` 어댑터 필수)**:
     - **DB 스토리지 (`db`)**: KMS 암호화 `encryptedBlob` (`bytea`, 세션당 최대 10MB 제한)으로 외부 의존성 없이 즉시 운용 가능.
     - **외부 S3 호환 오브젝트 스토리지 (`s3`)**: AWS S3 / MinIO / GCS S3 호환 버킷에 KMS 암호화 스트림 업로드 후 `storageUri` 메타데이터만 DB에 저장(대용량 SSH/RDP 녹화 전제).
     - 인스턴스/조직 설정(`storageBackend: "db" | "s3"`)으로 무중단 전환 및 기존 녹화본의 `storageBackend` 기반 투명 재생 지원.
   - **SQL 세션**: 쿼리 타임스탬프·실행 시간·영향 행 수·전문 검색 가능 로그.
   - **SSH 세션**: 표준 `asciicast v2` 포맷으로 암호화 저장 및 브라우저 내 타임라인 재생기(재생/일시정지/배속/검색).
   - **RDP / Web 세션**: 프레임/이벤트 스냅샷 기록 및 감사 타임라인 재생.

### Phase 4 — 자동 탐색, 디바이스 보안 검증(Posture) 및 거버넌스
1. **리소스·계정 자동 탐색 (`ce_pam_discovery_sources`, `ce_pam_discovery_runs`)**:
   - AWS(RDS/EC2), GCP(Cloud SQL/GCE), Kubernetes, Active Directory/LDAP 대상 주기적 스캔으로 미관리 특권 리소스·계정 후보를 자동 발견하고 원클릭 온보딩(Import) 제공.
2. **디바이스 보안 상태 검증 (`ce_pam_device_posture_policies`)**:
   - CLI/에이전트가 제출하는 클라이언트 보안 상태(OS 최소 버전, 디스크 암호화, 방화벽 활성, mTLS 디바이스 인증서 유효성)를 평가하여 정책 미충족 단말의 특권 세션 발급 차단.
3. **감사 리포트 및 알림 연동**:
   - 기간별 특권 접근·승인·Break-Glass·세션 활동 리포트(CSV/JSON) 내보내기.
   - 기존 CE Alerting/Webhook 채널로 Break-Glass 발생, 로테이션 실패, 헬스체크 장애 실시간 알림.

---

## 3. 데이터 모델 (Phase별 마이그레이션 계획)

- **Phase 1 (`20261209010000_ce-pam-core.ts`)**:
  - `ce_pam_folders` (`id`, `orgId`, `parentId`, `name`, `description`, `timestamps`)
  - `ce_pam_resources` (`id`, `orgId`, `folderId`, `name`, `resourceType`, `host`, `port`, `connectionConfig` jsonb, `caCert`, `tlsRejectUnauthorized`, `healthStatus`, `lastCheckedAt`, `timestamps`)
  - `ce_pam_accounts` (`id`, `orgId`, `resourceId`, `name`, `username`, `authType`, `encryptedCredentials` bytea, `rotationEnabled`, `rotationIntervalDays`, `lastRotatedAt`, `nextRotationAt`, `timestamps`)
  - `ce_pam_account_templates` (`id`, `orgId`, `name`, `resourceType`, `defaults` jsonb, `timestamps`)
- **Phase 2 (`20261209020000_ce-pam-sessions.ts`)**:
  - `ce_pam_access_requests` (`id`, `orgId`, `accountId`, `requesterUserId`, `status`, `justification`, `ttlMinutes`, `isBreakGlass`, `approverUserId`, `reviewedAt`, `expiresAt`, `timestamps`)
  - `ce_pam_sessions` (`id`, `orgId`, `accountId`, `userId`, `accessRequestId`, `protocol`, `status`, `clientIp`, `startedAt`, `endedAt`, `expiresAt`, `terminatedByUserId`)
- **Phase 3 (`20261209030000_ce-pam-recordings.ts`)**:
  - `ce_pam_session_activities` (`id`, `sessionId`, `orgId`, `eventType`, `payload` text, `occurredAt`)
  - `ce_pam_session_recordings` (`id`, `sessionId`, `orgId`, `format`, `storageBackend` `'db'|'s3'`, `encryptedBlob` bytea nullable, `storageUri` nullable, `sizeBytes`, `durationMs`, `createdAt`)
- **Phase 4 (`20261209040000_ce-pam-governance.ts`)**:
  - `ce_pam_discovery_sources`, `ce_pam_discovered_assets`, `ce_pam_device_posture_policies`

---

## 4. API 명세 (v1 대시보드 & v4 공개/CLI API 미러링)

- **리소스·폴더·계정 (Phase 1)**:
  - `GET/POST /api/v1/ce/pam/folders`, `PATCH/DELETE /api/v1/ce/pam/folders/:id`
  - `GET/POST /api/v1/ce/pam/resources`, `GET/PATCH/DELETE /api/v1/ce/pam/resources/:id`, `POST /resources/:id/heartbeat`
  - `GET/POST /api/v1/ce/pam/accounts`, `GET/PATCH/DELETE /api/v1/ce/pam/accounts/:id`, `POST /accounts/:id/rotate`
  - `GET/POST/PATCH/DELETE /api/v1/ce/pam/templates`
- **JIT 승인 및 세션 (Phase 2)**:
  - `GET/POST /api/v1/ce/pam/access-requests`, `POST /access-requests/:id/approve`, `POST /access-requests/:id/reject`
  - `POST /api/v1/ce/pam/accounts/:id/session-ticket` (단기 브로커 접속 티켓 발급)
  - `GET /api/v1/ce/pam/sessions`, `GET /sessions/:id`, `POST /sessions/:id/terminate`
- **녹화·웹/RDP 접속 (Phase 3)**:
  - `GET /api/v1/ce/pam/sessions/:id/activities`, `GET /sessions/:id/recording`
  - `ALL /api/v1/ce/pam/web-proxy/:sessionId/*`
  - `WS /api/v1/ce/pam/ws/ssh/:sessionId`, `WS /api/v1/ce/pam/ws/rdp/:sessionId`
- **탐색·Posture·리포트 (Phase 4)**:
  - `GET/POST/DELETE /api/v1/ce/pam/discovery/sources`, `POST /discovery/sources/:id/scan`, `POST /discovery/assets/:id/import`
  - `GET/POST/PATCH/DELETE /api/v1/ce/pam/device-posture/policies`
  - `GET /api/v1/ce/pam/reports/sessions` (JSON/CSV)
- 위 관리·조회·티켓 엔드포인트는 모두 `/api/v4/ce/pam/...`에도 동일 미러링(JWT, Identity Access Token, OAuth 지원).

---

## 5. 백엔드 모듈 구조

- `backend/src/services/pam-ce/`
  - `pam-ce-types.ts`, `pam-ce-fns.ts` (정책 평가, SQL 명령 분류, 로테이션 비밀번호 생성, Posture 평가 순수 함수)
  - `pam-ce-dal.ts`
  - `pam-ce-vault-service.ts` (폴더·리소스·계정·KMS 암호화·Heartbeat·로테이션)
  - `pam-ce-session-service.ts` (JIT 요청/승인, 티켓 발급, 세션 라이프사이클, 강제 종료)
  - `pam-ce-broker-postgres.ts`, `pam-ce-broker-ssh.ts`, `pam-ce-broker-web.ts`, `pam-ce-broker-rdp.ts`
  - `pam-ce-recording-service.ts`, `pam-ce-discovery-service.ts`, `pam-ce-posture-service.ts`
- `backend/src/server/routes/ce/pam-ce-router.ts` (v1 & v4 등록)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/pamCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/pam/` (`contract.ts`, `live.ts`, `demo.ts`)
- 페이지 구성 (`/organizations/$orgId/pam/...` 및 v4 대응 경로):
  - **Resources & Accounts**: 폴더 트리, 리소스 카드/테이블, 헬스 배지, 계정 추가·로테이션·즉시 접속(Web Terminal / DB Connect) 버튼.
  - **Access Requests**: JIT 요청 생성 모달, 승인 대기열(승인/거절/Break-Glass 배지).
  - **Sessions & Recordings**: 실시간 활성 세션(강제 종료), 종료 세션 SQL 활동 검색 및 asciicast/RDP 재생 모달.
  - **Discovery & Device Posture**: 탐색 소스 관리, 발견된 자산 원클릭 임포트, 단말 보안 정책 편집기.
- 모든 UI 문자열은 `ce.pam.*` 키로 `en` 및 `ko` 번역 리소스 동시 반영.

---

## 7. 테스트 및 검증 계획

- **단위 테스트 (Vitest)**: `pam-ce-fns.test.ts`, `pam-ce-vault-service.test.ts`, `pam-ce-session-service.test.ts`, `pam-ce-broker-*.test.ts`, `pam-ce-router.test.ts`.
- **실전 통합 & Playwright E2E (`e2e/tests/ce-pam.spec.ts`)**:
  - Phase 1: 실제 Podman PostgreSQL 대상으로 리소스·계정 생성 → Heartbeat 통과 → 비밀번호 로테이션 검증 + 스크린샷.
  - Phase 2: JIT 요청 → 관리자 승인 → 브로커 프록시 경유 SQL 실행(비밀번호 미노출) → 활성 세션 강제 종료 + 스크린샷.
  - Phase 3: SSH 컨테이너 대상 웹 터미널 접속 → 명령 실행 → asciicast 녹화 재생 및 SQL 활동 검색 + 스크린샷.
  - Phase 4: 자동 탐색 스캔·임포트 및 Device Posture 미충족 차단 + 스크린샷.
