# 07. PAM — Privileged Access Manager (CE Clean-Room 명세서)

- **버전**: v1.5 (11종 DB/인프라 + 웹 SSH/WASM RDP + Data Explorer + Asciicast 플레이어 + Cron 스케줄러 3종 + 사이드바 개별 페이지 + LDAP/K8s/AWS/GCP Discovery + 통합 CLI 래퍼)
- **작성일**: 2026-12-08 (완료: 2026-12-09)
- **상태**: 완료 (백엔드/CLI 단위 테스트 16건 + 11종 실전 컨테이너[PostgreSQL·MariaDB·Redis·MongoDB·MSSQL·ClickHouse·CUBRID 11.3·OpenSSH·XRDP·OpenLDAP·RustFS] 검증 + Playwright E2E 4개 스위트 + 스크린샷 10장)
- **범위**: Infisical CE(Community Edition) 환경에서 데이터베이스(PostgreSQL, MySQL/MariaDB, Redis, MongoDB, MSSQL, ClickHouse, CUBRID), Kubernetes API, SSH, 내부 웹 콘솔, RDP 등 특권 인프라에 대해 **자격 증명 무노출(Zero-Standing-Privilege) 세션 브로커링, JIT 승인, 자격 증명 볼팅·로테이션, 세션 녹화·재생, 자동 탐색 및 디바이스 보안 상태 검증**을 제공하는 Full-Feature PAM 모듈(Phase 1-4 단계화).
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
   - 리소스(`ce_pam_resources`): 타입(`postgres` | `mysql` | `redis` | `mongodb` | `mssql` | `clickhouse` | `cubrid` | `kubernetes` | `ssh` | `web` | `rdp`), 접속 호스트·포트·TLS 설정(CA PEM, `tlsRejectUnauthorized`), 데이터베이스명/네임스페이스/기본 URL 등 타입별 연결 메타데이터 저장.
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
   - **백그라운드 자동 스케줄러 (`pam-ce-scheduler.ts`)**: `ce-pam-rotation-sweep` (5분 주기 자동 로테이션), `ce-pam-heartbeat-sweep` (5분 주기 자동 헬스체크), `ce-pam-discovery-sweep` (정기 자동 탐색) Cron 워커를 서버 부팅 시 자동 등록한다.
   - **Data Explorer (`GET /api/v1/ce/pam/sessions/:id/schema`)**: 연결된 DB 세션에서 스키마·테이블·컬럼 메타데이터를 자동 조회하여 좌측 트리 탐색기 클릭으로 즉시 쿼리 및 표(Table) 그리드 결과를 표시한다.
   - **Asciicast v2 타임라인 플레이어 (`CePamAsciicastPlayer`)**: `@xterm/xterm` 위에 Play/Pause/Restart/배속(1x, 2x, 4x)/타임라인 스크러빙/명령어 검색을 지원하는 인터랙티브 녹화 재생기를 제공한다.
   - **WASM RDP 디코더 (`ironrdp-decoder`)**: `frontend/src/lib/ironrdp-decoder` WASM 바인딩을 로드해 `CePamRdpViewer`의 X.224 핸드셰이크·캔버스 프레임 파이프라인·키보드/마우스 입력 전달을 연동한다.
   - **클라우드/디렉터리 Discovery 커넥터 (`pam-ce-discovery.ts`)**: `network` TCP 스캔 외에 `ldap` (`ldapts` 실제 바인드/검색), `kubernetes` (`/api/v1/services` 스캔), `aws` (RDS/EC2 API), `gcp` (Cloud SQL/Compute API) 커넥터를 제공한다.
   - **사이드바 개별 페이지 연동**: `PamAccountsPage`(폴더 트리 포함), `PamTemplatesPage`(템플릿 CRUD), `PamDiscoveryPage`(탐색 소스·커넥터·임포트), `PamAuditLogsPage`(세션 감사 로그·CSV/JSON 다운로드), `PamAccessControlPage`(Device Posture 정책)에 각각 전용 CE PAM 컴포넌트를 마운트한다.
   - **Step 2A (웹 우선 — 실제 인터랙티브 터미널 & 콘솔 UI)**:
     - 브라우저 내 WebSocket 기반 SQL 쿼리 콘솔 및 **`@xterm/xterm` + `@xterm/addon-fit` 실제 웹 SSH 터미널**을 추가 포트 개방 없이 단일 컨테이너에서 제공 (`WS /api/v1/ce/pam/ws/ssh/:sessionId?ticket=...` 연결, 키 입력 전달, PTY 리사이즈, 세션 종료 시 Asciicast v2 자동 암호화 녹화 저장).
     - `web` 타입 리소스용 역방향 프록시 세션 URL 열기 및 `rdp` 타입 리소스용 WebSocket 게이트웨이 콘솔 연결 UI 제공.
   - **Step 2B (네이티브 TCP 프록시 + DB·RDP·SSH 통합 CLI 래퍼 `tools/pam-ce-cli` 필수 지원)**:
     - 백엔드는 서버 측 Native TCP 브로커 리스너와 더불어 단일 HTTPS/WSS 포트만으로 로컬 네이티브 클라이언트를 중계하는 범용 바이너리 터널(`WS /api/v1/ce/pam/ws/tcp/:sessionId?ticket=...`, `WS /api/v1/ce/pam/ws/rdp/:sessionId?ticket=...`)을 제공한다.
     - **`tools/pam-ce-cli`** 실행형 CLI 래퍼(Node/TypeScript)를 제공하여 다음 하위 명령을 지원:
       - `list`: 조직 내 PAM 리소스 및 계정 목록 조회 (`/api/v4/ce/pam/...`)
       - `request --account-id <id> --reason <text> [--ttl <min>] [--break-glass]`: JIT 임시 접근 요청 생성
       - `sql --account-id <id> --query <sql>`: 티켓 발급 → 브로커 경유 비대화형 SQL 실행 → 결과 JSON/테이블 출력
       - `connect --account-id <id> [--command <cmd>] [--local-port <port>] [--exec]`: 로컬 단말 Device Posture 수집 → 세션 티켓 발급 → 프로토콜별 통합 래퍼 실행:
         - **SSH**: WebSocket PTY 터미널 브릿지(대화형 TTY 또는 `--command` 단발 실행).
         - **PostgreSQL / MySQL / MariaDB / MSSQL / ClickHouse / CUBRID / Redis / MongoDB**: 로컬 TCP 리스너(`127.0.0.1:<localPort>`)를 열고 `WS /api/v1/ce/pam/ws/tcp/:sessionId`로 바이너리 스트림을 양방향 중계하여 로컬 네이티브 클라이언트(`psql`, `mysql`, `sqlcmd`, `clickhouse-client`, `csql`, `redis-cli`, `mongosh`)가 직접 접속(`--exec` 지정 시 자동 실행). 또한 웹 콘솔/CLI `sql` 엔드포인트에서 프로토콜별 네이티브 쿼리/명령 실행(PostgreSQL `pg`, MySQL `mysql2`, Redis `ioredis`, MongoDB `mongodb`, MSSQL `tedious`/TDS, ClickHouse HTTP API, CUBRID Broker/HTTP, Kubernetes API) 및 위험 명령 차단 정책(`DROP DATABASE`, `FLUSHALL`, `FLUSHDB`, `DELETE /namespaces`) 적용.
         - **Kubernetes**: `Bearer` 토큰/클라이언트 인증서를 서버 측에서 자동 주입하는 API 역방향 프록시(`/api/v1/ce/pam/web-proxy/:sessionId/*`) + 웹 콘솔 리소스 조회(`/api/v1/namespaces`, `/version` 등) + CLI 로컬 프록시 터널 제공.
         - **RDP**: 로컬 TCP 리스너(`127.0.0.1:<localPort>`)를 열고 `WS /api/v1/ce/pam/ws/rdp/:sessionId`로 바이너리 스트림을 양방향 중계하여 로컬 네이티브 RDP 클라이언트(`xfreerdp`/`mstsc`/`open rdp://`)가 직접 접속(`--exec` 지정 시 자동 실행).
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
  - `WS /api/v1/ce/pam/ws/ssh/:sessionId`, `WS /api/v1/ce/pam/ws/rdp/:sessionId`, `WS /api/v1/ce/pam/ws/tcp/:sessionId`
- **탐색·Posture·리포트 (Phase 4)**:
  - `GET/POST/DELETE /api/v1/ce/pam/discovery/sources`, `POST /discovery/sources/:id/scan`, `POST /discovery/assets/:id/import`
  - `GET/POST/PATCH/DELETE /api/v1/ce/pam/device-posture/policies`
  - `GET /api/v1/ce/pam/reports/sessions` (JSON/CSV)
- 위 관리·조회·티켓 엔드포인트는 모두 `/api/v4/ce/pam/...`에도 동일 미러링(JWT, Identity Access Token, OAuth 지원).

---

## 5. 백엔드 모듈 구조

- `backend/src/services/pam-ce/`
  - `pam-ce-types.ts`, `pam-ce-fns.ts` (정책 평가, SQL 명령 분류, 로테이션 비밀번호 생성, Asciicast v2 생성, Posture 평가 순수 함수)
  - `pam-ce-dal.ts` (11개 테이블 CRUD)
  - `pam-ce-recording-storage.ts` (`TPamRecordingStorage` 이중 스토리지 어댑터: `db` KMS 암호화 `bytea` 10MB 제한 + `s3` `@aws-sdk/client-s3`)
  - `pam-ce-broker.ts` (Postgres/MySQL/SSH/Web/RDP Heartbeat, 비밀번호 로테이션, Web SQL·WebSocket SSH/RDP·Web Reverse Proxy, Native TCP 프록시 리스너 및 강제 종료 소켓 관리)
  - `pam-ce-service.ts` (Phase 1-4 통합 오케스트레이션: 볼팅·JIT/Break-Glass·세션·녹화·Discovery·Posture·CSV/JSON 리포트)
- `backend/src/server/routes/ce/pam-ce-router.ts` (v1 & v4 미러링 및 WebSocket 라우트 등록)
- `tools/pam-ce-cli/` (PAM 네이티브 CLI 래퍼: `pam-ce-cli.mjs` + `pam-ce-cli.test.mjs` 단위 테스트)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/pamCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/pam/` (`contract.ts`, `live.ts`, `demo.ts`)
- 페이지 구성 (`/organizations/$orgId/pam/...` 및 v4 대응 경로):
  - **Resources & Accounts**: 폴더 트리, 리소스 카드/테이블, 헬스 배지, 계정 추가·로테이션·즉시 접속(Web Terminal / DB Connect) 버튼.
  - **Access Requests**: JIT 요청 생성 모달, 승인 대기열(승인/거절/Break-Glass 배지).
  - **Sessions & Recordings**: 실시간 활성 세션(강제 종료), SQL 쿼리 콘솔, 실제 `@xterm/xterm` 웹 SSH 터미널 패널, Web Proxy 열기 및 RDP WebSocket 연결 패널, 종료 세션 SQL 활동 검색 및 asciicast 복호화 재생기.
  - **Discovery & Device Posture**: 탐색 소스 관리, 발견된 자산 원클릭 임포트, 단말 보안 정책 편집기.
- 모든 UI 문자열은 `ce.pam.*` 키로 `en` 및 `ko` 번역 리소스 동시 반영.

---

## 7. 테스트 및 검증 계획

- **단위 테스트 (Vitest)**: `pam-ce-fns.test.ts`, `pam-ce-vault-service.test.ts`, `pam-ce-session-service.test.ts`, `pam-ce-broker-*.test.ts`, `pam-ce-router.test.ts`.
- **실전 통합 & Playwright E2E (`e2e/tests/ce-pam.spec.ts`)**:
  - Phase 1: 실제 Podman PostgreSQL 대상으로 리소스·계정 생성 → Heartbeat 통과 → 비밀번호 로테이션 검증 + 스크린샷.
  - Phase 2: JIT 요청 → 관리자 승인 → 브로커 프록시 경유 SQL 실행(비밀번호 미노출) → 활성 세션 강제 종료 + 스크린샷.
  - Phase 3: 실제 OpenSSH 컨테이너(`ce-openssh:2222`) 대상 브라우저 `@xterm/xterm` 웹 터미널 접속 → 실제 셸 명령 실행(`whoami`, `hostname`) → 자동 저장된 asciicast v2 녹화 복호화 재생 + 스크린샷(`05-pam-web-ssh-terminal.png`), 실제 XRDP(`ce-xrdp:3389`) 웹 RDP 뷰어(`06-pam-web-rdp-viewer.png`), 실제 Web Proxy 역방향 프록시 및 MinIO(S3) 암호화 녹화 업로드·복호화 검증.
  - 다중 DB·인프라 실전 검증: 실제 컨테이너(`ce-db` PostgreSQL, `ce-mariadb` MySQL/MariaDB, `ce-redis` Redis, `ce-clickhouse` ClickHouse, `ce-openssh` SSH, `ce-xrdp` RDP) + Kubernetes/MongoDB/MSSQL/CUBRID 프로토콜·터널·명령 정책 검증 + 통합 스크린샷(`07-pam-multi-db-and-k8s.png`).
  - CLI 래퍼 검증: `tools/pam-ce-cli`로 (1) `list`, (2) SSH `connect --command`, (3) `sql` (PostgreSQL/MySQL/Redis/ClickHouse), (4) **PostgreSQL/MariaDB/Redis/ClickHouse/RDP 로컬 TCP 터널** 실전 검증.
  - Phase 4: 자동 탐색 스캔·임포트 및 Device Posture 미충족 차단 + 스크린샷.


---

## 8. 프론트엔드 및 README.md 정밀 감사 Full-Feature 보완 명세 (v2.0)

> 2026-12-09 `README.md` 및 v3/v4 프론트엔드 전수 감사 결과를 반영한 Full-Feature 확장 명세입니다.

### 8.1 Active Directory (`windows-ad`) 리소스·계정 Full-Feature 설계 (`README.md:92`)
- **리소스 타입 확장**: `TPamResourceType` 및 `TCePamResourceType`에 `"active_directory"`를 추가한다(총 12종 리소스).
- **연결 설정 (`connectionConfig`)**: `{ domain: string, baseDn: string, useLdaps: boolean, bindDn?: string, caCert?: string, tlsRejectUnauthorized?: boolean }` (기본 포트 `636` LDAPS / `389` StartTLS).
- **브로커 구현 (`pam-ce-broker.ts`)**:
  - `@infisical/ldapjs` 기반 AD Bind Heartbeat 검증(`checkResourceHeartbeat`).
  - 비밀번호 로테이션(`rotateAccountPassword`): AD 환경(`unicodePwd` UTF-16LE 쌍따옴표 인코딩 후 LDAPS Modify)을 우선 지원하고, OpenLDAP 테스트 컨테이너 호환을 위해 `userPassword` Modify 폴백 옵션을 제공한다.
- **프론트엔드 UI**: v3(`CePamWorkspace.tsx`, `CePamSidePageSections.tsx`) 및 v4(`ce-pam-workspace.tsx`) 리소스 타입 선택지에 `Active Directory (Windows AD)`를 추가하고, Domain·Base DN·LDAPS 토글 입력 및 AD 계정 관리·로테이션 UI를 제공한다.

### 8.2 세션 녹화 스토리지(DB/S3) 런타임 설정 API 및 UI
- **데이터 모델 (신규 마이그레이션: `ce_pam_settings`)**:
  - `orgId` (uuid PK), `recordingStorageBackend` (`'db' | 's3'`, 기본 `'db'`), `s3Bucket` (text nullable), `s3Region` (text nullable), `s3Endpoint` (text nullable), `s3ForcePathStyle` (boolean), `encryptedS3Credentials` (bytea nullable, KMS 암호화 `{ accessKeyId, secretAccessKey }`), `timestamps`.
- **API 명세 (v1 & v4 미러링)**:
  - `GET /api/v1|v4/ce/pam/settings/recording-storage` (자격 증명은 `hasS3Credentials: boolean`으로만 반환)
  - `PUT /api/v1|v4/ce/pam/settings/recording-storage` (관리자 권한 검증 후 저장, 런타임 녹화 어댑터에 즉시 반영)
  - `POST /api/v1|v4/ce/pam/settings/recording-storage/test` (대상 S3 버킷 `HeadBucket`/`PutObject` 테스트)
- **프론트엔드 UI**: PAM Audit Logs/Settings 영역에 `DB` / `S3` 전환 토글, S3 버킷·리전·엔드포인트·Access Key/Secret Key 입력 폼 및 `Test S3 Connection` 버튼을 제공한다.

### 8.3 v3/v4 사이드바 전체 페이지 CE UI 마운트 매핑
- **v3 미연동 6페이지 마운트**:
  1. `PamApprovalRequestsPage.tsx` → `CePamApprovalsSection` (JIT 요청 생성, 승인/거절 + `reviewComment`, Break-Glass 배지)
  2. `PamSessionsPage.tsx` → `CePamSessionsSection` (활성/종료 세션 목록, 강제 종료, 웹 SSH/WASM RDP/SQL 콘솔, Asciicast v2 재생기, 활동 로그 검색)
  3. `PamFolderPage/` → `CePamFolderDetailSection` (현재 폴더 하위 폴더·리소스·계정 트리 및 폴더 이동)
  4. `PamMyAccountsPage/` → `CePamMyAccountsSection` (로그인 사용자가 즉시 접속 또는 JIT 요청 가능한 계정 목록)
  5. `PamAccountAccessPage.tsx` → `CePamAccountAccessSection` (특정 계정 원클릭 웹 SSH/RDP/Data Explorer/Web Proxy 접속 및 CLI 명령 복사)
  6. `PamDataExplorerPage/` → `CePamDataExplorer` (전체 DB 스키마 자동 탐색 및 쿼리 표 그리드)
- **v4 미연동 9페이지 마운트 + 어댑터 통합**:
  - `frontend/src/pages/v4/data/pam/{contract,live,demo}.ts`에 CE PAM 전체 쿼리·뮤테이션 훅을 등록하고(데모 픽스처 포함), 다음 9개 v4 페이지에 Cipher 기반 CE 패널을 마운트한다:
    1. `v4/pam/PamTemplatesPage/PamTemplatesPage.tsx`
    2. `v4/pam/PamDiscoveryPage/PamDiscoveryPage.tsx`
    3. `v4/pam/PamApprovalRequestsPage/PamApprovalRequestsPage.tsx`
    4. `v4/pam/PamSessionsPage/PamSessionsPage.tsx`
    5. `v4/pam/PamFolderPage/PamFolderPage.tsx`
    6. `v4/pam/PamMyAccountsPage/PamMyAccountsPage.tsx`
    7. `v4/pam/PamAccountAccessPage/PamAccountAccessPage.tsx`
    8. `v4/project/AuditLogsPage/pam/route.tsx` (CE PAM 감사 리포트·CSV/JSON 다운로드·S3 녹화 설정)
    9. `v4/project/AccessControlPage/pam/route.tsx` (CE PAM Device Posture 및 세분화 권한 할당)

### 8.4 CRUD 훅·폼·뷰어·거버넌스 UI 전체 완비
1. **누락 훅 8종 추가 (`frontend/src/hooks/api/pamCe/index.ts`)**:
   - `useUpdateCePamFolder` (`PATCH /folders/:id`), `useDeleteCePamFolder` (`DELETE /folders/:id`), `useUpdateCePamResource` (`PATCH /resources/:id`), `useUpdateCePamAccount` (`PATCH /accounts/:id`), `useDeleteCePamAccount` (`DELETE /accounts/:id`), `useUpdateCePamTemplate` (`PATCH /templates/:id`), `useDeleteCePamDiscoverySource` (`DELETE /discovery/sources/:id`), `useUpdateCePamDevicePosturePolicy` (`PATCH /device-posture/policies/:id`), 및 `useCreateCePamFolder`의 `parentId` 지원.
2. **리소스·계정 생성/편집 폼 전체 필드 노출**:
   - **리소스**: TLS CA 인증서 PEM(`caCert`), `tlsRejectUnauthorized` 체크박스, 소속 폴더(`folderId`) 선택, DB명 입력을 `postgres`/`mysql`/`mongodb`/`mssql`/`clickhouse`/`cubrid` 전체 및 v4까지 확장.
   - **계정**: `authType` 선택(`password` / `ssh_key` / `token`)별 전용 입력(Private Key + Passphrase / Bearer Token), `rotationEnabled` 토글 및 `rotationIntervalDays`, `maxSessionTtlMinutes`, `policyConfig`(`blockedSqlPatterns`, `blockDropDatabase`, `allowNativeTcp`) 편집 UI.
3. **중첩 폴더 계층 트리 CRUD**:
   - v3/v4 모두 `parentId` 기반 재귀 폴더 트리 렌더링, 하위 폴더 생성·이름 변경·삭제, 리소스 폴더 이동 선택기 제공.
4. **v4 세션 뷰어 패리티 및 활동 로그 검색**:
   - v4 `ce-pam-workspace.tsx` 및 `v4/pam/PamSessionsPage`에 `CePamAsciicastPlayer`, `CePamDataExplorer`, WASM `CePamRdpViewer`(`rdp` 프로토콜을 xterm으로 넘기던 버그 수정), Web Reverse Proxy 열기 배너, Native TCP 터널 CLI 배너, 세션 활동 로그 검색 입력(`search` 파라미터) 추가(v3 `CePamWorkspace.tsx`에도 `search` 입력 연결).
5. **JIT 승인 & Break-Glass 패리티**:
   - v3 승인/거절 액션에 `reviewComment` 입력 추가.
   - v4 승인 UI에 계정 선택 드롭다운, `ttlMinutes` 입력, **Break-Glass 체크박스·배지**, **Reject(거절) 버튼** 및 `reviewComment` 추가.
6. **Discovery & Templates UI 완비**:
   - Discovery: 커넥터별 전용 입력 폼(`network`: CIDRs/ports, `ldap`: url/bindDn/bindPassword/searchBase, `kubernetes`: apiServer/namespace/token, `aws`: region/roleArn, `gcp`: projectId/zone), 등록된 소스 목록·재스캔·삭제 버튼, 발견 자산 `Import` 및 `Ignore` (`status: "ignored"`) 버튼(v3/v4 공통).
   - Templates: `authType`/`defaultPort`/`defaultMaxSessionTtlMinutes` 입력, 수정(`PATCH`), 리소스/계정 생성 폼 상단의 **"Apply Template"** 드롭다운으로 템플릿 기본값 자동 채우기.
7. **Device Posture & 세분화 Access Control UI**:
   - Device Posture: `allowedOs` (다중 선택: `macos`/`linux`/`windows`), `minOsVersion`, `requireDiskEncryption`, `requireFirewall`, `requireMtlsCert`, `isActive` 토글, `PATCH` 수정 UI 추가. 세션 티켓 발급 시 더미 하드코딩 값을 제거하고 클라이언트 Posture 스냅샷 입력/감지 값을 전달한다.
   - Access Control: 폴더·리소스·계정 단위로 사용자/CE 그룹에 `read` / `access` / `manage` 권한을 부여·회수하는 UI(`access-control-ce` 연동)를 v3/v4 PAM Access Control 페이지에 구현한다.
8. **PAM `ko` i18n 전면 적용**:
   - `CePamWorkspace.tsx`, `CePamSidePageSections.tsx`, `CePamAsciicastPlayer.tsx`, `CePamDataExplorer.tsx`, `CePamRdpViewer.tsx`, `CePamWebTerminal.tsx`, `ce-pam-workspace.tsx`, `ce-pam-web-terminal.tsx` 및 신규 v3/v4 섹션의 모든 UI 문자열을 `ce.pam.*` `en`/`ko` 키로 전면 전환한다.

### 8.5 보완 검증 계획
- **단위 테스트**: `pam-ce-ad.test.ts` (AD Bind Heartbeat, `unicodePwd` UTF-16LE 인코딩·로테이션), `pam-ce-recording-settings.test.ts` (DB/S3 런타임 전환 및 KMS 암호화).
- **Playwright E2E (`e2e/tests/ce-pam.spec.ts` 확장)**:
  1. Active Directory 리소스·계정 생성(OpenLDAP 호환 컨테이너 검증) 및 로테이션 확인 + 스크린샷(`11-pam-active-directory.png`).
  2. 중첩 폴더 트리 생성·수정·삭제, 리소스/계정/템플릿 `PATCH` 수정, S3 녹화 설정 UI(RustFS 연결 테스트) 확인 + 스크린샷(`12-pam-folders-and-s3-settings.png`).
  3. v3 미연동 6페이지 및 v4 PAM 주요 페이지(`Sessions` WASM RDP/Asciicast, `Approvals` Break-Glass/Reject, `Discovery`, `Templates`) 렌더링 및 `ko` 로케일 확인 + 스크린샷(`13-pam-v4-parity-and-ko.png`).


### 8.6 교차 감사 추가 거버넌스·AD/Unix/DB 탐색·Gateway·운영 계약 (v2.1)
1. **PAM 다단계 승인 정책 및 다중 리뷰어 데이터 모델·API·UI (`README.md:96`)**:
   - **`ce_pam_approval_policies`**: `id` (uuid PK), `orgId` (uuid), `name` (text), `targetType` (`'account' | 'resource' | 'folder'`), `targetId` (uuid), `approverUserIds` (jsonb), `approverGroupIds` (jsonb), `approvalsRequired` (int >= 1), `allowSelfApproval` (boolean 기본 `false`), `maxTtlMinutes` (int), `isActive` (boolean), `timestamps`.
   - **`ce_pam_access_request_reviews`**: `id` (uuid PK), `accessRequestId` (uuid FK -> `ce_pam_access_requests.id` ON DELETE CASCADE), `reviewerUserId` (uuid), `decision` (`'approved' | 'rejected'`), `comment` (text nullable), `createdAt` (timestamptz), UNIQUE `(accessRequestId, reviewerUserId)`.
   - API: `GET/POST/PATCH/DELETE /api/v1|v4/ce/pam/approval-policies`, 기존 `POST .../access-requests/:id/approve|reject`를 다중 리뷰어 집계 방식으로 확장.
   - UI: v3/v4 `PamApprovalRequestsPage`에 승인 정책 관리 탭 및 다중 리뷰 진행 현황(`1/2 approved`) 표시.
2. **Active Directory 원격 브로커링 및 AD/DB/Unix 특권 계정 탐색 (`README.md:92,97`)**:
   - **Active Directory 세션 브로커링**: AD 도메인 계정으로 연결된 Windows 대상 호스트에 대한 **RDP(NLA/도메인 자격 증명 자동 주입)** 및 **WinRM / PowerShell Remoting (HTTPS/Kerberos 또는 NTLM)** 브로커링과 **AD 특권 그룹(`Domain Admins`, `Enterprise Admins`) 멤버 Discovery**를 지원한다.
   - **DB 내부 특권 계정 스캔 커넥터 (`provider: "database"`)**: PostgreSQL(`pg_roles`), MySQL/MariaDB(`mysql.user`), MSSQL(`sys.server_principals`), ClickHouse(`system.users`)에서 관리자/특권 DB 계정을 자동 탐색해 `ce_pam_discovered_assets`로 임포트한다.
   - **Unix/Linux SSH 서버 특권 계정 탐색 커넥터 (`provider: "unix_ssh"`)**: 대상 호스트에 SSH 접속해 `/etc/passwd`, `sudoers` / `wheel` / `sudo` 그룹 멤버, `authorized_keys` 소유 계정을 자동 탐색한다.
3. **Gateway 사설망 라우팅 연동 (`README.md:116` 연계)**:
   - `ce_pam_resources`에 옵셔널 `gatewayId` (uuid nullable) 컬럼을 추가하여 사설 네트워크 리소스 연결 시 등록된 Infisical Gateway 터널을 경유해 브로커링할 수 있는 확장 포인트를 제공한다.
4. **전 엔드포인트 RBAC · 에러 코드 · 감사 로그 · DB 제약 · v4 어댑터 · CLI**:
   - RBAC: 폴더/리소스/계정/템플릿/승인정책/Discovery/Posture/S3설정 변경은 `OrgPermissionAdminConsole` 또는 PAM `admin` 권한, 세션 실행·JIT 요청은 대상 계정 `access` 권한 보유자만 허용.
   - 표준 에러 코드: 미인증 `401`, 권한 부족/Posture 미충족/금지 명령 `403`, 미존재 `404`, 중복/이미 처리된 요청 `409`, 입력 오류/연결 실패 `400`.
   - 공통 감사 로그: `auditLogService`에 `CE_PAM_RESOURCE_*`, `CE_PAM_ACCOUNT_*`, `CE_PAM_ROTATE`, `CE_PAM_SESSION_START/END`, `CE_PAM_APPROVAL_*`, `CE_PAM_RECORDING_ACCESS` 기록.
   - DB 제약: 모든 `ce_pam_*` 테이블에 `(orgId, createdAt DESC)` 인덱스 및 `ON DELETE CASCADE`/`SET NULL` 명시.
   - `v4/data/pam/{contract,live,demo}.ts`: 폴더/리소스/계정/템플릿/승인정책/세션/녹화/S3설정/Discovery/Posture 전체 메서드 및 데모 픽스처 명시.
   - `tools/pam-ce-cli`: `active_directory` 계정 조회·로테이션 트리거 및 AD 계정 기반 `rdp` 로컬 터널 지원 명시.


### 8.7 백그라운드 스케줄러 및 비동기 큐 명세 (기존 3종 + 추가 4종)
- **기존 구현 완료 (3종)**: `ce-pam-rotation-sweep` (정기 비밀번호 로테이션), `ce-pam-heartbeat-sweep` (리소스 헬스체크), `ce-pam-discovery-sweep` (자동 탐색 스캔).
- **추가 필수 백그라운드 워커 (4종)**:
  1. **`ce-pam-session-ttl-enforcer`** (Cron: 매 1분 `* * * * *`, 분산 락 적용):
     - `maxSessionTtlMinutes` 또는 JIT `expiresAt`을 초과한 `active` 상태의 웹 SSH/RDP/TCP/Web Proxy 세션을 서버 측에서 강제 종료(열린 WebSocket/TCP 소켓 종료 + `status: 'terminated'` + 녹화 최종 플러시 + 감사 로그 기록)한다.
  2. **`ce-pam-approval-expiry-sweep`** (Cron: 매 5분 `*/5 * * * *`, 분산 락 적용):
     - 만료된 미승인 `ce_pam_access_requests`를 `expired`로 전이하고, 승인 후 유효 기간이 경과한 미사용 JIT 그랜트를 회수한다.
  3. **`ce-pam-recording-retention-sweep`** (Cron: 매일 02:30 UTC, 분산 락 적용):
     - `ce_pam_settings.recordingRetentionDays` (기본 90일, 범위 1-3650)를 초과한 세션 녹화본을 DB 및 외부 S3 버킷(`DeleteObject`)에서 안전 삭제하고 감사 로그를 기록한다.
  4. **`ce-pam-recording-async-uploader`** (BullMQ 비동기 큐, 지수 백오프 재시도 최대 3회):
     - 대용량 SSH/RDP 세션 녹화본의 KMS 암호화 및 S3 업로드를 세션 종료 응답과 분리해 비동기 처리한다. 3회 모두 실패 시 DB(`storageBackend: 'db'`)로 안전 폴백 저장하고 재시도 가능 상태로 경고 로그를 남긴다.


### 8.8 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **리소스(`PATCH`) · 계정(`PATCH`) 수정 직후**:
  - `rotationEnabled: true`로 전환하거나 `rotationIntervalDays`를 변경하면 `nextRotationAt`을 `lastRotatedAt(또는 now) + rotationIntervalDays`로 **즉시 재계산**하여 저장한다(`rotationEnabled: false` 시 `nextRotationAt = null`).
  - `policyConfig`(`blockedSqlPatterns`, `blockDropDatabase`, `allowNativeTcp`) 변경은 **이미 열려 있는 활성 세션의 다음 쿼리/명령부터 0초 지연으로 즉시 적용**된다(매 실행마다 최신 정책 조회).
  - 계정 `credentials`(비밀번호/SSH 키/토큰)가 미전송된 `PATCH`는 기존 KMS 암호화 값을 보존한다.
- **계정·리소스 삭제(`DELETE`) 직후**:
  - 해당 계정/리소스에 연결된 모든 `active` 세션을 **즉시 강제 종료**(열린 WebSocket/TCP 소켓 종료 + 녹화 최종 플러시)하고, `pending` 상태 JIT 승인 요청을 취소 정리하며, 연결된 알림(Alert)을 함께 정리(Reap)한다.
- **Device Posture 정책(`PUT`/`PATCH`) 저장 직후**:
  - 다음 세션 티켓 발급 및 신규 브로커 연결부터 새 Posture 규칙을 즉시 평가한다(기존 활성 세션은 유지하되 재연결 시 재검증).
- **S3 녹화 스토리지(`PUT /settings/recording-storage`) 저장 직후**:
  - `db` ↔ `s3` 전환 시 각 녹화 행(`ce_pam_session_recordings.storageBackend`)에 저장된 백엔드 정보를 유지하므로 **과거 녹화본은 기존 위치(DB 또는 S3)에서 그대로 복호화 재생**되며, 저장 시점 이후 종료되는 신규 세션부터 새 스토리지 백엔드가 즉시 적용된다.
  - S3 자격 증명(`accessKeyId`/`secretAccessKey`) 미전송 `PUT` 시 기존 KMS 암호화 자격 증명을 보존한다.
