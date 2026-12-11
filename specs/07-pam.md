# 07. PAM — Privileged Access Manager (CE Clean-Room 명세서)

- **버전**: v3.0 (v2.1 기능 범위 + [09 문서](./09-upstream-reuse-redesign.md) R1~R7·R10 공용 모듈 재설계 + §7.4 공식 `cli` 대조 + §7.8 사설망 게이트웨이 방안 (a))
- **작성일**: 2026-12-08 (v3.0 개정: 2026-12-11)
- **상태**: 재설계 **구현 미착수**. 본문 중 "완료"는 **이전 구현(v2.1)** 을 가리킨다: 백엔드/CLI 단위 테스트 16건 + 11종 실전 컨테이너[PostgreSQL·MariaDB·Redis·MongoDB·MSSQL·ClickHouse·CUBRID 11.3·OpenSSH·XRDP·OpenLDAP·RustFS] 검증 + Playwright E2E 4개 스위트 + 스크린샷 10장. v3.0이 요구하는 변경(§11 체크리스트)은 아직 코드에 반영되지 않았다.
- **범위**: Infisical CE(Community Edition) 환경에서 데이터베이스(PostgreSQL, MySQL/MariaDB, Redis, MongoDB, MSSQL, ClickHouse, CUBRID), Kubernetes API, SSH, 내부 웹 콘솔, RDP 등 특권 인프라에 대해 **자격 증명 무노출(Zero-Standing-Privilege) 세션 브로커링, JIT 승인, 자격 증명 볼팅·로테이션, 세션 녹화·재생, 자동 탐색 및 디바이스 보안 상태 검증**을 제공하는 Full-Feature PAM 모듈(Phase 1-4 단계화).
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, PostgreSQL Wire Protocol, SSHv2, HTTP Reverse Proxy, RDP(WebAssembly 디코더), asciicast v2 표준, 공식 매뉴얼, `ee/` 밖의 공용 모듈(감사 로그 Recorder, 아웃박스, Cron Manager, `services/alert`, `services/approval-policy`, `services/object-storage`, `access-control-ce`)과 MIT 라이선스의 공식 `Infisical/cli` 위에 설계한다. 구현 시 신규 CE 테이블과 코드는 `ce_pam_*` / `pam-ce-*` 접두를 유지하되 횡단 관심사(감사, 비동기, 스케줄, 승인, 스토리지, 알림, 권한)는 기능별로 새로 만들지 않는다.

---

## 1. 목적 및 아키텍처 개요

1. 운영자·개발자가 프로덕션 DB나 서버의 실제 비밀번호/SSH 개인키를 직접 조회하거나 로컬에 저장하지 않고, Infisical CE PAM 프록시를 경유해 **시간·정책이 통제된 임시 세션**으로만 접속하게 한다.
2. 모든 특권 접속의 요청·승인·쿼리·명령어·화면을 감사 로그 및 녹화본으로 남겨 규제 준수와 사고 추적을 보장한다. 감사 로그는 "무슨 일이 있었나", 녹화는 "세션에서 무엇을 했나"로 역할을 나눈다.
3. 조직당 1개의 암묵적 PAM 프로젝트 스코프(`/organizations/$orgId/pam/...`)로 운영하며, 모든 v1 대시보드 API와 v4 공개/CLI API, v3/v4 UI(한국어 `ko` i18n 포함) 패리티를 유지한다.
4. **연결 경로는 두 가지**이며 리소스의 `gatewayId` 유무로 갈린다.
   - **직접 브로커링(기본)**: `gatewayId`가 없는 리소스. 백엔드(`pam-ce-broker.ts`)가 KMS 복호화한 자격 증명으로 대상에 직접 연결하고 와이어 프로토콜 수준 정책을 집행한다. 백엔드가 닿을 수 있는 네트워크의 대상 전용이다.
   - **게이트웨이 경로**: `gatewayId`가 지정된 사설망 리소스(OQ-020, 방안 a). 데이터 플레인은 공식 MIT `Infisical/cli` 게이트웨이 바이너리이고 백엔드는 공식 플랫폼 API 계약만 구현한다(§9). 이 경로의 리소스는 백엔드가 대상에 직접 연결하지 않으므로, 아래 Phase별 요구사항 중 "백엔드가 대상에 직접 접속"하는 기능(웹 SQL 콘솔, Data Explorer, 웹 SSH/RDP 터미널, 서버 측 Heartbeat·로테이션·Discovery)의 게이트웨이 대상 적용 여부는 §9.7에 미결로 둔다.
5. 감사·비동기·스케줄·승인·스토리지·알림·권한은 공용 모듈 위에 얹는다(§8.2, §8.6, §8.7 및 [09](./09-upstream-reuse-redesign.md) R1~R7).

---

## 2. Phase별 Full-Feature 요구사항

### Phase 1 — 특권 리소스·계정 볼팅, 헬스체크 및 로테이션 (Core Vaulting)
1. **폴더 및 리소스 계층 관리**:
   - 폴더(`ce_pam_folders`): 조직 내 트리 구조(`parentId`), 이름·설명 CRUD.
   - 리소스(`ce_pam_resources`): 타입(`postgres` | `mysql` | `redis` | `mongodb` | `mssql` | `clickhouse` | `cubrid` | `kubernetes` | `ssh` | `web` | `rdp` | `active_directory`), 접속 호스트·포트, 데이터베이스명/네임스페이스/기본 URL 등 타입별 연결 메타데이터, 선택적 `gatewayId`(사설망 게이트웨이 경로, §9) 저장.
   - **대상별 TLS 설정**: `sslEnabled`, `sslRejectUnauthorized`(기본 검증 켜짐), `sslCertificate`(대상별 CA PEM). 기존 `caCert`/`tlsRejectUnauthorized`를 이 세 필드로 대체한다. 게이트웨이 자격 증명 응답의 공통 필드와 같은 이름이다(§9.4).
2. **특권 계정 볼팅 (`ce_pam_accounts`)**:
   - 리소스당 다수의 특권 계정 저장(사용자명, 인증 방식 `password` | `ssh_key` | `token`, 자격 증명 본문).
   - 모든 비밀번호·개인키·토큰은 조직 KMS 키(`KmsDataKey.Organization`)로 AES-256-GCM 암호화 저장하며, 일반 조회 API에는 평문을 절대 반환하지 않고 `hasCredentials: true`만 반환.
   - 계정은 **정책 규칙(`policyRules`)** 을 가진다(§8.9).
3. **계정 템플릿 (`ce_pam_account_templates`)**:
   - 반복되는 리소스·계정 생성 규칙(기본 포트, 기본 세션 TTL, 로테이션 정책)과 함께 **정책(사유 필수, MFA, 세션 최대 시간)과 녹화 저장소 선택**을 템플릿이 결정한다. 조직 단일 설정 `ce_pam_settings`는 템플릿 단위 저장소 선택의 **기본값**이다(§8.2).
4. **헬스체크 (Heartbeat) 및 자격 증명 로테이션 (`ce_pam_rotations`)**:
   - 수동/주기적(Cron) 연결 점검으로 리소스·계정 유효성(`healthy` | `unhealthy` + 오류 메시지 + `lastCheckedAt`) 기록. 실패는 `pam.resource-health` Alert Provider(Event 트리거)로 알린다(§8.7).
   - 수동/스케줄 자격 증명 로테이션: 신규 고엔트로피 비밀번호/키 생성 → 대상 서버(Postgres `ALTER ROLE`, MySQL `ALTER USER`, SSH `authorized_keys`/API)에 반영 → 성공 시에만 KMS 암호화 DB 갱신(실패 시 기존 자격 증명 유지 및 감사 로그 기록).
5. **역할·정책 기반 접근 제어** (매뉴얼 정렬, 09 R7·R10):
   - **폴더/계정 역할**: `admin`, `operator`, `connector`, `auditor`. 제품 수준 역할은 `Product Admin`. 프로젝트 역할은 `admin` 또는 member뿐이다. `Product Admin`은 역할이 없는 폴더/계정에 **아무 권한도 갖지 않는다**(거부가 아니라 권한 없음). 임의 슬러그는 `PamRoleInvalid`로 거부한다.
   - 권한 판정은 `permission.assert(...)`로 던져 permission-denied 감사 이벤트가 자동 기록되게 한다(`ForbiddenRequestError` 직접 사용 금지). 권한 변경은 다음 요청부터 0초 지연으로 반영되며(지문 기반 캐시), 별도의 캐시 무효화 호출 코드를 두지 않는다. 쓰기는 `membershipService`/`roleService`/`privilegeService`를 거친다.
   - 기존 `read`/`access`/`manage` 3단계 권한과 4개 역할의 대응은 §12 미결 항목.

### Phase 2 — JIT 임시 접근 승인 및 DB/SSH 세션 브로커링
1. **JIT 접근 요청 및 승인** (공용 `approval-policy` 모듈, 09 R5):
   - **구현 상태(2026-12-11)**: 백엔드·v3·v4 화면 전환 완료(09 §7.10). 자동 승인, Slack DM, 승인자 선택 UI, 브레이크 글래스 UI는 미구현.
   - PAM 접근 승인은 **`TApprovalResource` 유형 `ce-pam-access`** 로 `approvalResources` 맵에 등록한다. `ce_pam_access_requests`, `ce_pam_access_grants`, `ce_pam_approval_policies`, `ce_pam_access_request_reviews`는 모두 삭제하고(데이터 이관 없음, OQ-010) PAM 요청·그랜트는 공용 정책·요청·단계·그랜트 테이블에 두며 `/v1/approval-policies/<type>/...` 제네릭 엔드포인트를 쓴다. 제품 서비스는 리소스 해석, 알림, 읽기 모델 등 **제품 어휘**만 담당하고 "허용 여부" 규칙은 리소스 구현에 둔다.
   - 사용자는 대상 계정, 사유(`justification`), 요청 기간(`temporaryRange` 문자열, 예: `"1h"`; 정책 상한 `maxTimePeriod`)을 지정해 접근을 요청한다. 다중 리뷰어(단계별 `requiredApprovals`), 자가 승인 금지(`allowedSelfApprovals` 기본 거부), 요청 만료(`requestExpirationTime`)는 공용 정책 필드를 쓴다.
   - **브레이크 글래스, 자동 승인(`device-posture` 조건 포함), 승인자 Slack DM은 공용 모듈 기능을 그대로 쓰고 CE에서 재구현하지 않는다.** 자동 승인 규칙은 `*_AUTO_APPROVAL_AVAILABILITY` 상수에 명시한 것만 노출한다.
   - 승인 시 시간 제한 그랜트가 발급되고 만료는 읽기 시점의 `expiresAt <= now()` 판정이 보장한다. 취소/만료 확정은 공용 서비스 메서드(`cancelRequest`, `reapScope`, `reapSubject`, `expireOverdueRequests`)만 쓰고 `approval_requests`를 직접 UPDATE하지 않는다. `postApprovalRoutine`은 절대 던지지 않으며 실패는 감사 로그와 `notifyApprovedActionFailed`로 처리한다.
   - **접근 단계 계약**(§8.9)에 따라 승인이 필요한 계정은 승인 전 접근 시도에 `PAM_APPROVAL_REQUIRED`를 반환한다.
2. **PostgreSQL / MySQL / SSH 세션 브로커 프록시 (웹 우선 → 네이티브 TCP 필수 지원)** — 직접 브로커링 경로:
   - 단기 일회용 세션 티켓(`ce_pam_session_tickets`, TTL 60초) 발급 → 프록시 접속 시 티켓 검증.
   - 프록시가 백엔드에서 KMS 복호화한 실제 자격 증명으로 대상 DB/SSH 서버에 대신 인증(클라이언트에는 실제 비밀번호 미노출). 대상 연결은 리소스의 TLS 필드(`sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`)를 따른다.
   - **백그라운드 작업**: §8.7. 스케줄러는 Cron Manager 규칙을 따르며 "분산 락" 문구는 쓰지 않는다.
   - **Data Explorer (`GET /api/v1/ce/pam/sessions/:id/schema`)**: 연결된 DB 세션에서 스키마·테이블·컬럼 메타데이터를 자동 조회하여 좌측 트리 탐색기 클릭으로 즉시 쿼리 및 표(Table) 그리드 결과를 표시한다.
   - **Asciicast v2 타임라인 플레이어 (`CePamAsciicastPlayer`)**: `@xterm/xterm` 위에 Play/Pause/Restart/배속(1x, 2x, 4x)/타임라인 스크러빙/명령어 검색을 지원하는 인터랙티브 녹화 재생기. 녹화는 청크 단위 암호문이므로 재생 경로는 §8.10을 따른다.
   - **WASM RDP 디코더 (`ironrdp-decoder`)**: `frontend/src/lib/ironrdp-decoder` WASM 바인딩을 로드해 `CePamRdpViewer`의 X.224 핸드셰이크·캔버스 프레임 파이프라인·키보드/마우스 입력 전달을 연동한다.
   - **클라우드/디렉터리 Discovery 커넥터 (`pam-ce-discovery.ts`)**: `network` TCP 스캔 외에 `ldap` (`ldapts`), `kubernetes` (`/api/v1/services`), `aws` (RDS/EC2), `gcp` (Cloud SQL/Compute) 커넥터와 §8.6의 `database`, `unix_ssh` 커넥터.
   - **사이드바 개별 페이지 연동**: `PamAccountsPage`(폴더 트리 포함), `PamTemplatesPage`, `PamDiscoveryPage`, `PamAuditLogsPage`(세션 감사 로그·CSV/JSON 다운로드), `PamAccessControlPage`(Device Posture 정책 및 역할 할당)에 각각 전용 CE PAM 컴포넌트를 마운트한다.
   - **Step 2A (웹 우선 — 실제 인터랙티브 터미널 & 콘솔 UI)**:
     - 브라우저 내 WebSocket 기반 SQL 쿼리 콘솔 및 **`@xterm/xterm` + `@xterm/addon-fit` 웹 SSH 터미널**을 추가 포트 개방 없이 단일 컨테이너에서 제공(`WS /api/v1/ce/pam/ws/ssh/:sessionId?ticket=...`, 키 입력 전달, PTY 리사이즈, 세션 종료 시 Asciicast v2 녹화 저장).
     - `web` 타입 리소스용 역방향 프록시 세션 URL 열기 및 `rdp` 타입 리소스용 WebSocket 게이트웨이 콘솔 연결 UI.
   - **Step 2B (네이티브 TCP 프록시 + DB·RDP·SSH 통합 CLI 래퍼 `tools/pam-ce-cli`)**:
     - 백엔드는 단일 HTTPS/WSS 포트로 로컬 네이티브 클라이언트를 중계하는 범용 바이너리 터널(`WS /api/v1/ce/pam/ws/tcp/:sessionId?ticket=...`, `WS /api/v1/ce/pam/ws/rdp/:sessionId?ticket=...`)을 제공한다.
     - **`tools/pam-ce-cli`** (Node/TypeScript) 하위 명령:
       - `list`: 조직 내 PAM 리소스 및 계정 목록 조회 (`/api/v4/ce/pam/...`)
       - `request --account-id <id> --reason <text> [--ttl <min>] [--break-glass]`: JIT 임시 접근 요청 생성(공용 승인 모듈 경유)
       - `sql --account-id <id> --query <sql>`: 티켓 발급 → 브로커 경유 비대화형 SQL 실행 → 결과 JSON/테이블 출력
       - `connect --account-id <id> [--command <cmd>] [--local-port <port>] [--exec]`: 로컬 단말 Device Posture 수집 → 접근 단계 계약(`accessStatus`) 확인 → 세션 티켓 발급 → 프로토콜별 통합 래퍼:
         - **SSH**: WebSocket PTY 터미널 브릿지(대화형 TTY 또는 `--command` 단발 실행).
         - **PostgreSQL / MySQL / MariaDB / MSSQL / ClickHouse / CUBRID / Redis / MongoDB**: 로컬 TCP 리스너(`127.0.0.1:<localPort>`)를 열고 `WS .../ws/tcp/:sessionId`로 바이너리 스트림을 양방향 중계하여 로컬 네이티브 클라이언트가 직접 접속(`--exec` 지정 시 자동 실행). 웹 콘솔/CLI `sql` 엔드포인트는 프로토콜별 네이티브 쿼리/명령 실행(PostgreSQL `pg`, MySQL `mysql2`, Redis `ioredis`, MongoDB `mongodb`, MSSQL `tedious`/TDS, ClickHouse HTTP API, CUBRID Broker/HTTP, Kubernetes API)을 제공하고 **계정 `policyRules`의 `command-blocking`/`output-masking`/`session-log-masking`을 브로커가 집행**한다(§8.9).
         - **Kubernetes**: `Bearer` 토큰/클라이언트 인증서를 서버 측에서 자동 주입하는 API 역방향 프록시(`/api/v1/ce/pam/web-proxy/:sessionId/*`) + 웹 콘솔 리소스 조회 + CLI 로컬 프록시 터널.
         - **RDP**: 로컬 TCP 리스너를 열고 `WS .../ws/rdp/:sessionId`로 바이너리 스트림을 중계하여 로컬 네이티브 RDP 클라이언트(`xfreerdp`/`mstsc`/`open rdp://`)가 접속(`--exec` 시 자동 실행).
     - **오류 출력 규약**: CLI 래퍼의 오류는 공식 `CLI.md` 규약 `{"error":{"code","message","next"}}` 형태(JSON)로 출력한다. `code`는 `PAM_APPROVAL_REQUIRED` 같은 서버 오류명을 그대로 쓰고 `next`에는 다음 행동(예: 승인 요청 명령)을 안내한다.
   - **PostgreSQL / MySQL**: Wire Protocol 파싱을 통해 실행되는 SQL 쿼리문 추출 및 `command-blocking` 규칙(정규식) 적용.
   - **SSH**: `ssh2` 기반 서버-클라이언트 브릿지, PTY 크기 조절 및 실시간 명령어 스트림 캡처. `output-masking`이 켜진 계정은 포트 포워딩과 파일 전송을 차단한다.
3. **활성 세션 관리 (`ce_pam_sessions`)**:
   - 진행 중인 세션 목록 실시간 조회(`actor`, `account`, `startedAt`, `expiresAt`, `status`).
   - 만료 시각 도달, idle 초과, 또는 관리자의 **Force Terminate(강제 종료)** 시 **소켓 단위로** 프록시 연결을 차단한다. 종료는 DB 상태 전이(크론/요청)와 파드별 로컬 스위퍼(자기 소켓 레지스트리 대조)의 두 단계로 전파한다(§8.7, §8.10).

### Phase 3 — 웹 콘솔·RDP 브로커링 및 세션 녹화·재생
1. **내부 웹 콘솔 역방향 프록시 (Web Access)**:
   - 내부 관리 콘솔(예: Grafana, K8s Dashboard, Admin UI)을 Infisical PAM 세션 URL로 프록시하고, 로그인 헤더/쿠키/Basic/Bearer 인증을 서버 측에서 자동 주입.
2. **브라우저 기반 RDP 게이트웨이**:
   - 저장소 내 기존 `wasm/ironrdp-decoder`를 활용한 브라우저 내 RDP 뷰어/입력 전달, 서버 측 RDP 자격 증명 자동 주입.
3. **세션 녹화 및 재생 (`ce_pam_session_recordings`, `ce_pam_session_activities`)**:
   - **저장소 종류**: 공유 `object-storage` 모듈의 종류 이름을 그대로 쓴다. `db`(DB 저장소, CE 기본값), `default`(인스턴스 버킷, `OBJECT_STORAGE_S3_*`), `external`(고객 AWS, App Connection), `s3-compatible`(MinIO, GCS 상호운용 HMAC), `azure-blob`(OQ-015, 09 R6-확장). UI, API, 문서에서 이 이름을 일관되게 쓴다. 상세는 §8.2.
   - **DB 저장소(`db`)**: KMS 암호화 `encryptedBlob`(`bytea`, 세션당 최대 10MB)로 외부 의존성 없이 운용. **Windows/Windows AD(RDP) 계정은 외부 스토리지 필수**이며, 템플릿이 외부 스토리지를 쓰기 전에는 계정은 만들 수 있으나 세션 시작은 불가하고 DB 한도 초과 시 외부 스토리지를 요구하는 400으로 안내한다.
   - 각 녹화 행이 자신의 저장소 종류를 기억하므로 저장소 전환 후에도 과거 녹화본은 기존 위치에서 재생된다.
   - **SQL 세션**: 쿼리 타임스탬프·실행 시간·영향 행 수·전문 검색 가능 로그. `session-log-masking` 규칙이 로그 기록 전에 적용된다.
   - **SSH 세션**: 표준 `asciicast v2` 포맷, 브라우저 타임라인 재생기(재생/일시정지/배속/검색).
   - **RDP / Web 세션**: 프레임/이벤트 스냅샷 기록 및 감사 타임라인 재생.
   - 녹화는 **청크 단위 AES-256-GCM + AAD 바인딩 + 오프셋 재개** 규약을 따른다(§8.10).

### Phase 4 — 자동 탐색, 디바이스 보안 검증(Posture) 및 거버넌스
1. **리소스·계정 자동 탐색 (`ce_pam_discovery_sources`, `ce_pam_discovery_runs`)**:
   - AWS(RDS/EC2), GCP(Cloud SQL/GCE), Kubernetes, Active Directory/LDAP, DB 내부 특권 계정, Unix/Linux SSH 특권 계정 대상 주기적 스캔으로 미관리 특권 리소스·계정 후보를 발견하고 원클릭 온보딩(Import) 제공.
2. **디바이스 보안 상태 검증 (`ce_pam_device_posture_policies`)**:
   - CLI/에이전트가 제출하는 클라이언트 보안 상태(OS 최소 버전, 디스크 암호화, 방화벽 활성, mTLS 디바이스 인증서 유효성)를 평가하여 정책 미충족 단말의 특권 세션 발급 차단. 접근 단계 계약의 **디바이스 검증 단계**로 노출한다(§8.9). 공용 승인 모듈의 자동 승인 `device-posture` 조건과의 관계는 §12 미결 항목.
3. **감사 리포트 및 알림 연동**:
   - 기간별 특권 접근·승인·브레이크 글래스·세션 활동 리포트(CSV/JSON) 내보내기.
   - 알림은 공용 `services/alert`의 Provider로 등록한다. 헬스체크 실패는 `pam.resource-health`(§8.7). 브레이크 글래스 알림은 공용 승인 모듈 기능을 그대로 쓴다.

---

## 3. 데이터 모델 (Phase별 마이그레이션 계획)

- **Phase 1 (`20261209010000_ce-pam-core.ts`, 구현됨)**:
  - `ce_pam_folders` (`id`, `orgId`, `parentId`, `name`, `description`, `timestamps`)
  - `ce_pam_resources` (`id`, `orgId`, `folderId`, `name`, `resourceType`, `host`, `port`, `connectionConfig` jsonb, `healthStatus`, `lastCheckedAt`, `timestamps`) — v3.0 변경: `gatewayId`(uuid nullable) 추가, TLS 컬럼을 `sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`로 대체(기존 `caCert`, `tlsRejectUnauthorized` 이행 매핑은 마이그레이션에서 처리)
  - `ce_pam_accounts` (`id`, `orgId`, `resourceId`, `name`, `username`, `authType`, `encryptedCredentials` bytea, `rotationEnabled`, `rotationIntervalDays`, `lastRotatedAt`, `nextRotationAt`, `timestamps`) — v3.0 변경: `policyConfig`를 `policyRules`(§8.9)로 대체
  - `ce_pam_account_templates` (`id`, `orgId`, `name`, `resourceType`, `defaults` jsonb, `timestamps`) — v3.0: 정책·녹화 저장소 선택 포함
- **Phase 2 (`20261209020000_ce-pam-sessions.ts`, 구현됨)**:
  - `ce_pam_sessions` (`id`, `orgId`, `accountId`, `userId`, `accessRequestId`, `protocol`, `status`, `clientIp`, `startedAt`, `endedAt`, `expiresAt`, `terminatedByUserId`) — v3.0: 소켓 단위 TTL·idle 종료를 위한 마지막 활동 시각 필드 추가(구현 시 컬럼명 확정)
  - `ce_pam_access_requests`, `ce_pam_access_grants`, `ce_pam_access_request_reviews`, `ce_pam_approval_policies` — **삭제**(마이그레이션 없이 삭제, 로컬/데모 데이터만 존재, OQ-010). PAM 요청·그랜트는 공용 승인 모듈 테이블에 저장하고 `ce_pam_sessions.accessRequestId`는 공용 요청 ID를 가리킨다.
- **Phase 3 (`20261209030000_ce-pam-recordings.ts`, 구현됨)**:
  - `ce_pam_session_activities` (`id`, `sessionId`, `orgId`, `eventType`, `payload` text, `occurredAt`) — 이벤트에 `elapsedTime`, `Blocked` 플래그
  - `ce_pam_session_recordings` (`id`, `sessionId`, `orgId`, `format`, `storageBackend`(§8.2의 저장소 종류), `encryptedBlob` bytea nullable, `storageUri` nullable, `sizeBytes`, `durationMs`, `createdAt`) — 청크 메타(`chunkIndex`, `ciphertextSha256`, 크기, 객체 키) 저장 구조는 구현 시 정한다.
- **Phase 4 (`20261209040000_ce-pam-governance.ts`, 구현됨)**:
  - `ce_pam_discovery_sources`, `ce_pam_discovered_assets`, `ce_pam_device_posture_policies`
- **보강 마이그레이션 (`20261210080000_ce-pam-enhancements.ts`, 구현됨)**: `ce_pam_settings`, `ce_pam_approval_policies`, `ce_pam_access_request_reviews` 및 컬럼 보강. v3.0에서 `ce_pam_settings`의 S3 자격 증명 컬럼(`s3Endpoint`, `s3ForcePathStyle`, `encryptedS3Credentials` 등)을 제거하고 App Connection 참조(`connectionId`)로 대체하며, 이 테이블은 **기본값**(저장소 종류, 연결, DB 저장 녹화 보존일)만 담는다.
- **게이트웨이 (신규)**: 게이트웨이·릴레이 등록 정보와 PKI 상태를 저장할 테이블 스키마는 스파이크(OQ-023) 후 확정한다(§9).
- 모든 `ce_pam_*` 테이블에 `(orgId, createdAt DESC)` 인덱스와 `ON DELETE CASCADE`/`SET NULL`을 명시한다. 제거·컬럼 변경 마이그레이션은 모두 `down`을 갖고 자체 호스팅 운영자 영향이 있으므로 `upgrade-impact` 조각(`database`)을 함께 추가한다.

---

## 4. API 명세 (v1 대시보드 & v4 공개/CLI API 미러링)

- **리소스·폴더·계정 (Phase 1)**:
  - `GET/POST /api/v1/ce/pam/folders`, `PATCH/DELETE /api/v1/ce/pam/folders/:id`
  - `GET/POST /api/v1/ce/pam/resources`, `GET/PATCH/DELETE /api/v1/ce/pam/resources/:id`, `POST /resources/:id/heartbeat`
  - `GET/POST /api/v1/ce/pam/accounts`, `GET/PATCH/DELETE /api/v1/ce/pam/accounts/:id`, `POST /accounts/:id/rotate`
  - `GET/POST/PATCH/DELETE /api/v1/ce/pam/templates`
  - 폴더/계정 멤버십·역할 할당 엔드포인트는 `membershipService`/`roleService` 위에 얇게 둔다(경로는 구현 시 확정).
- **승인 및 세션 (Phase 2)**:
  - 승인 정책·요청·승인·거절·그랜트 철회는 공용 `/api/v1/approval-policies/<type>/...`(유형 `ce-pam-access`)를 쓴다. 기존 `/api/v1|v4/ce/pam/access-requests`, `.../approve|reject`, `/approval-policies` 엔드포인트는 **삭제**한다(별칭 없음). 공식 경로 `/api/v1/approval-policies/pam-access`는 OQ-021 보류에 따라 지금 구현하지 않으며 유형 이름은 내부 `ce-pam-access`로 유지한다. 정책 필드는 09 §7.6의 공식 이름(`environments[]`, `bypassers`, `maxTimePeriod`, `requestExpirationTime`, `requireJustification`, `allowedSelfApprovals`, 요청 `temporaryRange`)을 쓴다.
  - `POST /api/v1/ce/pam/accounts/:id/session-ticket` — 단기 브로커 접속 티켓 발급. 승인 필요 계정에 그랜트가 없으면 `PAM_APPROVAL_REQUIRED`. 응답에 `accessStatus: none|pending|granted`, `grantExpiresAt`(§8.9).
  - `GET /api/v1/ce/pam/sessions`, `GET /sessions/:id`, `POST /sessions/:id/terminate`
- **녹화·웹/RDP 접속 (Phase 3)**:
  - `GET /api/v1/ce/pam/sessions/:id/activities`, `GET /sessions/:id/recording`(외부 저장소 녹화는 5분 만료 서명 링크, §8.2)
  - `ALL /api/v1/ce/pam/web-proxy/:sessionId/*`
  - `WS /api/v1/ce/pam/ws/ssh/:sessionId`, `WS /api/v1/ce/pam/ws/rdp/:sessionId`, `WS /api/v1/ce/pam/ws/tcp/:sessionId`
- **탐색·Posture·리포트 (Phase 4)**:
  - `GET/POST/DELETE /api/v1/ce/pam/discovery/sources`, `POST /discovery/sources/:id/scan`, `POST /discovery/assets/:id/import`
  - `GET/POST/PATCH/DELETE /api/v1/ce/pam/device-posture/policies`
  - `GET /api/v1/ce/pam/reports/sessions` (JSON/CSV)
- **설정**: `GET/PUT /api/v1|v4/ce/pam/settings/recording-storage`(기본값, 연결 ID 참조, §8.2), `POST .../recording-storage/test`.
- **게이트웨이 경로(공식 경로 그대로, `/ce/` 접두 없음)**: `/v1/pam/*`, `/v2|v3/gateways/*`, `/v2/relays/*`. 목록과 계약은 §9.2.
- 관리·조회·티켓 엔드포인트는 모두 `/api/v4/ce/pam/...`에도 동일 미러링(JWT, Identity Access Token, OAuth 지원).
- 표준 에러: 미인증 `401`, 권한 부족/Posture 미충족/금지 명령 `403`, 미존재 `404`, 중복/이미 처리된 요청 `409`, 입력 오류/연결 실패 `400`. 사용자 이해 가능한 메시지를 쓰고 불필요한 500을 만들지 않는다(`backend/CODE_QUALITY.md`).

---

## 5. 백엔드 모듈 구조

- `backend/src/services/pam-ce/`
  - `pam-ce-types.ts`, `pam-ce-fns.ts` (정책 규칙 평가, SQL 명령 분류, 로테이션 비밀번호 생성, Asciicast v2 생성, Posture 평가 순수 함수)
  - `pam-ce-dal.ts` (`ce_pam_*` 테이블 CRUD)
  - `pam-ce-recording-storage.ts` (`TPamRecordingStorage` 어댑터. **v3.0**: `db` 저장소는 유지하고 외부 저장은 `services/object-storage` 네임스페이스 `sessions/{sessionId}/recording/{file}` 호출로 교체. 객체 스토리지 확장 완료 전까지 현 S3 클라이언트 유지)
  - `pam-ce-broker.ts` (직접 브로커링: Postgres/MySQL/SSH/Web/RDP Heartbeat, 로테이션, Web SQL·WebSocket SSH/RDP·Web Reverse Proxy, Native TCP 프록시 리스너 및 소켓 레지스트리, 정책 규칙 집행)
  - `pam-ce-ad-fns.ts`, `pam-ce-discovery.ts`, `pam-ce-scheduler.ts`
  - `pam-ce-service.ts` (오케스트레이션: 볼팅·세션·녹화·Discovery·Posture·리포트. 승인은 공용 모듈 호출)
  - **신규(예정)**: 승인 리소스 `ce-pam-access`(`TApprovalResource`), 게이트웨이 계약 서비스(`/v1/pam/*`, `/v2|v3/gateways/*`, `/v2/relays/*`), 게이트웨이/릴레이 PKI(SSH 인증서 인코더 포함), `pam.resource-health` Alert Provider, 녹화 업로드 아웃박스 소비자. 파일 배치는 구현 시 정한다.
- `backend/src/server/routes/ce/pam-ce-router.ts` (v1 & v4 미러링 및 WebSocket 라우트. **v3.0**: 감사는 Recorder 호출로 이전)
- `tools/pam-ce-cli/` (PAM 네이티브 CLI 래퍼: `pam-ce-cli.mjs` + `pam-ce-cli.test.mjs`)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/pamCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/pam/` (`contract.ts`, `live.ts`, `demo.ts`). 훅/API 타입을 바꾸면 이 어댑터 3파일도 함께 바꾼다(루트 `AGENTS.md`의 v3/v4 병행 규칙).
- 페이지 구성 (`/organizations/$orgId/pam/...` 및 v4 대응 경로):
  - **Resources & Accounts**: 폴더 트리, 리소스 카드/테이블, 헬스 배지, 계정 추가·로테이션·즉시 접속 버튼. 리소스 폼에 게이트웨이 선택(§9), 대상별 TLS 필드, 계정 폼에 정책 규칙 편집기 추가.
  - **Access Requests**: JIT 요청 생성 모달, 승인 대기열. **공용 승인 모듈의 정책·요청 화면 규약**을 따른다(정책 관리, 다중 단계 진행 현황, 브레이크 글래스 배지는 공용 모듈 제공 기능을 UI에서 호출).
  - **Sessions & Recordings**: 실시간 활성 세션(강제 종료), SQL 쿼리 콘솔, 웹 SSH 터미널 패널, Web Proxy 열기 및 RDP WebSocket 연결 패널, 종료 세션 활동 검색 및 asciicast 복호화 재생기.
  - **Discovery & Device Posture**: 탐색 소스 관리, 발견된 자산 원클릭 임포트, 단말 보안 정책 편집기.
  - **Audit Logs / Settings**: 감사 로그(Recorder 이벤트), 녹화 저장소 기본값(저장소 종류 선택, 연결 선택, CORS 안내 복사, 저장 시 검증 결과).
- 모든 UI 문자열은 `ce.pam.*` 키로 `en` 및 `ko` 번역 리소스 동시 반영. 신규 문자열(정책 규칙, 접근 단계, 게이트웨이, 저장소 종류 이름, `PAM_APPROVAL_REQUIRED` 안내)도 동일.

---

## 7. 테스트 및 검증 계획

- **단위 테스트 (Vitest)**: `pam-ce-fns.test.ts`, `pam-ce-service.test.ts`, `pam-ce-recording-storage.test.ts`, `pam-ce-scheduler.test.ts`, `pam-ce-ad-fns.test.ts`, `pam-ce-router.test.ts`. v3.0 추가: 정책 규칙 집행(`command-blocking` 차단과 `[BLOCKED]` 기록, `output-masking`, `session-log-masking`, SSH 출력 마스킹 시 포트 포워딩·파일 전송 차단), `PAM_APPROVAL_REQUIRED`/`accessStatus`/`grantExpiresAt`, 대상별 TLS(검증 켜짐 기본, 사설 CA), 소켓 단위 TTL·idle 종료(다중 파드: 파드 A 소켓을 파드 B의 크론 틱이 DB 종료 처리 → 파드 A 로컬 스위퍼가 소켓을 닫음, 만료 판정은 `expiresAt <= now()`), 녹화 청크 AAD 불일치 거부와 오프셋 재개, CLI 오류 JSON 형식.
- **공용 모듈 연계 테스트(09 §4)**: R1(롤백 시 감사 미기록, 타 조직 `projectId` 거부), R2(업로드 이벤트 `Retry` → 백오프 → `isFinalAttempt` DB 폴백 후 `Delivered`, 중복 전달 멱등, 롤백 시 이벤트 미기록), R4(대상 삭제 시 `deleteAlertsForDeletedResource`), R5(`postApprovalRoutine` 예외 비전파, 취소/만료 클로저 이벤트, 자가 승인 금지), R6(저장 시 버킷 검증 실패면 미저장, 사용 중 연결 삭제 거부, 서명 링크 5분 만료), R7(임시 접근이 크론 없이도 만료 시각 이후 즉시 거부).
- **게이트웨이 계약 테스트**: 실제 `Infisical/cli` 바이너리(버전 핀)를 우리 백엔드에 붙인 e2e. enroll → connect → 접속 → 녹화 업로드 → 종료. §9.2의 엔드포인트와 §9.4 자격 증명 응답 필드가 기준이다. OQ-023 스파이크 결과가 이 e2e를 대신한다.
- **실전 통합 & Playwright E2E (`e2e/tests/ce-pam.spec.ts`)**:
  - Phase 1: 실제 Podman PostgreSQL 대상으로 리소스·계정 생성 → Heartbeat → 비밀번호 로테이션 + 스크린샷.
  - Phase 2: JIT 요청 → 승인(공용 승인 모듈 화면) → 브로커 프록시 경유 SQL 실행(비밀번호 미노출, `command-blocking` 차단 확인) → 활성 세션 강제 종료 + 스크린샷.
  - Phase 3: 실제 OpenSSH 컨테이너(`ce-openssh:2222`) 웹 터미널 → 셸 명령 → 녹화 복호화 재생(`05-pam-web-ssh-terminal.png`), XRDP(`ce-xrdp:3389`) 웹 RDP 뷰어(`06-pam-web-rdp-viewer.png`), Web Proxy, **MinIO/RustFS를 `s3-compatible` 저장소로 쓴 녹화 업로드·재생**(모듈 확장 이후, 그 전까지는 현 S3 경로).
  - 다중 DB·인프라 실전 검증: 컨테이너(`ce-db`, `ce-mariadb`, `ce-redis`, `ce-clickhouse`, `ce-openssh`, `ce-xrdp`) + Kubernetes/MongoDB/MSSQL/CUBRID 프로토콜·터널·명령 정책 검증(`07-pam-multi-db-and-k8s.png`).
  - CLI 래퍼 검증: `list`, SSH `connect --command`, `sql`(PostgreSQL/MySQL/Redis/ClickHouse), 로컬 TCP 터널(PostgreSQL/MariaDB/Redis/ClickHouse/RDP), 승인 필요 계정의 `PAM_APPROVAL_REQUIRED` JSON 오류.
  - Phase 4: 자동 탐색 스캔·임포트 및 Device Posture 미충족 차단 + 스크린샷.
  - 승인 화면과 스토리지 설정 화면이 공용 모듈 연결로 바뀐 부분만 스크린샷을 갱신한다.

---

## 8. Full-Feature 보완 명세 (v3.0 반영본)

### 8.1 Active Directory (`active_directory`) 리소스·계정 Full-Feature 설계
- **리소스 타입**: `TPamResourceType`/`TCePamResourceType`에 `"active_directory"` 포함(총 12종).
- **연결 설정 (`connectionConfig`)**: `{ domain: string, baseDn: string, useLdaps: boolean, bindDn?: string }`. 기본 포트 `636` LDAPS / `389` StartTLS. TLS 검증은 리소스 공통의 `sslEnabled`/`sslRejectUnauthorized`/`sslCertificate`를 쓴다.
- **브로커 구현 (`pam-ce-broker.ts`)**: `@infisical/ldapjs` 기반 AD Bind Heartbeat, 비밀번호 로테이션은 `unicodePwd`(UTF-16LE 쌍따옴표 인코딩, LDAPS Modify)를 우선하고 OpenLDAP 호환용 `userPassword` Modify 폴백 옵션을 제공한다.
- **UI**: v3(`CePamWorkspace.tsx`, `CePamSidePageSections.tsx`) 및 v4(`ce-pam-workspace.tsx`) 리소스 타입 선택지에 `Active Directory (Windows AD)`, Domain·Base DN·LDAPS 입력 및 AD 계정 관리·로테이션 UI.
- **녹화**: Windows/Windows AD(RDP) 계정은 외부 스토리지 필수(§2 Phase 3).

### 8.2 세션 녹화 스토리지 (공용 `object-storage` 모듈, OQ-015)
- **네임스페이스**: `sessions/{sessionId}/recording/{file}`(레코드 우선 경로, 부팅 시 충돌 검사). 저장소 종류는 `db` | `default` | `external` | `s3-compatible` | `azure-blob`(§2 Phase 3). 공유 모듈은 `IObjectStore`로 일반화되어 **확장**된다(09 R6-확장): (1) `IObjectStore` 일반화와 `s3-compatible`(MinIO, **GCS는 S3 상호운용 HMAC 먼저**), (2) PAM 녹화와 AV 세션 로그를 모듈로 이전, (3) `azure-blob`(기존 `azure-blob-storage` App Connection 재사용). GCS 네이티브는 수요 확인 후 별도 구현.
- **자격 증명**: `ce_pam_settings`의 S3 자격 증명·엔드포인트·path-style 컬럼은 제거하고 **App Connection ID 참조**(AWS, S3 호환, Azure Blob Storage)로 바꾼다. 엔드포인트와 path-style은 S3 호환 연결이 가진다. AWS 연결은 Assume Role(권장). **사용 중인 연결은 삭제할 수 없고** 사용 해제 후에만 삭제한다.
- **선택 단위**: 저장소는 **템플릿 단위**로 선택하고 `ce_pam_settings`는 조직 기본값으로 격하한다.
- **저장 시 검증**: 버킷 존재 확인과 쓰기 권한 확인(`POST .../recording-storage/test`가 `check`/`writeTestObject`). 실패하면 저장하지 않고 오류를 보여 준다. 브라우저가 직접 읽지 못하면 저장 후 CORS 경고를 표시하고 필요한 CORS 규칙을 복사 가능하게 안내한다.
- **재생·다운로드**: 외부 저장소 녹화는 **서명 링크(5분 만료)** 로 브라우저에 직접 제공한다. 복호화는 §8.10의 키 소유 규칙을 따른다.
- **보존**: 외부 저장소는 모듈의 보존 태그(`retention=<N>d`, `default`에서만)와 버킷 수명 주기를 쓰고 `DeleteObject` 루프는 폐기한다. `s3-compatible`은 태그 거부 시 태그 없이 저장하고 수명 주기 규칙 안내를 표시한다. DB 저장 행의 보존 정리는 크론으로 유지한다(`recordingRetentionDays`, 기본 90일, 범위 1-3650).
- **SSRF**: 고객이 지정한 `endpoint`는 연결 단계에서 검증한다(기존 `s3-compatible` 연결의 검증 범위는 미확인, 구현 시 확인).
- **설정 변경 반응**: `db` ↔ 외부 저장소 전환 시 각 녹화 행의 저장소 종류가 유지되어 과거 녹화본은 기존 위치에서 재생되고 이후 종료되는 세션부터 새 설정이 적용된다. 연결 자격 증명을 바꿔도 기존 값을 보존하는 규칙은 연결 객체가 담당한다.
- **UI**: PAM Audit Logs/Settings 영역에 저장소 종류 선택, 연결 선택(인라인 "Create new connection" 행), `Test connection` 버튼, 템플릿 편집기의 저장소 선택.
- 새 환경 변수가 필요하면 `upgrade-impact/changes/<name>.yaml` 조각을 추가한다.

### 8.3 v3/v4 사이드바 전체 페이지 CE UI 마운트 매핑
- **v3 6페이지**: `PamApprovalRequestsPage.tsx`(공용 승인 모듈 호출, JIT 요청 생성, 승인/거절 + 코멘트, 브레이크 글래스), `PamSessionsPage.tsx`, `PamFolderPage/`, `PamMyAccountsPage/`, `PamAccountAccessPage.tsx`, `PamDataExplorerPage/`에 각각 CE 섹션(`CePamApprovalsSection`, `CePamSessionsSection`, `CePamFolderDetailSection`, `CePamMyAccountsSection`, `CePamAccountAccessSection`, `CePamDataExplorer`)을 마운트한다.
- **v4 9페이지**: `v4/data/pam/{contract,live,demo}.ts`에 쿼리·뮤테이션을 등록하고 다음에 Cipher 기반 CE 패널을 마운트: `PamTemplatesPage`, `PamDiscoveryPage`, `PamApprovalRequestsPage`, `PamSessionsPage`, `PamFolderPage`, `PamMyAccountsPage`, `PamAccountAccessPage`, `v4/project/AuditLogsPage/pam/route.tsx`(감사 리포트·다운로드·녹화 저장소 설정), `v4/project/AccessControlPage/pam/route.tsx`(Device Posture 및 역할 할당).

### 8.4 CRUD 훅·폼·뷰어·거버넌스 UI
1. **훅**: `useUpdateCePamFolder`, `useDeleteCePamFolder`, `useUpdateCePamResource`, `useUpdateCePamAccount`, `useDeleteCePamAccount`, `useUpdateCePamTemplate`, `useDeleteCePamDiscoverySource`, `useUpdateCePamDevicePosturePolicy`, `useCreateCePamFolder`의 `parentId` 지원(`frontend/src/hooks/api/pamCe/index.ts`). 승인 관련 훅은 공용 승인 엔드포인트를 호출하도록 교체.
2. **리소스·계정 폼 전체 필드**:
   - 리소스: `sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`(PEM), 소속 폴더, DB명, 게이트웨이 선택(§9).
   - 계정: `authType`별 입력(Private Key + Passphrase / Bearer Token), `rotationEnabled`, `rotationIntervalDays`, `maxSessionTtlMinutes`, **`policyRules` 편집기**(command-blocking 정규식 목록, output-masking 패턴·계정 자격 증명·신용카드, session-log-masking 패턴·내장 탐지), `allowNativeTcp`.
3. **중첩 폴더 트리 CRUD**(`parentId` 재귀 렌더링, 하위 폴더 생성·이름 변경·삭제, 리소스 이동).
4. **v4 세션 뷰어 패리티**: `CePamAsciicastPlayer`, `CePamDataExplorer`, WASM `CePamRdpViewer`, Web Reverse Proxy 열기 배너, Native TCP 터널 CLI 배너, 활동 로그 검색 입력(`search`)을 v3/v4 동일하게.
5. **JIT 승인 & 브레이크 글래스 패리티**: v3/v4 모두 공용 승인 모듈의 요청 UI 규약을 따른다(계정 선택, 기간 `temporaryRange`, 사유, 브레이크 글래스, 승인/거절 코멘트).
6. **Discovery & Templates UI**: 커넥터별 입력 폼(`network`, `ldap`, `kubernetes`, `aws`, `gcp`, `database`, `unix_ssh`), 소스 목록·재스캔·삭제, 발견 자산 `Import`/`Ignore`. Templates는 `authType`/`defaultPort`/`defaultMaxSessionTtlMinutes`, 정책, 녹화 저장소 선택, 리소스/계정 폼 상단 **"Apply Template"** 드롭다운.
7. **Device Posture & Access Control UI**: `allowedOs`, `minOsVersion`, `requireDiskEncryption`, `requireFirewall`, `requireMtlsCert`, `isActive`. 세션 티켓 발급 시 더미 값 대신 클라이언트 Posture 스냅샷을 전달. Access Control은 폴더/계정에 `admin`/`operator`/`connector`/`auditor` 역할을 사용자/그룹에 부여·회수하고 `Product Admin`을 지정하는 UI.
8. **`ko` i18n**: 모든 PAM 컴포넌트 문자열을 `ce.pam.*` `en`/`ko` 키로 전환.

### 8.5 보완 검증 계획
- **단위 테스트**: `pam-ce-ad-fns.test.ts`(AD Bind, `unicodePwd` UTF-16LE), `pam-ce-recording-storage.test.ts`(저장소 종류 전환, 어댑터).
- **Playwright E2E**: (1) Active Directory 리소스·계정 생성(OpenLDAP 호환) 및 로테이션(`11-pam-active-directory.png`), (2) 폴더 트리 CRUD, 템플릿 `PATCH`, 녹화 저장소 설정 UI(RustFS를 `s3-compatible`로 연결 테스트)(`12-pam-folders-and-s3-settings.png`), (3) v3 6페이지 및 v4 PAM 주요 페이지 렌더링과 `ko` 로케일(`13-pam-v4-parity-and-ko.png`).

### 8.6 거버넌스·AD/Unix/DB 탐색·운영 계약
1. **승인**: `ce-pam-access` 유형을 쓰는 공용 승인 모듈이 정책·다중 리뷰어·자가 승인 금지(`allowedSelfApprovals`)·`maxTimePeriod`·`requestExpirationTime`·`requireJustification`·`bypassers`·브레이크 글래스·자동 승인·Slack DM을 소유한다. PAM 쪽 정책 CRUD UI는 공용 `/v1/approval-policies/ce-pam-access/...`를 호출하는 화면이다.
2. **Active Directory 원격 브로커링 및 특권 계정 탐색**: AD 도메인 계정 대상 **RDP(NLA/도메인 자격 증명 자동 주입)** 및 **WinRM/PowerShell Remoting(HTTPS/Kerberos 또는 NTLM)** 브로커링, **AD 특권 그룹(`Domain Admins`, `Enterprise Admins`) 멤버 Discovery**. DB 내부 특권 계정 스캔 커넥터(`provider: "database"`: PostgreSQL `pg_roles`, MySQL/MariaDB `mysql.user`, MSSQL `sys.server_principals`, ClickHouse `system.users`), Unix/Linux 커넥터(`provider: "unix_ssh"`: `/etc/passwd`, `sudoers`/`wheel`/`sudo`, `authorized_keys` 소유 계정).
3. **게이트웨이 연동**: `ce_pam_resources.gatewayId`가 지정된 리소스는 §9의 게이트웨이 경로로 간다. 업스트림 PAM은 항상 게이트웨이를 요구하지만 CE는 `gatewayId`가 없는 리소스를 백엔드 직접 브로커링으로 유지한다(의도된 편차).
4. **RBAC · 에러 · 감사 · DB 제약 · v4 어댑터 · CLI**:
   - RBAC: §2 Phase 1-5의 역할. 변경·조회 권한은 `permission.assert`로 판정한다.
   - 에러 코드: §4.
   - **감사 로그**: `CE_PAM_*` 대신 `auditLogRecorderService.record(actor, { event, projectId? })`로 매뉴얼 이벤트명을 기록한다. 기존 `PAM_*` `EventType`이 의미상 같으면 재사용하고 카탈로그에 없는 것만 추가한다: Start/End/Terminate PAM Session, Access PAM Account, View/Rotate PAM Account Credentials, Create/Update/Delete PAM Account·Folder·Account Template, 멤버십, 접근 요청 이벤트(생성/리뷰/자동 승인/그랜트 철회/정책 우회). 실패해도 던지지 않으며 트랜잭션 **커밋 후** `run` 바깥에서 기록한다. 조회 범위는 폴더/계정 `admin`·`auditor`(하위 계정 포함)와 `Product Admin`(폴더/계정에 속하지 않는 이벤트, 템플릿·제품 멤버). 세션 강제 종료 등 중요 보안 이벤트는 `logger.info`를 최소 보장선으로 함께 남긴다.
   - **구현 상태(2026-12-11)**: `PAM_SESSION_END`는 TTL 만료 크론(`runSessionTtlEnforcer`)이 세션을 종료할 때 세션별로 기록한다(`expireStaleSessions`가 종료된 행을 반환, 시스템 액터, 한 건 실패해도 나머지는 계속). 클라이언트가 직접 닫는 종료 경로는 세션 종료 API가 생길 때 같은 훅을 쓴다. 탐색 소스 생성·삭제·수동 스캔 이벤트(`PAM_DISCOVERY_SOURCE_CREATE|DELETE`, `PAM_DISCOVERY_SCAN`)는 라우터에서 기록한다(삭제·스캔 응답 계산에 `provider` 사용, 응답 형태는 그대로). `PAM_DEVICE_POSTURE_CHECK`는 활성 포스처 정책이 있는 세션 티켓 발급 때 요청자 본인 액터로 기록한다(통과·실패 모두, `failedChecks`는 위반 문구, 스냅샷에 일련번호가 없어 `deviceSerialNumber: "unknown"`, `via: "browser"`). `PAM_ACCESS_REQUEST_CREATE`는 접근 요청 생성 라우트에서 기록한다(서비스가 `audit` 요약을 반환하고 라우터가 응답에서 제외; 계정에 폴더가 없으므로 카탈로그의 `folderId`를 선택 값으로 변경). 승인·거절은 공용 승인 엔드포인트(`approval-policy-endpoints.ts`)가 `APPROVAL_REQUEST_*` 이벤트로 이미 기록하므로 CE 전용 `PAM_ACCESS_REQUEST_REVIEW`는 별도로 쓰지 않는다. 스케줄러 자동 스캔(`PAM_DISCOVERY_SCAN`, `triggeredBy: "schedule"`, 성공·실패와 오류 메시지, 시스템 액터, 기록 실패는 스캔을 막지 않음)도 기록한다. 발견된 자산 가져오기(`PAM_DISCOVERED_ACCOUNT_IMPORT`, 가져온 계정 이름·소스 ID, 폴더가 없으면 `folderId` 생략)도 라우터에서 기록한다. 멤버십 이벤트(`PAM_PRODUCT_MEMBER_*`, `PAM_FOLDER_MEMBER_*`, `PAM_ACCOUNT_MEMBER_*`)는 CE 모델에 폴더·계정 멤버와 제품 멤버 변경 API가 없어(역할은 조직 admin/member만) 기록할 호출 지점이 없으므로 해당 없음으로 닫는다. 멤버십 API를 도입할 때 같은 방식으로 추가한다.
   - DB 제약: §3. `v4/data/pam/{contract,live,demo}.ts`: 폴더/리소스/계정/템플릿/세션/녹화/설정/Discovery/Posture 전체 메서드와 데모 픽스처(승인은 공용 모듈 호출).
   - `tools/pam-ce-cli`: `active_directory` 계정 조회·로테이션 트리거, AD 계정 기반 `rdp` 로컬 터널.

### 8.7 백그라운드 스케줄러 및 비동기 이벤트 (Cron Manager · 아웃박스 규칙)
- **원칙**: 크론은 `CronJobName` 레지스트리에 이름만 등록하고 핸들러 안의 "분산 락"은 두지 않는다(Cron Manager가 슬롯 선출과 실행별 락으로 정확히 한 번 실행). 틱은 빠르게 끝내고 테넌트별 작업은 이벤트/큐로 분산한다. 이름은 롤링 배포 중 공유되므로 바꾸지 않는다. `*/1` 작업은 지터(간격의 25%, 최대 5분)를 전제로 판정을 `expiresAt <= now()`로 한다.
- **크론 작업**:
  1. `ce-pam-rotation-sweep`(정기 로테이션), `ce-pam-heartbeat-sweep`(헬스체크), `ce-pam-discovery-sweep`(자동 탐색): 크론이 테넌트를 순회해 개별 작업을 enqueue한다.
  2. **`ce-pam-session-ttl-enforcer`**(매 1분): **DB 상태 전이만** 한다(`maxSessionTtlMinutes` 또는 승인 만료를 넘은 `active` 세션을 `terminated`로). **열린 소켓은 브로커링한 파드의 메모리에만 있으므로** 각 파드가 `startLocalRefresh` 스위퍼로 **자기 소켓 레지스트리를 DB 상태와 대조해 닫는다**. 계정·리소스 삭제와 관리자 강제 종료도 같은 경로(DB 상태 + 아웃박스 이벤트 `ce.pam.account.deleted.v1`)로 전파하고, 소켓 단위 만료와 idle 종료(§8.10)도 이 스위퍼에 포함한다. 열린 세션 종료 시 녹화 최종 플러시와 감사 이벤트를 남긴다.
  3. **`ce-pam-approval-expiry-sweep`**: 공용 `expireOverdueRequests` 호출로 **축소**한다(미사용 그랜트 회수 판단은 읽기 시점 `active(now)` 필터가 보장하므로 별도 회수 코드 없음).
  4. **`ce-pam-recording-retention-sweep`**(매일 02:30 UTC): **DB 저장 녹화 행**의 보존 정리만. 외부 저장소는 보존 태그와 수명 주기 규칙을 쓴다.
- **녹화 업로드 (`ce-pam-recording-async-uploader` 대체)**: BullMQ 큐 대신 쓰기와 같은 트랜잭션에서 아웃박스 이벤트 `ce.pam.recording.upload-requested.v1`를 `emit`한다. 소비자는 업로드 실패 시 `Retry`, `isFinalAttempt`에서 `db` 저장소로 폴백 저장 후 `Delivered`를 반환한다. 소비자 이름은 한번 정하면 바꾸지 않고(`ce-` 접두), 전달은 적어도 한 번이므로 멱등으로 만들고(키는 녹화/청크 ID) 서드파티 호출은 `runEventsConcurrentlyByKey`로 한 조직의 지연이 배치를 막지 않게 한다.
- **알림**: `pam.resource-health` Alert Provider(Event 트리거)로 헬스체크 실패를 알린다. 이벤트 트리거는 중복 억제를 하지 않는다. 알림 대상 리소스(계정·리소스)를 삭제·분리하는 모든 경로는 `alertService.deleteAlertsForDeletedResource`(행 삭제) 또는 `deleteAlertsForResource`(스코프 이탈)를 호출한다. 로테이션 실패 알림은 §12 미결 항목.

### 8.8 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **리소스·계정 수정 직후**:
  - `rotationEnabled: true` 전환 또는 `rotationIntervalDays` 변경 시 `nextRotationAt`을 `lastRotatedAt(또는 now) + rotationIntervalDays`로 즉시 재계산(`false`면 `null`).
  - `policyRules` 변경은 열려 있는 활성 세션의 **다음 쿼리/명령부터 0초 지연으로 즉시 적용**(매 실행마다 최신 정책 조회, 직접 브로커링 경로). 게이트웨이 경로는 세션 시작 시 한 번 내려가는 `policyRules`를 따른다(적용 시점은 §9.7).
  - 계정 `credentials`가 미전송된 `PATCH`는 기존 KMS 암호화 값을 보존.
- **계정·리소스 삭제 직후**: 연결된 모든 `active` 세션 강제 종료(DB 상태 전이 + 이벤트 → 각 파드 소켓 스위퍼, 녹화 최종 플러시), `pending` 승인 요청은 공용 모듈의 `reapScope`/`reapSubject`로 정리, 연결된 알림은 `deleteAlertsForDeletedResource`로 정리.
- **Device Posture 정책 저장 직후**: 다음 세션 티켓 발급 및 신규 연결부터 새 규칙을 평가(기존 활성 세션 유지, 재연결 시 재검증).
- **녹화 저장소 설정 저장 직후**: 과거 녹화는 기존 위치에서 재생, 이후 종료되는 세션부터 새 설정 적용(§8.2).
- **권한(역할) 변경**: 다음 요청부터 반영. 별도 무효화 호출 없음.

### 8.9 정책 규칙 모델과 접근 단계 계약 (공식 `cli` 대조, 09 §7.4-1·2)
1. **정책 규칙 (`policyRules`, 계정 단위)** — 공식 `policyRules` 응답 형태를 따른다:
   - `command-blocking { patterns }`: 정규식 목록. 일치하는 명령/쿼리는 실행 전에 차단하고 활동 로그에 `[BLOCKED]`로 기록(이벤트 `Blocked` 플래그). 기존 `blockedSqlPatterns`/`blockDropDatabase`와 위험 명령 기본 차단(`DROP DATABASE`, `FLUSHALL`, `FLUSHDB`, `DELETE /namespaces`)을 이 모델로 흡수한다(이행 매핑은 §12).
   - `output-masking { patterns, accountCredentials, creditCards }`: 대상 응답/출력에서 패턴, 해당 계정 자격 증명, 신용카드 번호를 가린다. SSH에서 이 규칙이 켜진 계정은 **포트 포워딩과 파일 전송을 차단**한다.
   - `session-log-masking { patterns, builtInDetection }`: 세션 로그/녹화에 기록되기 전에 가린다.
   - 직접 브로커링 경로는 백엔드가, 게이트웨이 경로는 게이트웨이 프로토콜 핸들러가 집행하며 모델은 같다(§9.4).
2. **접근 단계 계약**:
   - 승인이 필요한 계정(공용 승인 정책이 걸린 경우)에 그랜트 없이 접근을 시도하면 오류명 **`PAM_APPROVAL_REQUIRED`** 를 반환한다(CLI 오류 `code`로 그대로 노출).
   - 접근/티켓 응답에 `accessStatus: none|pending|granted`와 그랜트 만료 시각 `grantExpiresAt`을 포함한다.
   - 승인 정책 경로는 공용 제네릭 형태 `/api/v1/approval-policies/<type>/...`이다(유형 이름은 내부 `ce-pam-access`. 공식 경로 `.../pam-access` 별칭은 OQ-021 보류로 구현하지 않음).
   - **디바이스 검증 단계**: 접근 흐름에서 클라이언트 Posture를 제출·평가한다(Phase 4 정책).

### 8.10 녹화 청크, 대상 TLS, 소켓 단위 TTL (09 §7.4-3·4·5)
1. **녹화 청크**: 녹화는 청크 단위 **AES-256-GCM**으로 암호화하며 AAD는 `SHA-256("{projectId}|{sessionId}|{chunkIndex}|{storageBackend}|v1")`이다(청크의 순서·세션·저장소 바꿔치기 방지). 업로드 실패 시 디스크 큐로 재시도하고, **오프셋 재개**(`event-batches?startOffset=N`)로 이어 올린다. 서버는 `ciphertextSha256`을 검증하고 불일치는 `PamUploadTokenHashMismatch`(400)로 거부한다. 이벤트에는 `elapsedTime`과 `Blocked` 플래그를 담는다.
   - **키 소유와 재생 경로**: 직접 브로커링에서는 현행대로 서버가 조직 KMS로 암호화·복호화한다(09 R6). **게이트웨이 경로는 서버가 내려준 세션 키(`sessionKey`, 32바이트)로 게이트웨이가 암호화하여 올리므로 서버가 복호화하던 현재 구조와 키 소유가 달라진다.** 재생 시 서버가 그 세션 키를 보관·사용해 복호화하는 방식으로 재생 경로를 바꿔야 하며, 세부(키 보관 방식, 직접 경로와의 청크 포맷 통일 여부)는 §12 미결 항목이다.
2. **대상별 TLS**: `sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`(대상별 CA)를 모든 TLS 지원 프로토콜 핸들러에 적용하고 기본은 검증 켜짐이다.
3. **TTL**: 만료 시 **소켓 단위로 종료**한다(세션 전체가 아니라 열린 연결 하나하나). 또한 `OnActivity` 기반 **idle 종료**를 지원한다(활동 시각 갱신, 임계 초과 시 종료). 둘 다 §8.7의 파드별 로컬 스위퍼에서 수행한다. 클라우드 토큰(GCP/Azure) 계정은 토큰 최대 수명을 별도로 제한한다.

---

## 9. PAM 게이트웨이 (사설망)

> 근거: OQ-020(게이트웨이 구현 범위 포함), 09 §7.8(방안 (a)), OQ-023(스파이크 미완). 이 절은 게이트웨이 작업의 계약 명세이며, 항목 중 "미검증"은 구현 첫 주 스파이크로 확정한다. 스파이크가 실패하면 직접 구현(방안 b)으로 되돌리되 §8.9의 정책 규칙·접근 단계 계약은 그대로 유효하다.

### 9.1 방향과 범위
- 사설망 대상은 백엔드가 직접 닿을 수 없으므로 **공식 `Infisical/cli` 바이너리(MIT)를 데이터 플레인**(게이트웨이/릴레이 프로세스)으로 쓰고, 백엔드는 **공식 플랫폼 API 계약만 구현**한다.
- **`gatewayId`가 지정된 리소스만** 이 경로를 쓴다. 그 외 리소스는 기존 백엔드 직접 브로커링을 유지한다.
- **첫 단계는 직접(direct) 모드만 구현하고 릴레이는 후속**이다(§9.5).
- 공수 추정(가정 기반): 방안 (a) 약 2~3주, 방안 (b) 직접 구현 약 8~12주(백엔드 숙련자 1~2명, postgres/mysql/ssh 3종, 녹화는 DB만, 기존 PAM 위에 얹음).

### 9.2 구현할 엔드포인트 (약 21개 + 사용자 접근 5~8개)
- **게이트웨이**: `POST /v3/gateways/token-auth/enroll`, `POST /v3/gateways/login`, `POST /v3/gateways/connect`, `POST /v2/gateways`, `POST /v2/gateways/heartbeat`(3분), `POST /v2/gateways/metrics`(10초), `GET /v2/gateways/pam-session-key`.
- **PAM 세션**: `GET /v1/pam/sessions/{id}/credentials`, `POST .../logs`, `POST .../event-batches?startOffset=N`, `POST .../chunks/presigned-put`, `POST .../chunks`(헤더 `X-Gateway-Upload-Token`), `POST .../end`.
- **릴레이**: `POST /v2/relays/login`, `/v2/relays/connect`, `/v2/relays/heartbeat`, 레거시 `/v1/relays/register-org-relay`, `/v1/relays/heartbeat-org-relay`, `GET /v1/relays`.
- **사용자 접근**: `POST /v1/pam/accounts/access`와 승인 요청, 디바이스 검증, MFA 상태.
- 모든 호출은 `Authorization: Bearer <accessToken>`이고 enroll만 무인증이다.

### 9.3 PKI (구현 최대 항목)
- org Gateway Client/Server CA 필수. 릴레이를 쓰면 relay SSH Client/Server CA와 relay PKI Client/Server CA를 추가한다.
- 게이트웨이 TLS는 **TLS 1.3 + 클라이언트 인증서 필수**. 게이트웨이 서버 인증서 SAN에는 릴레이 경로면 `DNS:localhost`, direct 경로면 `directAddress`의 host가 있어야 하며 선택적으로 `URI:urn:infisical:gateway:<gatewayId>`로 신원을 고정한다.
- PAM 접속용 클라이언트 인증서에는 커스텀 확장 3개가 필요하다: OID `1.3.6.1.4.1.12345.100.1` `{targetHost,targetPort,targetPorts?}`, `.100.2` `{type}`, `.100.3` `{sessionId,resourceType}`. 인증서 `NotAfter`가 세션 만료 시각이다.
- 릴레이 클라이언트 인증서의 `CN`은 gatewayId. 게이트웨이와 릴레이 사이 SSH는 사용자 인증서(`ValidPrincipals[0]=gatewayId`, `[1]=gatewayName`, `KeyId="client-<relayName>"`)와 호스트 인증서(principals에 relay host)를 쓴다. **Node에는 SSH 인증서 표준 라이브러리가 없어 직접 인코딩해야 한다.**
- **ALPN**: PAM에는 `infisical-pam-proxy`, `-pam-session-cancellation`, `-pam-capabilities`(브라우저 RDP는 `-pam-rdp-browser`)면 충분하다.

### 9.4 자격 증명 응답
- 응답 형태: `{credentials, policyRules?, recording?}`.
- 공통 필드: `host, port, username, password, database, sslEnabled, sslRejectUnauthorized, sslCertificate`. 리소스별 추가 필드는 코드에서 확인한 표(mssql의 `domain/realm/kdcAddress/spn/authMethod`, mongodb `connectionString`, snowflake `account/warehouse/role` 등)를 구현 시 **계약 테스트의 기준**으로 삼는다.
- `policyRules`: `command-blocking{patterns}`, `output-masking{patterns,accountCredentials,creditCards}`, `session-log-masking{patterns,builtInDetection}`(§8.9의 정책 규칙 모델과 동일).

### 9.5 녹화
- 서버가 `recording{sessionKey(base64 32B), uploadToken, storageBackend: postgres|aws-s3|azure-blob, projectId, sessionId}`를 내려주면 게이트웨이가 AES-256-GCM(AAD `SHA-256("{projectId}|{sessionId}|{chunkIndex}|{storageBackend}|v1")`)으로 암호화해 올린다. 서버는 `ciphertextSha256`을 검증하고 `PamUploadTokenHashMismatch`(400)를 처리한다.
- 저장은 R6-확장의 객체 스토리지(`s3-compatible`, `azure-blob`) 또는 DB. **서버가 복호화하는 현재 구조(KMS 암호화)와 키 소유가 달라지므로 재생 경로를 바꿔야 한다**(§8.10, §12).

### 9.6 릴레이 vs 직접 모드, 라이선스
- **직접 모드**: 자체 호스팅에서 게이트웨이가 `--listen-address`로 TCP를 열고 서버가 `directAddress`를 알려 준다(릴레이 불필요, 클라이언트는 3초 시도 후 릴레이로 폴백).
- **릴레이 모드**: 게이트웨이가 릴레이 TCP 2222로 아웃바운드 SSH 역터널을 열고 클라이언트는 릴레이 8443(TLS)로 들어간다. 릴레이는 바이트만 전달한다. 사설망이 NAT 뒤라 직접 접속이 안 될 때 필요하며 **후속 단계**다.
- **라이선스**: `Infisical/cli` LICENSE는 MIT(`ee/` 예외)이고 저장소에 `ee/` 디렉터리가 없다. 클라이언트에 라이선스·기능 플래그 검사는 없다(`gateway-v2`, `relay`, `pam/session`, `api/model.go` 검색 결과 없음). 재배포 시 저작권 고지와 허가 문구를 유지하고 IronRDP 등 제3자 구성요소는 각자 라이선스를 따른다. **버전을 고정(핀)** 하고 업스트림 변경은 계약 e2e로 회귀 검증한다.

### 9.7 게이트웨이 경로에서 결정되지 않은 동작 (미결, §12 참조)
백엔드가 대상에 직접 접속하는 기능(웹 SQL 콘솔, Data Explorer, 웹 SSH/RDP 터미널, Heartbeat, 로테이션, Discovery)과 `tools/pam-ce-cli`의 게이트웨이 대상 접속 방식은 이 문서에서 정하지 않았다.

### 9.8 미검증 (구현 첫 주 스파이크로 확정, OQ-023)
로그인 `method` 문자열, `pam-session-key`의 정확한 형식과 길이, enroll 토큰 발급과 만료, 인증서 유효기간과 갱신 트리거(게이트웨이는 1분·6시간 티커), SSH 인증서 principals 서버 측 규칙, relay 서버 인증서 SAN 요건, `recording` 생략 시의 폴백 경로(`logs`/`event-batches`), instance relay의 `relay-auth-secret` 사용, oracle/clickhouse/snowflake 핸들러 내부, 사용자 접근 엔드포인트 응답 세부, 실제 바이너리를 붙인 e2e 동작.

---

## 10. v3 변경 이력

v3.0(2026-12-11)은 본문 해당 절을 직접 고쳤다. 이 목록은 무엇이 어디서 바뀌었는지만 가리킨다.

1. 승인(R5): 자체 승인 테이블 제거, `ce-pam-access` 공용 유형 → §2 Phase 2, §8.6-1.
2. 녹화 스토리지(R6, OQ-015): 모듈 확장, App Connection 참조 → §2 Phase 3, §8.2.
3. 비동기 업로더(R2): BullMQ 폐기, 아웃박스 이벤트 → §8.7.
4. 세션 TTL(R3): 크론은 DB 전이만, 소켓은 파드별 스위퍼 → §8.7, §8.10.
5. 감사 로그(R1, R10): Recorder, 매뉴얼 이벤트명 → §8.6-4.
6. 역할(R7, R10): `admin`/`operator`/`connector`/`auditor`, `Product Admin` → §2 Phase 1-5.
7. 알림(R4): `pam.resource-health` → §8.7.
8. 공식 `cli` 대조(§7.4): 정책 규칙, 접근 단계 계약, 녹화 청크, TLS, 소켓 TTL, CLI 오류 형식 → §8.9, §8.10, §2 Phase 2.
9. 게이트웨이(OQ-020, §7.8 방안 (a)): 이전의 "보류/예약"을 폐기하고 구현 범위에 포함 → §9.

---

## 11. 구현 변경 대상 (체크리스트)

확인 표기: 경로가 `ee/` 밖에 실제로 존재하면 [확인], 존재 여부를 열어 확인하지 않았으면 [미확인].

**코드 변경**
- [ ] `backend/src/services/pam-ce/pam-ce-service.ts`: 승인 로직을 공용 `approval-policy` 호출로 교체, `ce-pam-access` 리소스 등록, 감사 호출을 Recorder로 [확인] — **부분 완료(2026-12-11): 승인 로직은 공용 승인 모듈 `ce-pam-access`로 교체·등록됨(`pam-ce-approval/`). 감사는 Recorder로 전환 시작(리소스 생성 `CE_PAM_RESOURCE_CREATE`, 자격 증명 로테이션, 세션 시작·강제 종료, 폴더·템플릿·계정 CRUD). 멤버십·접근 요청 등 나머지 이벤트는 미완료**
- [ ] `backend/src/services/pam-ce/pam-ce-broker.ts`: 정책 규칙 집행(`policyRules`), 대상별 TLS 필드, 소켓 레지스트리와 소켓 단위 TTL·idle 종료, `gatewayId` 분기 [확인]
- [ ] `backend/src/services/pam-ce/pam-ce-recording-storage.ts`: 외부 저장을 `object-storage` 호출로 교체, 청크 AES-GCM/AAD/오프셋 재개, 재생 경로 [확인]
- [ ] `backend/src/services/pam-ce/pam-ce-scheduler.ts`: 크론 분산 락 문구 제거, TTL enforcer를 DB 전이로 축소, `startLocalRefresh` 스위퍼 추가, approval-expiry를 `expireOverdueRequests`로 축소, recording-retention을 DB 행 한정, BullMQ 업로더 제거 [확인] — **부분 완료: approval-expiry 크론 삭제(공용 `expireOverdueRequests` 담당). 나머지 항목은 미완료**
- [ ] `backend/src/services/pam-ce/pam-ce-types.ts`, `pam-ce-fns.ts`, `pam-ce-dal.ts`, `pam-ce-discovery.ts`, `pam-ce-ad-fns.ts`: 타입·정책 규칙·TLS 컬럼 반영 [확인]
- [ ] `backend/src/server/routes/ce/pam-ce-router.ts`: Recorder 감사, `PAM_APPROVAL_REQUIRED`/`accessStatus`/`grantExpiresAt`, 승인 엔드포인트 제거 또는 위임, 설정 API(`connectionId`) [확인] — **부분 완료: 승인 엔드포인트 제거(`/ce/pam-approval/*`와 공용 제네릭 경로로 이동). Recorder 감사, `PAM_APPROVAL_REQUIRED`/`accessStatus`/`grantExpiresAt`, `connectionId` 설정 API는 일부만 반영**
- [ ] `backend/src/lib/cron/cron-job.ts`: `CePam*` 항목 정리(이름은 바꾸지 않음) [확인]
- [ ] `backend/src/server/routes/index.ts`, `v1/index.ts`, `v4/index.ts`, `@types/fastify.d.ts`: `approvalResources[ce-pam-access]` 등록, Alert Provider 등록, 게이트웨이 라우트 등록 [확인] — **부분 완료: `approvalResources[ce-pam-access]`, v1/v4 라우트, `fastify.d.ts` 등록됨. Alert Provider·게이트웨이 라우트는 미완료**
- [ ] `backend/src/services/object-storage/`(확장: `IObjectStore`, `s3-compatible`, `azure-blob`, PAM 네임스페이스 등록), `backend/src/services/approval-policy/`(`ce-pam-access` 유형), `backend/src/services/alert/providers/`(`pam.resource-health`) [확인]
- [ ] 신규: 게이트웨이/릴레이 서비스와 PKI(SSH 인증서 인코더 포함), 라우트(`/v1/pam/*`, `/v2|v3/gateways/*`, `/v2/relays/*`) [신규, 위치 미정]
- [ ] `tools/pam-ce-cli/pam-ce-cli.mjs`: 오류 JSON 형식, 접근 단계(`accessStatus`) 처리, 게이트웨이 대상 접속 [확인]
- [ ] 프론트엔드: `frontend/src/hooks/api/pamCe/index.ts`, v3 `frontend/src/pages/pam/**`(`components/CePam*.tsx` 포함), v4 `frontend/src/pages/v4/pam/**`, `frontend/src/pages/v4/data/pam/{contract,live,demo}.ts`, `ko`/`en` i18n 리소스(`ce.pam.*`, 파일 위치 [미확인]) [확인]

**마이그레이션 (`backend/src/db/migrations/`, 모두 `down` 포함, `upgrade-impact` `database` 조각 동반)**
- [x] 신규: 공용 승인 테이블로 전환 후 `ce_pam_approval_policies`, `ce_pam_access_request_reviews`, `ce_pam_access_requests`, `ce_pam_access_grants` 삭제(OQ-010: 이관 없음, `ce_pam_sessions.accessRequestId`는 공용 요청 ID 참조로 변경) — **완료: 마이그레이션 `20261211130000`로 삭제, `ce_pam_sessions.accessRequestId`는 `approval_requests` 참조로 변경**
- [ ] 신규: `ce_pam_settings` S3 자격 증명 컬럼 제거 + `connectionId` 추가(09 `ce-object-storage-refs`)
- [ ] 신규: `ce_pam_resources` `gatewayId`, `sslEnabled`, `sslRejectUnauthorized`, `sslCertificate`(기존 `caCert`/`tlsRejectUnauthorized` 대체), `ce_pam_accounts` `policyRules`(`policyConfig` 대체), 세션 마지막 활동 시각, 녹화 청크 메타, 게이트웨이 테이블
- 수정 금지: 기존 `20261209010000`~`20261210080000_ce-pam-*.ts` 파일은 이미 적용된 이력이므로 편집하지 않고 새 마이그레이션으로 변경 [확인]

**테스트 변경**
- [ ] 수정: `pam-ce-service.test.ts`(승인 경로), `pam-ce-recording-storage.test.ts`, `pam-ce-scheduler.test.ts`(TTL, 승인 만료, 업로더), `pam-ce-router.test.ts`, `pam-ce-fns.test.ts`, `tools/pam-ce-cli/pam-ce-cli.test.mjs`, `e2e/tests/ce-pam.spec.ts`(승인·스토리지 화면 갱신) [확인] — **부분 완료: `pam-ce-service.test.ts`, `pam-ce-router.test.ts`, `pam-ce-recording-storage.test.ts` 갱신, `pam-ce-approval/*` 테스트 신설. 나머지는 미완료**
- [ ] 삭제 대상: `ce_pam_access_requests`/그랜트 관련 라우트·DAL·서비스 코드와 테스트, 자체 승인 정책·리뷰 집계 테스트, BullMQ 업로더 테스트 (위 파일 안의 해당 케이스) [확인, 케이스 위치는 구현 시]
- [ ] 신규: §7의 정책 규칙, 접근 단계, 청크 AAD, 소켓 TTL 다중 파드, 게이트웨이 계약 테스트
- [ ] 문서/기타: `e2e` 스크린샷 시나리오(`05`~`13`) 중 승인·스토리지 설정 화면, `docker-compose.ce-e2e.yml`에 `s3-compatible` 저장소(RustFS/MinIO)와 게이트웨이 바이너리 구성 [미확인]

---

## 12. 미결 항목 (결정 필요, 이 문서에서 정하지 않음)

> 해결됨: 승인 유형은 내부 `ce-pam-access`(공식 `pam-access` 경로는 OQ-021 보류), `ce_pam_access_requests`/그랜트 테이블은 삭제하고 공용 승인 모듈 사용.

1. 기존 `read`/`access`/`manage` 권한 3단계와 4개 역할(`admin`/`operator`/`connector`/`auditor`)의 대응 규칙.
2. 기존 `policyConfig`(`blockedSqlPatterns`, `blockDropDatabase`, `allowNativeTcp`)의 `policyRules`로의 이행 매핑과 `allowNativeTcp` 존치 여부.
3. 직접 브로커링 녹화에도 §8.10 청크 포맷을 쓰는지, 게이트웨이 세션 키의 서버 보관 방식과 재생 복호화 경로.
4. 게이트웨이 대상 리소스의 웹 콘솔, Data Explorer, Heartbeat, 로테이션, Discovery, `pam-ce-cli` 접속 방식.
5. 디바이스 검증: 기존 `ce_pam_device_posture_policies`를 유지하는지, 공용 자동 승인 `device-posture` 조건의 `getAutoApprovalDevice`로 통합하는지.
6. 로테이션 실패 알림의 Alert Provider 등록 여부(09 R4 표에는 `pam.resource-health`만 있음).
7. 게이트웨이/릴레이 테이블 스키마, 직접 모드 외 릴레이 착수 시점, 스파이크 후 (a)/(b) 확정(OQ-023).
