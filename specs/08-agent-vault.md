# 08. Agent Vault (CE Clean-Room 명세서)

- **버전**: v3.2 (09 문서 R1~R6·R10·R11, §7 공식 저장소 대조, OPEN_QUESTIONS OQ-015·017·018·019 반영. 본문 전면 정렬)
- **작성일**: 2026-12-08 (갱신: 2026-12-11)
- **상태**: **재설계 구현 미착수.** 아래 본문의 "완료"는 이전 구현(v1.3: 단위 테스트 6건 + CLI 3건 + Mock LLM/OAuth/Webhook/Skill/CLI Playwright E2E + 스크린샷 6장)을 가리키며, 이 문서가 정의하는 재설계(공용 모듈 이전, 공식 REST 정렬, 포워드 프록시, 보안 수정 S1~S10)는 아직 코드에 반영되지 않았다.
- **보안 결함 현황**: 9장의 S1~S10은 **현재 코드에서 직접 확인된 결함**이다(재설계 이후의 가정이 아님). 구현 단계의 필수 수정이며, 다른 모든 재설계 작업보다 테스트(RED)를 먼저 작성한다.
- **범위**: Infisical CE(Community Edition) 환경에서 AI 에이전트가 외부 API·사내 도구를 호출할 때 **실제 API 키·토큰을 에이전트에 노출하지 않고 백엔드 브로커가 정책 검증 후 자격 증명을 자동 주입**하며, 접근 번들·권한 위임·사용자 OAuth·스킬/훅 가드레일·LLM/브로커 사용량 계량 및 쿼터 통제까지 제공하는 Full-Feature Agent Vault 모듈(Phase 1-4 단계화).
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, HTTP/HTTPS Forward & Reverse Proxy, OAuth 2.0 (RFC 6749), OpenAI/Anthropic 호환 LLM Usage 헤더·응답 계량 표준 및 기존 CE 프로젝트·KMS·RBAC 인프라 위에 독자 설계한다. 공식 공개 저장소(`agent-vault`, `cli` 등)는 설계만 차용하고 코드는 복사하지 않는다(09 §7.1).
- **관련 결정 문서**: [09 업스트림 공용 모듈 재사용 재설계](./09-upstream-reuse-redesign.md), [OPEN_QUESTIONS](./OPEN_QUESTIONS.md).

---

## 1. 목적 및 아키텍처 개요

1. AI 에이전트(코딩 에이전트, 사내 자동화 봇, 도구 실행기 등)에 장기 API 키나 OAuth 토큰을 환경변수로 직접 넘기는 보안 위험을 제거한다.
2. 에이전트는 **단기 Agent Session Token**(`av_sess_...`, 생성 응답에서 1회만 표시)으로 Infisical CE Agent Vault 브로커(`/api/v1/ce/agent-vault/proxy/...`) 또는 포워드 프록시(10장)를 호출하고, 서버가 **허용 호스트·HTTP 메서드·경로·트래픽 정책·스킬·훅·사용량 쿼터**를 검증한 뒤 KMS 복호화된 자격 증명을 업스트림 요청에 주입한다.
3. **브로커링은 백엔드 안에서 수행한다(CE 내장 브로커 모델).** 공식 플랫폼의 standalone proxy 프로세스 구조(별도 프로세스가 proxy token으로 서버를 폴링)는 **CE 자체 프록시 엔티티(`ce_av_proxies`)와 CE 계약으로 재구성**한다: 경로는 공식 SDK 모양(`/api/v1/agent-vault/proxies...`, `bootstrap`, `heartbeat`, `resolve`, `usage`, 세션 로그 청크)에 맞추되 요청·응답은 **CE 계약**이며(4장), 프록시 토큰은 CE 백엔드가 발급·검증한다. 단 **공식 CLI 바이너리(`infisical agent-vault proxy` 등)는 지원하지 않는다**(공식 플랫폼 API 계약 전체를 요구하므로). SDK 모양의 REST 정렬은 유지하나 공식 SDK의 proxy 호출과 `agent-reference-architectures`는 CE 계약 차이로 동작을 보장하지 않는다. 10장의 포워드 프록시 프로세스가 이 프록시 엔티티의 데이터 플레인이다.
4. Agent Vault는 사용자가 생성하는 독립 프로젝트 타입(`/organizations/$orgId/projects/agent-vault/$projectId/...`)으로 운영하며, v1/v4 API 및 v3/v4 UI(한국어 `ko` i18n 포함) 패리티를 유지한다.
5. **공용 모듈 재사용 원칙(09)**: 감사 로그는 Recorder, 비동기 부수 효과는 트랜잭셔널 아웃박스, 알림은 `services/alert` Provider, 승인은 `services/approval-policy`, 외부 저장은 `services/object-storage`, 스케줄은 Cron Manager 규칙을 따른다. 기능별 독자 큐·알림·S3 클라이언트·승인 서비스를 새로 만들지 않는다.
6. **MCP**: 백엔드 MCP 엔드포인트(`POST /api/v4/ce/agent-vault/proxy/mcp`)는 **제거**한다. MCP 사용은 공식 `@infisical/mcp`(stdio)를 **수정 없이** 쓰며(OQ-017·018), Agent Vault·PITR 도구는 만들지 않는다. 에이전트가 원격 MCP 서버를 호출하는 경로는 "MCP 서버 서비스 유형"(Phase 3-2a)으로 프록시를 통해 제공한다.

---

## 2. Phase별 Full-Feature 요구사항

### Phase 1 — 에이전트 볼트, 자격 증명 저장 및 HTTP 요청 브로커 프록시 (Core Broker)
1. **프로젝트·멤버·에이전트 아이덴티티 관리**:
   - Agent Vault 프로젝트 내 `admin` / `member` 역할 관리. 접근 번들 역할은 `consumer`만 존재하고 `admin` 슬러그 역할은 모든 번들에 접근한다(R10).
   - 번들 멤버 유형은 `user | machineIdentity | group`이며 grant/revoke 본문은 `{ userIds, machineIdentityIds, groupIds }`이다. 머신 아이덴티티가 세션을 만들 수 있는 번들은 번들 접근 권한으로 제한한다.
2. **서비스(외부 API 연결)와 자격 증명 볼팅 (`ce_av_credentials`, `ce_av_personal_values`)**:
   - **서비스 유형**: `http | mcp | postgres | mysql | ssh`(공식 계약). `http`·`mcp`는 백엔드 브로커/프록시가, `postgres`·`mysql`·`ssh`는 `agent-vault-ce-cli connect`(10.7)가 담당한다.
   - **자격 증명 유형(공식 4종으로 정렬)**: `bearer | basic | passthrough | ssh-key`. 기존 CE `authType` 6종(`api_key_header`, `bearer_token`, `basic_auth`, `query_param`, `custom_headers`, `oauth2_client_credentials`)은 폐기하고, 헤더 이름·접두, 쿼리 파라미터 방식, 사용자 지정 헤더, OAuth 연결·OAuth 변수, 변수 참조는 **자격 증명 부가 속성**(주입 위치·이름 등)으로 이동한다.
   - **치환 표면**: `path | query | header | body`. 주입·치환 규칙은 9장 S3·S8을 따른다.
   - **허용 대상 정책(`allowedHosts`, `allowedMethods`, `allowedPathPatterns`)**: 지정된 호스트·메서드·경로 외의 업스트림 요청은 즉시 `403 Forbidden`. **`allowedHosts`가 비어 있으면 거부**한다(전체 허용이 아님, S5). 호스트 와일드카드 `*.x.y`는 한 단계만 매칭한다. 경로 패턴은 RegExp로 변환하지 않는 glob이며 `**`는 금지(S9).
   - **트래픽 정책 `trafficPolicy`**: `any-host | service-hosts`. 서비스(호스트 규칙)에 매칭되지 않는 호스트를 `any-host`는 자격 증명 없이 전달하고 `service-hosts`는 거부한다(403). **CE 기본값은 `service-hosts`**(S5, 공식 문서 기본값 `any-host`와 다른 의도적 편차).
   - **SSRF 방어 정책(확정, 연결 시점 검사로 재정의 — S2)**: 클라우드 메타데이터 IP(`169.254.169.254`, `fd00:ec2::254` 등)는 항상 차단하고, 사설/루프백/링크 로컬/CGN 대역(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16`, `0.0.0.0`, `::1`, `::`, `fe80::/10`, `fc00::/7`)은 **기본 차단**한다. 사내 내부 API가 필요한 경우에만 자격 증명 설정에서 `allowPrivateNetwork: true`를 명시적으로 활성화하고 `allowedHosts`에 대상을 등록해야 허용한다. 판정은 DNS 사전 조회가 아니라 **실제 접속 IP**(연결 시점)로 하며 파싱 불가·DNS 실패는 거부한다.
   - **개인 오버라이드 값(`ce_av_personal_values`)**: 팀 공용 자격 증명 대신 사용자별 개인 토큰을 KMS 암호화 저장해 사용자 대리 실행 시 자동 적용. 미설정이면 요청을 거부(403)한다.
   - 모든 자격 증명은 조직 KMS 키로 AES-256-GCM 암호화 저장, 조회 API에는 평문 미노출.
3. **자격 증명 무노출 HTTP 브로커 프록시 (`POST /proxy/execute` 및 투명 경로 프록시 `/proxy/:credentialSlug/*`)**:
   - 에이전트가 단기 세션 토큰(`av_sess_...`)으로 요청 → 정책 검증 → KMS 복호화 및 자격 증명 주입 → 업스트림 호출 → 응답에서 주입한 자격 증명 문자열이 우연히 에코되는 경우 자동 마스킹(Leak Prevention) 후 반환. 6자 미만 값과 인코딩 변형(URL/base64 등)은 잡지 못하므로 한계를 문서화한다.
   - **업스트림 호출 규칙(9장)**: 리다이렉트는 `redirect: "manual"`로 3xx를 그대로 반환(S1). 에이전트가 보낸 헤더 중 주입 헤더와 같은 이름(대소문자 무시)은 먼저 제거하고, hop-by-hop 헤더·`Connection:`에 나열된 헤더·`Proxy-Authorization`·`Cookie`·`X-Forwarded-*`를 제거한 뒤 **마지막에 주입 헤더를 설정**해 주입값이 항상 이기게 한다(S3). 요청 본문 상한·응답 상한·연결/헤더/전체 타임아웃을 설정값으로 두고 응답은 스트리밍한다(S6).
   - 프록시 인증 실패는 IP별 throttle, 세션·프로젝트별 토큰 버킷과 동시 요청 상한을 적용하고 초과 시 `429` + `Retry-After`(S10).

### Phase 2 — 접근 번들(Access Bundles), 권한 위임(Delegation) 및 3-Legged OAuth 연동
1. **접근 번들 (`ce_av_access_bundles`)**:
   - 여러 API 자격 증명·메서드·경로 규칙을 하나의 논리적 묶음으로 정의해 에이전트에 일괄 할당. 번들 멤버 관리 API(`/members`, `/members/available`)를 제공한다(공식 경로, 3.3·4장).
   - **한 번들 안에서 같은 호스트를 덮는 서비스 둘은 만들 수 없다**(호스트 충돌 규칙, `http`·`mcp` 공통).
2. **권한 위임 (`ce_av_delegations`)**:
   - 사용자가 **스코프(`scope: all-members | selected`)·시간 제한(`expiresAt`)·최대 호출 횟수(`maxCalls`)** 조건으로 자신의 권한(개인 자격 증명·OAuth 토큰 포함)을 위임 및 즉시 철회(Revoke).
   - **오케스트레이터 개념**: 세션이 쓸 번들은 세션을 만드는 오케스트레이터가 결정하고 에이전트는 바꿀 수 없다. 오케스트레이터 자격 증명(머신 아이덴티티·사용자 토큰)은 에이전트 환경 밖에 둔다.
3. **3-Legged OAuth 2.0 연동 (`ce_av_oauth_connections`, `ce_av_oauth_user_tokens`)**:
   - GitHub, Slack, Google, Linear 등 외부 OAuth 앱 설정 → 사용자 동의(Authorize → Callback) → Access/Refresh Token KMS 암호화 저장 → 만료 5분 전 자동 Refresh 후 브로커 요청에 자동 주입.
   - **Refresh 규칙(S9)**: 같은 키에 대한 동시 refresh는 하나로 합친다(singleflight). `tokenUrl` 호출에는 연결 시점 SSRF 검사(S2)와 타임아웃·응답 상한(S6)을 적용한다.
   - 머신 아이덴티티는 OAuth 계정을 연결할 수 없으므로 자기 세션에서 멤버 제공 OAuth 서비스는 쓸 수 없다.
4. **에이전트 변수 (`ce_av_variables`) 및 프록시(`ce_av_proxies`, 프록시별 CA)**:
   - 비비밀 설정 변수(기본 모델명, 엔드포인트 URL 등) 관리. 프록시는 CE 자체 엔티티(`ce_av_proxies`: 토큰 해시, 프록시별 CA와 KMS 암호화 키, 지문, 하트비트, 상태)이며 **프로젝트당 최대 10개**, 3회 하트비트 누락 시 `Unreachable`이다. 토큰 회전·폐기와 CA 규칙은 10.3·4장을 따른다.

### Phase 3 — 스킬(Skills), Pre/Post 훅(Hooks) 및 세션 감사 로그
1. **스킬 레지스트리 및 자격 증명 무노출 실행 (`ce_av_skills`)**:
   - 에이전트가 호출할 수 있는 도구/엔드포인트의 JSON Schema 입력 정의, 위험도 등급(`low` | `medium` | `high`), 승인 필요 여부 등록. (우리 `ce_av_skills`는 서버 저장 호출 템플릿이며 공식 `ai-skills`의 SKILL.md 지침 문서와는 이름만 같은 별개다.)
   - `POST /api/v1/ce/agent-vault/proxy/skills/:skillName/execute` (및 v4)로 에이전트가 인자(`args`)만 전달하면, 서버가 연결된 자격 증명과 프로젝트 변수(`{{credential.password}}`, `{{credential.username}}`, `{{var.KEY}}`)를 서버 측에서만 치환·주입한다. **치환 표면(`path|query|header|body`)을 스킬 정의에 선언**하며 표면별로 인코딩한다: path는 PathEscape, query는 QueryEscape, JSON/form 본문은 형식별 인코딩, **헤더 값의 CR/LF는 거부**(S8). 응답 내 유출된 패스워드는 자동 마스킹한다.
2. **실시간 가드레일 훅 (`ce_av_hooks`)**:
   - **Pre-Request Hook**: 요청 본문/헤더 내 PII·시크릿 패턴 탐지 및 차단/마스킹. 고위험 작업 시 공용 승인 모듈 연동(`hookType:"approval"`, Phase 3-4) 또는 외부 Webhook 검증.
   - **Post-Response Hook**: 업스트림 응답 내 민감 정보/주입 자격 증명 마스킹 및 크기 제한.
   - **Webhook 훅 프로토콜(R10, S4)**: 프록시가 **서명된 요청 설명**을 훅 서버로 보내고 서버는 **3초 안에** 명시적 `allow`/`deny`로 답한다. 응답이 없거나 해석 불가·타임아웃이면 **거부(fail-closed)**. 서명은 Standard Webhooks(`webhook-id`, `webhook-timestamp`, `webhook-signature` = `v1,base64(HMAC-SHA256(secret, "{id}.{ts}.{body}"))`)를 따르고 서명 비밀은 KMS 암호화 저장한다. 훅 URL은 `https://`만, 사용자명·비밀번호·쿼리·프래그먼트 금지, 호출에 연결 시점 SSRF 검사(S2)를 적용하며 로그에는 `scheme://host`만 남긴다. 요청 본문 prefix와 응답 크기에 상한을 둔다(공식 hook.go 기준: 요청 본문 prefix 최대 1 MiB, 응답 최대 64 KiB, 초과 시 거부). 훅 서버는 자격 증명을 받지 않는다.
   - **로그 레코드 필드 구현(2026-12-11)**: 세션 로그에 `host`, `port`, `path`(쿼리 제외) 컬럼을 추가하고 저장 때 `targetUrl`에서 도출한다(`parseLogTarget`). `targetUrl` 삭제, `ts`/`seq`/`proxyId`/`service`/`accessBundle`은 청크 형식 개편(프록시 엔티티) 때 처리한다. `decision`은 이미 소문자다.
   - **PAM 감사 조회 범위 보류(2026-12-11)**: 폴더/계정 `admin`·`auditor` 범위 조회는 플랫폼 공용 감사 조회와 이벤트의 폴더·계정 식별자가 필요하며 PAM 계정 모델에 `folderId`를 추가하지 않기로 한 결정과 충돌하므로 모델 결정 후 진행한다.
   - **서명 비밀 저장 구현(2026-12-11)**: 쓰기 시 `config.signingSecret`을 조직 KMS로 암호화해 `config.encryptedSigningSecret`(base64)에 저장하고 평문은 버린다. 목록·생성·수정 응답은 비밀 대신 `config.hasSigningSecret`만 반환한다. 수정에서 비밀을 생략하면 기존 암호문을 유지한다. 브로커는 호출 때 복호화하며 이전 평문 `signingSecret`도 읽는다(저장된 평문은 훅을 다시 저장할 때 암호화로 바뀐다). 별도 컬럼·마이그레이션은 서비스당 `hookId` 개편 때 함께 정한다.
   - **훅 범위(공식 hook 계약)**: 훅은 `methods`, `paths`, `tools`로 적용 범위를 좁힐 수 있다. method override 헤더·`_method`·폼 POST는 해당 메서드로 간주하는 보수적 매칭을 한다. 자체 정책(트래픽 정책, 메서드/경로, 허용 도구)을 **먼저** 평가하고 위반 시 훅을 호출하지 않는다. 변경은 다음 호출부터 적용된다.
2a. **MCP 서버 서비스 유형 (`serviceType:"mcp"`, 에이전트가 원격 MCP 서버를 자격 증명 없이 사용)**:
   - 전송은 **Streamable HTTP**(기본) 또는 **SSE**, 서버 URL은 `https://`만 허용하며 사용자명·비밀번호·쿼리·프래그먼트 금지. 서비스는 서버 URL **호스트 전체**를 덮는다(기본 포트 443 외 포트를 쓰면 그 포트만).
   - 자격 증명: OAuth(공급자가 refresh token을 주면 만료 전 갱신, 안 주면 재승인), OAuth 변수, Bearer 토큰(헤더 이름·접두 변경 가능). **멤버 제공(Member provided)** 모드는 세션을 만든 멤버의 자격 증명을 쓰고, 머신 아이덴티티가 *사용자 대신*(`onBehalfOf`) 만든 세션은 그 사용자의 자격 증명을 쓰며 설정 전에는 요청을 거부한다.
   - **허용 도구(Allowed tools)**: 기본은 서버의 모든 도구 허용이며 선택 도구만 허용하도록 제한할 수 있다. 프록시되는 JSON `POST` 본문을 **직접 JSON-RPC로 파싱**해 `method === "tools/call"`이면 `params.name`을 허용 목록과 비교하고 밖이면 업스트림 호출 전에 거부한다(배치 배열은 모든 요소를 검사하고 하나라도 밖이면 전체 거부). 읽을 수 없는 본문(압축, UTF-8 아님, 잘못된 JSON, POST 아님)은 400, 본문이 32 MiB를 넘으면 413. 훅은 서비스당 하나이며 특정 도구에만 적용할 수 있다.
   - 사용자 지정 헤더(조직 ID 등)가 자격 증명 헤더나 프록시가 직접 설정하는 헤더(`Host`, `Content-Length` 등)와 같은 이름이면 저장을 거부한다.
   - 세션 로그에는 `serviceType:"mcp"`와 `mcp` 호출 목록을 남긴다.
3. **세션 단위 호출 감사 로그 (`ce_av_sessions`, `ce_av_session_logs`)**:
   - 세션별 브로커 호출 체인을 **공식 형식 레코드** `ts / seq / proxyId / method / host / port / path / status / decision / service / accessBundle`(MCP이면 `serviceType:"mcp"`와 `mcp` 객체)로 기록하고 필터 검색 UI를 제공한다. **`targetUrl`은 저장하지 않으며 쿼리 문자열은 저장하지 않는다**(S7; `query_param` 인증 키가 로그에 남지 않게 함). `decision`은 소문자 `brokered|passthrough|blocked|error|discovery|skills`이며 UI는 `discovery`·`skills`를 **Passthrough**로 묶어 표시한다. `credentialId`는 로그에 키 이름 수준(자격 증명 키 이름)만 남긴다.
   - 청크 단위(암호화 배치) 저장·조회와 `nextCursor` 페이지네이션. 청크 메타는 `chunkId`, `ciphertextSha256`, `recordCount`, `decisionCounts`, `llmUsage`를 가진다. 세션 resolve 정보에 `session.actor / onBehalfOf / metadata`를 포함한다. 공식은 프록시가 클라이언트 측에서 암호화(AES-256-GCM, AAD `SHA256("sessionID|chunkID|v1")`)하지만 CE는 서버 직접 브로커링이므로 **조직 KMS 암호화**를 유지한다.
   - **기본 보존 30일**(외부 스토리지에서만 더 길게). 읽기 실패 오류 코드는 `AgentVaultSessionLogStorageUnavailable`이며 메시지에 이유를 담는다.
   - **구현 상태(2026-12-11)**: `GET .../session-logs`는 `limit`(1~500)·`cursor` 쿼리와 `{ logs, nextCursor }` 응답으로 키셋 페이지네이션(`createdAt, id` 내림차순, `agent-vault-ce-log-cursor.ts`)을 지원한다. 잘못된 커서는 400. `AgentVaultSessionLogStorageUnavailable`은 외부 스토리지에서 로그를 읽는 경로가 생기는 OQ-024(로그 오프로드)와 함께 넣는다(현재 로그는 DB에서만 읽는다).
4. **승인 훅 (`hookType:"approval"`)**: 공용 승인 모듈의 `TApprovalResource` 유형 `ce-agent-vault-request`로 구현한다(R5). 매칭되면 브로커는 업스트림을 호출하지 않고 승인 요청을 생성한 뒤 `202 Accepted`(`{ status: "pending_approval", approvalRequestId, pollUrl }`)를 반환하고, 승인 후 에이전트가 `X-Agent-Vault-Approval-Id: <id>`로 재요청하면 **1회성**으로 실행을 허용한다. 만료는 `expireOverdueRequests`(전용 크론 없음). `postApprovalRoutine`은 던지지 않으며 실패는 감사 로그와 `notifyApprovedActionFailed`로 알린다.
   - **구현 상태(2026-12-11)**: `services/agent-vault-ce-approval/`에 리소스·서비스 구현. 정책은 훅 ID에 묶이고(`conditions.hookId`) 정책이 없으면 fail-closed(403). 요청 지문(세션·자격 증명·메서드·URL·본문 SHA-256)에 묶인 그랜트를 승인 시 발급하며 재요청 시 한 번만 소비한다. 경로: 정책 `/api/v1|v4/ce/agent-vault-approval/projects/:projectId/policies`, 상태 조회 `/api/v4/ce/agent-vault/approvals/:requestId`, 승인·거절은 공용 `/api/v1/approval-policies/ce-agent-vault-request/...`. 미구현: 훅 편집기·정책 UI(v3/v4), 자동 승인·Slack DM.

### Phase 4 — LLM·브로커 사용량 계량, 쿼터 통제 및 이상 탐지
1. **브로커 요청 및 LLM 토큰 사용량 계량 (`ce_av_usage_records`)**:
   - 모든 브로커 호출 건수(`brokered_requests`) 집계. OpenAI / Anthropic / Gemini 호환 업스트림 응답의 `usage`를 자동 파싱하여 에이전트·모델·프로젝트별 토큰 수 및 추정 비용(USD) 누적. 사용량 보고는 쿼터/세션 로그와 분리된 집계로만 사용한다.
2. **쿼터 및 레이트 리밋 (`ce_av_quotas`)**:
   - 에이전트/번들/프로젝트별 분당 요청 수(RPM), 일일/월간 최대 요청 수, 최대 토큰/비용 한도. 한도 초과 시 브로커가 `429`로 차단한다. 레이트 리밋은 `(actor, project)` 단위 `429` + `Retry-After`(S10).
   - **쿼터 알림**: `agent-vault.quota` Alert Provider(Event 트리거)로 발송한다(R4). 임계치(80%/100%)를 **넘는 순간 1회**(이전 값 < 임계치 ≤ 현재 값) 이벤트를 발행하고, 쿼터 상향/삭제 후 새 한도 기준으로 다시 발화한다. Redis Dedup 키와 전용 큐, `alertWebhookUrl` 컬럼은 두지 않는다. 쿼터·자격 증명 삭제 시 `alertService.deleteAlertsForDeletedResource`로 알림을 정리한다.
   - **백그라운드 스케줄러**: 8.7을 따른다(`ce-av-session-cleanup`, `ce-av-oauth-refresh`, `ce-av-logs-and-usage-retention-sweep`; Cron Manager 규칙).
   - **로컬 프록시/CLI 래퍼 (`tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs`)**: 무의존성 CLI:
     - `list`: 프로젝트 자격 증명·번들·스킬 조회
     - `exec --credential <slug> --method <M> --path <P> [--body <json>]`: 브로커 프록시 단발 호출
     - `skill --name <skillName> [--args <json>] [--body <template>]`: 등록된 스킬 호출
     - `serve --credential <slug> [--port <n>]`: 로컬 HTTP **리버스** 브로커 서버(기존 `OPENAI_BASE_URL` 방식). 기본 포트는 현행 값 유지
     - `serve --mode forward ...`: 포워드 프록시(10장). 기본 포트 17323
     - `connect`: DB/SSH(10.7). `session create|list|revoke`: 8.6-2
3. **사용량 대시보드 및 알림**: 기간별 브로커 호출 추이, 상위 에이전트/도구, LLM 토큰·비용 차트 및 80%/100% 임계치 도달 시 Alert 채널(이메일, Slack, 웹훅, PagerDuty) 알림.

---

## 3. 데이터 모델 (Phase별 마이그레이션 계획)

> 아래는 기존 마이그레이션(`2026121*`) 기준 구조와 재설계로 인한 **추가·변경·삭제**를 함께 적는다. 모든 신규 마이그레이션은 `down`을 포함하고, 컬럼 삭제·테이블 변경은 `upgrade-impact`(`database`) 조각을 함께 추가한다.

- **Phase 1 (`20261210010000_ce-agent-vault-core.ts`, 기존)**:
  - `ce_av_credentials` (`id`, `projectId`, `orgId`, `name`, `slug`, `credentialType` `bearer|basic|passthrough|ssh-key`, `encryptedPayload` bytea, `allowedHosts` jsonb, `allowedMethods` jsonb, `allowedPathPatterns` jsonb, `allowPrivateNetwork`, `timestamps`)
    - **삭제**: `authType`(6종, 부가 속성으로 이동). **추가**: 주입 위치·이름 등 부가 속성, 서비스 유형(`http|mcp|postgres|mysql|ssh`), `transport`(`streamable-http|sse`, mcp), `allowedTools` jsonb(mcp), `trafficPolicy`(`any-host|service-hosts`, 기본 `service-hosts`), 치환 표면 선언, 번들 내 호스트 유일성 제약(마이그레이션 `..._ce-av-mcp-service-type.ts`, 09 §3). `postgres|mysql|ssh`는 HTTP 서비스와 같은 정의 모델이며 번들 멤버십이 권한이다.
  - `ce_av_personal_values` (`id`, `credentialId`, `userId`, `encryptedPayload` bytea, `timestamps`, UNIQUE `(credentialId, userId)`)
  - `ce_av_sessions` (`id`, `projectId`, `orgId`, `actorType`, `actorId`, `tokenPrefix`, `tokenHash` UNIQUE, `expiresAt`, `revokedAt`, `lastUsedAt`, `timestamps`)
    - **삭제**: `bundleIds`(다중). **추가**: `label`, `metadata` jsonb, `onBehalfOf`(userId), 단일 `accessBundle` 참조 **또는** 인라인 `services` jsonb(공식 형태, 둘 중 하나). 다중 번들 요구는 번들 병합으로 해결한다. `status`(`active|revoked|expired`)는 `revokedAt`/`expiresAt`에서 도출한다.
- **Phase 2 (`20261210020000_ce-agent-vault-bundles-oauth.ts`, 기존)**:
  - `ce_av_access_bundles` (`id`, `projectId`, `name`, `description`, `rules` jsonb, `timestamps`) + 멤버십(`user|machineIdentity|group`)
  - `ce_av_delegations` (`id`, `projectId`, `delegatorUserId`, `bundleId`, `scope` `all-members|selected`, `userIds`/`groupIds`(selected), `maxCalls`(CE 확장), `usedCalls`, `expiresAt`, `revokedAt`, `timestamps`) — 공식 `scope` 모델을 따르고 `maxCalls`만 CE 확장 필드로 유지(기존 `delegateeIdentityId` 단일 구조는 `selected`의 대상 목록으로 대체)
  - `ce_av_oauth_connections`, `ce_av_oauth_user_tokens`, `ce_av_variables`
  - **`ce_av_proxies` (신규, 기존 프로젝트 단위 `ce_av_proxy_cas`를 대체)**: `id`, `projectId`, `name`, `description`, `tokenHash` UNIQUE, `tokenPrefix`, `encryptedCaPrivateKey`(조직 KMS), `caCertificate`, `caFingerprint`, `caNotAfter`, `config` jsonb(`trafficPolicy`, `allowedHosts`/Exceptions, `pollInterval`), `lastHeartbeatAt`, `status`(`active|unreachable|revoked`), `timestamps`. 프로젝트당 최대 10개(서비스 계층 검증). `ce_av_proxy_cas`는 데이터 이관 없이 제거(외부 배포 없음).
- **Phase 3 (`20261210030000_ce-agent-vault-governance.ts`, 기존)**:
  - `ce_av_skills` (`id`, `projectId`, `name`, `credentialId`, `method`, `pathTemplate`, `inputSchema` jsonb, `riskLevel`, `requireApproval`, `timestamps`) + **추가**: 치환 표면 선언
  - `ce_av_hooks` (`id`, `projectId`, `name`, `hookType` `'pii_redact'|'regex_block'|'webhook'|'approval'`, `config` jsonb, `isActive`, `timestamps`) — **훅은 서비스당 하나**(공식): 서비스 쪽에 `hookId` 단일 참조를 두고 하나의 훅을 여러 서비스가 쓸 수 있다. **삭제**: `priority`, 다중 훅 체인(`stage` 구분은 훅 정의 내부 `config`로 이동 여부를 구현 시 확인). **추가**: `methods`/`paths`/`tools` 범위, 웹훅 서명 비밀(KMS 암호화). 기존 데이터 이관은 불필요(외부 배포 없음).
  - `ce_av_session_logs` (`id`, `sessionId`, `projectId`, `orgId`, `credentialId`, `method`, `statusCode`, `latencyMs`, `decision`, `hookNotes`, `createdAt`, `storageBackend`, `storageUri`)
    - **삭제**: `targetUrl`(S7). **추가/변경**: 공식 레코드 필드 `host`, `port`, `path`(쿼리 제외), `service`, `accessBundle`, `serviceType`, `mcp`, 청크 메타. 로그 청크 저장 형식과 보존 30일은 마이그레이션 `..._ce-av-log-chunks.ts`(09 §3)에서 처리. `(projectId, createdAt DESC)` 인덱스를 둔다.
- **Phase 4 (`20261210040000_ce-agent-vault-metering.ts`, 기존)**:
  - `ce_av_quotas` (`id`, `projectId`, `scopeType`, `scopeId`, `rpmLimit`, `dailyRequestLimit`, `monthlyTokenLimit`, `monthlyCostCentsLimit`, `timestamps`)
  - `ce_av_usage_records` (`id`, `projectId`, `orgId`, `sessionId`, `credentialId`, `provider`, `model`, `promptTokens`, `completionTokens`, `totalTokens`, `estimatedCostMicroUsd`, `createdAt`)
- **세션 로그 스토리지 (`20261210090000_ce-agent-vault-s3-logs.ts`, 기존) → 재설계 마이그레이션 `..._ce-object-storage-refs.ts`**:
  - `ce_av_session_log_storage`에서 **삭제**: `s3Bucket`/`s3Region`/`s3Endpoint`/`s3ForcePathStyle`/`encryptedS3Credentials`/`alertWebhookUrl`. **추가**: 저장소 종류(`db|default|external|s3-compatible|azure-blob`)와 App Connection ID 참조(`connectionId`), 버킷·접두. 엔드포인트·path-style은 `s3-compatible` App Connection이 소유한다(8.1).
- **승인**: `hookType:"approval"`의 요청·그랜트는 공용 승인 테이블을 쓴다(CE 전용 승인 테이블을 만들지 않음).

---

## 4. API 명세 (공식 `/api/v1/agent-vault/...` 정렬 + `/ce/` 별칭 + v4 미러링)

**경로 정책(OQ-019)**: 세션·접근 번들·위임 REST는 공식 형태를 **주 경로**로 하고, 기존 `/api/v1|v4/ce/agent-vault/projects/:projectId/...`는 **별칭으로 유지**한다. 공식 응답의 일부 필드는 SDK 모델 기준이므로 서버 구현과 다를 수 있다(09 §7.3, 구현 시 대조).

- **세션 (공식 주 경로)**: `POST/GET /api/v1/agent-vault/sessions`, `GET/PATCH /api/v1/agent-vault/sessions/{id}`, `POST /api/v1/agent-vault/sessions/{id}/revoke`. 목록은 `scope=mine|all`, 상태는 `active|revoked|expired`.
  - **생성 요청 필드**: `projectId`, `accessBundle` **또는** 인라인 `services[]`, `ttl`(문자열, 예: `"1h"`; 기존 `ttlMinutes` 정수는 폐기), `label`, `metadata`, `onBehalfOf{ userEmail | userId }`.
  - **응답**: `{ session: { id, projectId, token(생성 시 1회만), expiresAt, accessBundle, services, metadata } }`.
  - 별칭: `GET/POST /api/v1/ce/agent-vault/projects/:projectId/sessions`, `DELETE .../sessions/:id`(= revoke).
- **접근 번들 (공식 주 경로)**: `/api/v1/agent-vault/access-bundles` CRUD, `/{id}/members`(grant/revoke 본문 `{ userIds, machineIdentityIds, groupIds }`), `/members/available`. 별칭: `/api/v1/ce/agent-vault/projects/:projectId/access-bundles`.
- **위임 (공식 주 경로)**: `/api/v1/agent-vault/delegations`(`scope: all-members|selected`). 별칭: `/api/v1/ce/agent-vault/projects/:projectId/delegations`.
- **재시도 안전성(비멱등 호출)**: 세션 생성, 토큰 회전, grant/revoke, 삭제는 공식 SDK도 **재시도하지 않는 호출**이다. **멱등 키는 도입하지 않는다.** 자연 키가 있는 생성(이름·슬러그 등)은 중복 시 `409`를 반환하고, 그 밖의 호출은 재시도 금지임을 API 문서에 명시한다.
- **자격 증명(서비스)·개인값·변수·CA·OAuth**:
  - `GET/POST /api/v1/ce/agent-vault/projects/:projectId/credentials`, `PATCH/DELETE .../credentials/:id`
  - `PUT/DELETE .../credentials/:id/personal-value`
  - `GET/POST/DELETE .../oauth-connections`, `GET .../authorize`, `GET /api/v1/ce/agent-vault/oauth/callback`
  - `GET/POST/PATCH/DELETE .../variables`
- **브로커 실행**: `POST /api/v1/ce/agent-vault/proxy/execute`, `ALL /api/v1/ce/agent-vault/proxy/:credentialSlug/*`, `POST /api/v1/ce/agent-vault/proxy/skills/:skillName/execute`(인증: `Authorization: Bearer av_sess_...`). **`POST .../proxy/mcp`는 제거**한다(MCP 서버 서비스 유형은 위 프록시 경로로 도달).
- **스킬·훅·세션 로그·스토리지**: `GET/POST/PATCH/DELETE .../skills`, `.../hooks`, `GET .../session-logs`(커서 `nextCursor`), `GET .../session-logs/:logId/payload`(스토리지 설정에 따라 서명 링크 또는 복호화 반환), `GET/PUT .../session-log-storage`, `POST .../session-log-storage/test`(버킷 존재·쓰기 검증).
- **사용량·쿼터**: `GET/PUT/DELETE .../quotas`, `GET .../usage/summary?days=7|30|90`.
- **프록시 관리 (공식 경로 모양, CE 계약; `/api/v1/agent-vault/proxies...`, `/ce/` 별칭 동일)**:
  - `POST/GET /proxies`(프로젝트당 10개 초과 생성 시 `409`), `GET/PATCH/DELETE /proxies/{id}`, `POST /proxies/{id}/rotate-token`(토큰 1회 표시, CA 재생성 포함), `POST /proxies/{id}/revoke`, `GET /proxies/{id}/ca`(인증서+SHA-256 지문).
- **프록시 데이터 플레인 (프록시 토큰 `Authorization: Bearer avp_...`으로 인증, CE 계약)**:
  - `POST /proxy-runtime/bootstrap` → `{ proxyId, name, config{ trafficPolicy, allowedHosts, pollInterval }, rootCa{ certificate, privateKey } }`(프록시 토큰 본인에게만, 개인키는 이 응답에서만 전달).
  - `POST /proxy-runtime/heartbeat` → 상태 갱신(3회 누락 시 `Unreachable`).
  - `POST /proxy-runtime/resolve`(본문: 세션 토큰) → `{ sessionId, expiresAt, services[], sessionLogs, session{ actor, onBehalfOf, metadata } }`. 같은 프로젝트의 세션만 해석하며 폐기·만료 세션은 거부.
  - `POST /proxy-runtime/usage`(LLM 토큰 사용량 보고), `POST /proxy-runtime/sessions/{id}/logs/chunks`(로그 청크; 청크 메타 `chunkId`, `ciphertextSha256`, `recordCount`, `decisionCounts`, `llmUsage`; 서버가 조직 KMS로 암호화 보관). 경로 접두(`proxy-runtime`)와 필드 세부는 CE 계약이며 구현 시 확정한다.
  - 프록시 `GET /_agent-vault/ca`는 10.4.
- 관리·조회·프록시 엔드포인트는 모두 `/api/v4/ce/agent-vault/...`에도 미러링(별칭 포함).
- **오류 코드**: 잘못된 입력/스킬 필수 인자 누락 `400`, 세션 미인증 `401`, SSRF/번들/훅/승인/트래픽 정책 차단 `403`, 리소스 미존재 `404`, 중복/재시도 충돌 `409`, 본문 크기 초과 `413`, 쿼터·위임 한도·레이트 리밋 `429`(`Retry-After`), 업스트림/백엔드 도달 불가 `502`.

---

## 5. 백엔드 모듈 구조

- `backend/src/services/agent-vault-ce/`
  - `agent-vault-ce-types.ts`, `agent-vault-ce-fns.ts` (호스트/경로 glob 매칭, **연결 시점 IP 판정 함수**, 헤더 strip/inject, 응답 시크릿 에코 마스킹, PII/정규식 훅 평가, 치환·인코딩/CRLF 가드, LLM `usage` 파서 및 비용 계산, CSV 리포트 순수 함수)
  - `agent-vault-ce-dal.ts` (CRUD)
  - `agent-vault-ce-service.ts` (Phase 1-4 오케스트레이션: KMS 볼팅·개인값·번들·위임·3-Legged OAuth·변수·Proxy CA·스킬·훅·브로커·사용량/쿼터·감사 리포트). 감사는 `auditLogRecorderService.record`, 부수 효과는 아웃박스, 알림은 Alert Provider를 호출한다.
  - `agent-vault-ce-scheduler.ts` (`ce-av-session-cleanup`, `ce-av-oauth-refresh`, `ce-av-logs-and-usage-retention-sweep` — 틱은 대상만 고르고 프로젝트별 작업은 분산)
  - `agent-vault-ce-mcp-s3-fns.ts`: **`mcp`를 뺀 이름으로 변경**하고 S3 관련 함수만 남긴다(MCP 엔드포인트 제거에 따름, 09 R11-6). 세션 로그 외부 저장은 공용 `services/object-storage`로 이전하며 자체 S3 클라이언트는 제거한다.
- `backend/src/services/alert/providers/agent-vault-quota-alert-provider.ts` (신규, `agent-vault.quota`)
- 프록시 엔티티·데이터 플레인(`ce_av_proxies`, `bootstrap/heartbeat/resolve/usage/log chunks`)은 `agent-vault-ce-service.ts`/`-dal.ts`/라우터에 추가하고 파일이 커지면 `agent-vault-ce-proxy-*.ts`로 분리(구현 시 결정). 하트비트 `Unreachable` 판정은 읽기 시점 비교(`lastHeartbeatAt`)로 하며 별도 크론을 두지 않는다.
- `backend/src/server/routes/ce/agent-vault-ce-router.ts` (v1 & v4 & 공식 경로 정렬 + `/ce/` 별칭 등록)
- `tools/agent-vault-ce-cli/` (`agent-vault-ce-cli.mjs` + `agent-vault-ce-cli.test.mjs`)

---

## 6. 프론트엔드 설계 (v3 & v4 패리티 + `en`/`ko` i18n)

- API 훅: `frontend/src/hooks/api/agentVaultCe/index.ts`
- v4 어댑터: `frontend/src/pages/v4/data/agent-vault/` (`contract.ts`, `live.ts`, `demo.ts`) — 훅/API 타입을 바꾸면 세 파일도 함께 갱신한다.
- 페이지 구성 (`/organizations/$orgId/projects/agent-vault/$projectId/...` 및 v4 대응 경로):
  - **Services (`AgentVaultServicesPage`)**: 서비스 유형(`http|mcp|postgres|mysql|ssh`) 선택, 자격 증명 CRUD, 허용 호스트·메서드·경로·`trafficPolicy`·SSRF(`allowPrivateNetwork`) 설정, MCP 서비스(전송, 허용 도구), 개인 오버라이드 입력, 3-Legged OAuth 연결·동의 버튼.
  - **Access Bundles**: 접근 번들 구성기, 멤버(`user|machineIdentity|group`) 관리, 규칙 편집, 상세 페이지.
  - **Sessions**: 세션 발급(`ttl` 문자열, `label`, `metadata`, `onBehalfOf`, 번들 또는 인라인 서비스)/철회, 상태 필터(`active|revoked|expired`, `scope=mine|all`), 토큰은 생성 직후 1회만 표시, 실시간 브로커 테스트 콘솔.
  - **Skills**: 스킬 레지스트리, JSON Schema·위험도·치환 표면 선언.
  - **Hooks**: Pre/Post 훅(`pii_redact`, `regex_block`, `webhook`, `approval`) 편집기, `methods/paths/tools` 범위, 웹훅 URL 검증 안내.
  - **Variables**: 비비밀 변수 CRUD.
  - **Proxies**: 프록시 CA 발급/지문 표시/회전 영향 안내, `agent-vault-ce-cli serve --mode forward` 연동 가이드, 지문 핀(`--ca-fingerprint`) 안내.
  - **Audit Logs & Usage**: 세션 로그(차단/마스킹/Passthrough 배지, 커서 페이지네이션), CSV/JSON 리포트, 사용량 대시보드, 쿼터 설정.
  - **Access Control**: 위임(`scope`, `maxCalls`, `expiresAt`) 발급/철회.
  - **Settings**: 프로젝트 기본 쿼터·SSRF 정책, **세션 로그 스토리지**(8.1).
- 모든 UI 문자열은 `ce.agentVault.*` 키로 `en` 및 `ko` 번역 리소스 동시 반영(리소스 파일 경로는 §11에서 미확인으로 표시).

---

## 7. 테스트 및 검증 계획

- **단위 테스트 (Vitest)**: `agent-vault-ce-fns.test.ts`(연결 시점 IP 판정, 호스트/경로 glob·와일드카드, 헤더 strip/inject, 응답 시크릿 마스킹, PII 마스킹, 치환·CRLF, LLM 토큰/비용), `agent-vault-ce-service.test.ts`, `agent-vault-ce-router.test.ts`(경로 정렬·별칭), 9장 S1~S10 전용 테스트(9.2).
- **통합 테스트**: 아웃박스 소비자 컨트랙트(`Retry` → `isFinalAttempt` DB 폴백, 멱등), 쿼터 임계치 정확히 1회 발화, 스토리지 저장 시 버킷 검증 실패면 미저장, 공식 SDK 경로 호환(세션 생성/조회/회수).
- **실전 통합 & Playwright E2E (`e2e/tests/ce-agent-vault.spec.ts`)**: 로컬 Mock 업스트림 API + Mock OpenAI-호환 LLM 서버 + Mock 웹훅 서버:
  - Phase 1: 서비스 생성 → 세션 발급 → 브로커 호출 시 실제 API 키 자동 주입, 에코 마스킹, 미허용 호스트/메서드 `403`, **`allowedHosts` 빈 서비스 거부**, 리다이렉트 3xx 비추종 + 스크린샷.
  - Phase 2: Access Bundle + Delegation(최대 2회) + 3-Legged OAuth 자동 주입 + 스크린샷.
  - Phase 3: Pre-Hook(PII 마스킹/금지 패턴 차단), **웹훅 fail-closed(타임아웃·비정상 응답 시 403)**, 세션 로그에 쿼리 문자열이 없음, Session Logs UI 확인 + 스크린샷.
  - Phase 4: Mock LLM `usage` 계량, 쿼터 초과 `429`, 임계치 알림 1회, Usage 대시보드 + 스크린샷.
  - **포워드 프록시 E2E**: 10.12.
  - **결정 반영 테스트**: 세션 `accessBundle`/인라인 `services[]` 상호 배타와 `bundleIds` 거부, 위임 `scope`(`all-members|selected`)와 `maxCalls`, 서비스당 훅 1개 제약, 자격 증명 유형 4종 검증, 자연 키 중복 생성 `409`, 프로젝트당 프록시 11번째 생성 `409`, 프록시 토큰 회전 시 CA 재생성·구 토큰 거부, 하트비트 3회 누락 시 `Unreachable`, `resolve`가 다른 프로젝트 세션 거부, `postgres|mysql|ssh` 서비스의 번들 멤버십 권한과 문(statement)/명령 단위 로그(행 데이터 미기록).

---

## 8. 프론트엔드 및 운영 보완 명세

### 8.1 Session Logs 외부 저장 (공용 `object-storage` 모듈, R6)
- **구조 변경**: S3 자격 증명·`alertWebhookUrl` 컬럼을 두지 않는다. 세션 로그는 `object-storage` 네임스페이스 `sessions/{sessionId}/logs/{file}`에 저장하고(레코드 우선 경로, 부팅 시 충돌 검사), 저장소 종류와 App Connection 참조만 `ce_av_session_log_storage`에 둔다.
- **저장소 종류**: `db`(CE 기본값), `default`(인스턴스 버킷, `OBJECT_STORAGE_S3_*` 미설정이면 사용 불가), `external`(AWS App Connection), `s3-compatible`(MinIO, GCS 상호운용 HMAC; 엔드포인트·path-style은 S3 호환 App Connection이 소유), `azure-blob`(기존 `azure-blob-storage` 연결 재사용). 이 이름을 UI·API·문서에서 일관되게 쓴다(OQ-015, 09 R6-확장). 공유 모듈 확장은 구현 순서상 (1) `IObjectStore` 일반화 + `s3-compatible` → (2) AV 세션 로그 이전 → (3) `azure-blob`이며, 확장 전에는 `db`, `default`, `external`만 쓴다. **GCS 네이티브는 이번 범위가 아니다.**
- **AWS 연결은 Assume Role**(권장)이며 **ExternalId는 프로젝트 ID**를 보낸다.
- **저장 시 검증**: 버킷 존재와 쓰기 권한을 확인하고 실패하면 설정을 저장하지 않는다. 브라우저가 직접 읽지 못하면 저장 후 CORS 경고와 복사 가능한 CORS 규칙을 표시한다. **사용 중인 연결은 삭제할 수 없고** 사용 해제 후에만 삭제한다.
- **업로드 전 조직 KMS 암호화**를 유지한다(`.enc`). 로그 상세 다운로드는 **서명 링크(5분 만료)**로 브라우저에 직접 제공한다(서버가 복호화 프록시 역할을 하지 않는 경로를 우선; DB 저장 로그는 서버 복호화 반환).
- **보존**: 기본 30일. 외부 스토리지는 모듈이 붙이는 보존 태그(`default`만) 또는 버킷 수명 주기를 쓰고, `s3-compatible`이 태그를 거부하면 태그 없이 저장하고 수명 주기 안내를 표시한다. DB 저장 행의 보존 정리는 크론(8.7)으로 유지한다.
- **업로드는 아웃박스**: 8.7-1.
- **API**: 4장의 `session-log-storage`, `session-log-storage/test`, `session-logs/:logId/payload`(v1 & v4).
- **프론트엔드**: v3 `AgentVaultSettingsPage/components/SessionLogSection.tsx`, v4 `AgentVaultSettingsPage/session-logs/session-logs.tsx`를 연결 선택(App Connection), 버킷·접두, 연결 테스트, CORS 안내 UI로 교체한다.

### 8.2 프론트엔드 훅·CRUD·세부 폼 및 미연동 페이지 완비
1. **훅 (`frontend/src/hooks/api/agentVaultCe/index.ts`)**: `useUpdateCeAvCredential`, `useDeleteCeAvPersonalValue`, `useUpdateCeAvAccessBundle`, `useUpdateCeAvSkill`, `useUpdateCeAvHook`, `useDeleteCeAvQuota`, `useCeAvSessionLogStorage`/`useUpsertCeAvSessionLogStorage`/`useTestCeAvSessionLogStorage`. 세션·번들·위임 훅은 공식 경로와 새 필드(`ttl`, `label`, `metadata`, `onBehalfOf`, 멤버 유형)에 맞춘다.
2. **리소스별 전체 필드 입력·수정(`PATCH`) UI**:
   - **Credentials/Services**: 서비스 유형·자격 증명 유형(`bearer|basic|passthrough|ssh-key`)별 전용 입력과 부가 속성(주입 위치·이름, OAuth, 변수 참조), `allowedMethods`(다중 체크박스), `allowedPathPatterns`(glob 편집기, `**` 금지 검증), `trafficPolicy`, 수정 모달. v4 `ce-agent-vault-panel.tsx`에도 동일하게 인증 타입 선택, SSRF 정책, Personal Value 저장/삭제, 3-Legged OAuth 연결·Authorize·삭제 UI.
   - **Access Bundles**: 다중 규칙(`+ Add Rule`, `credentialId`, `methods[]`, `pathPatterns[]`) 구성기, `PATCH` 편집, 멤버 관리.
   - **Skills**: HTTP `method` 선택, `inputSchema` JSON 검증, `requireApproval`, `riskLevel`, 치환 표면 선언, `PATCH` 편집.
   - **Hooks**: 훅 유형 선택, `isActive`, 범위(`methods/paths/tools`), 웹훅 URL 제약 검증, `PATCH` 편집. 서비스 편집 화면에서 서비스당 훅 하나를 선택(`priority` 없음).
   - **Sessions(v3/v4)**: `ttl`, `label`, `metadata`, `onBehalfOf`, 번들 선택 또는 인라인 서비스, **Live Broker Test Console**.
   - **Proxies**: 프록시 생성·삭제(프로젝트당 최대 10개), 토큰 1회 표시·회전·폐기, 상태(`active|unreachable|revoked`)와 마지막 하트비트, CA `.pem` 다운로드(`infisical-av-proxy-ca-<id>.pem`), SHA-256 지문 표시, 회전 영향 안내, `agent-vault-ce-cli` 연동 가이드.
3. **Access Bundle Detail & OAuth Callback 페이지 (v3 & v4)**: 번들 상세(규칙 추가/수정/삭제, 연결 세션 목록, 멤버), OAuth 콜백(`code`/`state` → CE `/api/v1/ce/agent-vault/oauth/callback`, 결과 표시 후 Services 복귀).
4. **v4 Audit Logs & Access Control 마운트**: `v4/project/AuditLogsPage/agent-vault/route.tsx`(세션 로그·사용량·쿼터), `v4/project/AccessControlPage/agent-vault/route.tsx`(위임). v3 `CeAvDelegationsSection`: `bundleId` 선택, `scope`, 만료 입력. v3/v4 Audit Logs: `decision`/`method`/키워드 필터, JSON 내보내기(`?format=json`).

### 8.3 사용량 대시보드 차트·모델별 비용 분석 및 스코프별 쿼터·알림
- **API (`GET .../usage/summary?days=7|30|90`)**: `byModel`, 일별 추이 `byDay: Array<{ date, requests, totalTokens, costUsd }>`, `byCredential`.
- **UI (v3 & v4)**: 기간 필터, 일별 추이 차트, 모델별 분석 테이블, 쿼터 편집기(`scopeType` `project|session|bundle`, `rpmLimit`, `dailyRequestLimit`, `monthlyTokenLimit`, `monthlyCostCentsLimit`(USD 입력), 삭제). **알림 설정은 전용 Webhook URL 입력이 아니라 공용 Alert 모듈의 알림 설정(채널·수신자)으로 연결**한다.

### 8.4 v4 어댑터(`useV4Adapter`) 아키텍처 준수 및 `ko` i18n 전면 적용
- `frontend/src/pages/v4/data/agent-vault/{contract,live,demo}.ts`에 모든 쿼리·뮤테이션과 데모 픽스처를 등록하고, `ce-agent-vault-panel.tsx`/`ce-agent-vault-v4-panels.tsx`는 `@app/hooks/api/agentVaultCe`를 직접 임포트하지 않고 `useV4Adapter("agentVault")`만 경유한다.
- `CeAgentVaultSections.tsx`, v4 패널, 상세/콜백/설정 컴포넌트의 모든 문자열을 `ce.agentVault.*` `en`/`ko` 키로 전환한다. 신규 UI(서비스 유형, `trafficPolicy`, 지문·회전 안내, 세션 `onBehalfOf` 등)도 동일.

### 8.5 보완 검증 계획
- **단위 테스트**: `agent-vault-ce-usage.test.ts`(`byDay`/`byModel`/`byCredential`), 스토리지 업로드 소비자 테스트(`agent-vault-ce-s3-logs.test.ts`, 신규; 폴백·멱등), 쿼터 알림 Provider 테스트. (현재 저장소에는 이 파일들이 없다. §11 참조)
- **Playwright E2E 확장**:
  1. 외부 스토리지(S3 호환 RustFS 등 `s3-compatible` 연결) 설정·연결 테스트 → 브로커 호출 → 암호화 저장·서명 링크 다운로드 확인 + 스크린샷(`07-av-s3-session-logs.png`).
  2. Credentials/Bundles/Skills/Hooks `PATCH` UI, Access Bundle Detail, `byModel` 분석, v4 패리티, `ko` 로케일 + 스크린샷(`08-av-usage-charts-and-v4-ko.png`).
  3. 공식 경로 정렬 확인: `/api/v1/agent-vault/sessions` 생성/조회/revoke와 `/ce/` 별칭 동등.

### 8.6 교차 감사 추가 README 기능·CLI 세션·운영 계약
1. **에이전트별 연동 가이드 UI & 스니펫**: Proxies/Sessions 페이지에 **Claude Code, Codex, OpenCode, Custom Agent**별 설정 탭(`OPENAI_BASE_URL`/`ANTHROPIC_BASE_URL`, `HTTPS_PROXY`, CA 변수, 세션 토큰 환경변수, 실행 커맨드)을 제공한다. 포워드 프록시 가이드는 10.2를 따른다.
2. **CLI 세션 발급·목록·폐기**: `session create --project-id <id> --bundle <bundle> [--ttl 1h] [--label <label>] --token <jwt>`(`ttl`은 문자열; 기존 분 정수 `--ttl 60`은 폐기), `session list`, `session revoke`. 오류 출력은 `{"error":{"code","message","next"}}` 규약.
3. **네트워크 경계 HTTPS Forward Proxy(CONNECT)**: **10장으로 이동·대체**(요구사항 전부 10장). 현재 `tools/agent-vault-ce-cli`에는 `CONNECT`, `forward`, `tls.` 코드가 없어 **미구현**이다(09 §7.2).
4. **MCP**: 백엔드 MCP 엔드포인트와 도구 4종 하드코딩(`BUILTIN_AGENT_VAULT_MCP_TOOLS`, `handleMcpJsonRpc`, `skillsToMcpToolList`)을 **제거**한다. MCP는 공식 `@infisical/mcp`(stdio)를 수정 없이 쓰고(OQ-018) `INFISICAL_ENABLED_TOOLS`, `INFISICAL_MASK_SECRET_VALUES`, 줄 단위 JSON 감사 로그(stderr)는 원본 규칙을 그대로 따른다. 구현 과제는 원본이 호출하는 REST 11종(`/api/v4/secrets`, `/api/v1/workspace`, `/api/v1/folders`, universal-auth 로그인)이 CE 백엔드에서 막히지 않는지 **호환 확인 테스트**로 검증하는 것 하나다. Agent Vault·PITR MCP 도구는 만들지 않는다. 원격 HTTP MCP가 필요한 에이전트는 에이전트 쪽 stdio↔HTTP 브리지를 쓴다(OQ-017). 서버는 권한을 강제하지 않으며 강제는 백엔드가 한다.
5. **Pre-Hook `approval` 프로토콜**: Phase 3-4. 대기 만료는 정책의 요청 만료 설정과 `expireOverdueRequests`가 처리(기본 대기 TTL 30분은 승인 정책 `requestExpirationTime`의 기본값으로 이관).
6. **RBAC · 감사 로그 · 폴백 · v4 어댑터**:
   - RBAC: 프로젝트 멤버 조회, `admin`만 서비스/번들/OAuth/스킬/훅/쿼터/스토리지 변경, 프록시/스킬 실행은 유효한 `av_sess_...` Bearer 필수. 거부는 `permission.assert`로 던진다(permission-denied 감사 자동 기록).
   - **감사 로그(R1)**: `auditLogRecorderService.record(actor, { event, projectId })`를 트랜잭션 **커밋 후** 호출하고 실패는 요청을 실패시키지 않는다. 기존 카탈로그의 `AGENT_VAULT_*` 이벤트를 의미가 같으면 재사용하고 `CE_AV_*`는 업스트림에 없는 이벤트(예: 쿼터 초과, 스토리지 설정 변경)만 카탈로그에 스냅샷 타입으로 추가한다. 라우터의 레거시 `createAuditLog` 호출은 수정하는 코드부터 Recorder로 옮긴다.
   - 스토리지 폴백: 외부 업로드는 아웃박스 소비자가 `isFinalAttempt`에서 DB(`storageBackend:"db"`, `hookNotes: "S3 upload failed; fell back to DB"`)로 폴백하고 `Delivered`를 반환한다. 업로드 실패가 브로커 호출을 중단시키지 않는다.
   - `v4/data/agent-vault/{contract,live,demo}.ts` 메서드 목록: Credentials(CRUD+PersonalValue), Sessions(CRUD+Revoke+ProxyExecute), AccessBundles(CRUD+Detail+Members), Delegations(CRUD), OAuthConnections(CRUD+Authorize+Callback), Variables(CRUD), ProxyCa(Get+Generate+Rotate), Skills(CRUD), Hooks(CRUD), SessionLogs(List+Payload+Storage), Quotas(CRUD), UsageSummary(`days`, `byModel`, `byDay`, `byCredential`) 및 데모 픽스처.

### 8.7 백그라운드 스케줄러 및 비동기 처리 (R2·R3, 재정의)
> 기능별 BullMQ 큐와 핸들러 내부 "분산 락"은 두지 않는다. Cron Manager가 파드 간 슬롯 선출과 실행별 redlock으로 정확히 한 번 실행을 보장한다. 크론 틱은 빠르게 끝내고 테넌트(프로젝트)별 작업은 이벤트로 분산한다. 만료 판정은 `expiresAt <= now()` 비교로 구현해 발화 지터에 둔감하게 한다. 크론·소비자 이름은 한번 정하면 바꾸지 않는다(`ce-` 접두 고정).
- **크론 (3종)**: `ce-av-session-cleanup`(만료된 세션·위임 정리), `ce-av-oauth-refresh`(만료 5분 전 OAuth 토큰 갱신, 동일 키 singleflight), `ce-av-logs-and-usage-retention-sweep`(매일 03:00 UTC; 세션 로그 **30일**(연동 외부 오브젝트 포함, 외부 스토리지는 태그/수명 주기), 사용량 레코드 365일(현행 유지)).
- **아웃박스 소비자**:
  1. **세션 로그 업로드**: 이벤트 `ce.agent-vault.session-log.upload-requested.v1`, 멱등 키 `logId`, 업로드 실패 시 `Retry`, `isFinalAttempt`에서 DB 폴백 후 `Delivered`(`hookNotes`와 `logger.warn`). 서드파티를 호출하므로 `runEventsConcurrentlyByKey`(프로젝트 키)로 한 테넌트의 지연이 배치를 막지 않게 한다. 롤백된 쓰기의 이벤트는 남지 않는다.
  2. **쿼터 임계치 알림**: `ce.agent-vault.quota.threshold-crossed.v1`을 `agent-vault.quota` Provider가 소비한다(전용 큐 없음).
- **삭제되는 항목**: `ce-av-s3-log-uploader`(BullMQ), `ce-av-quota-alert-dispatcher`(BullMQ+Redis Dedup), `ce-av-approval-expiry-sweep`(승인 만료는 `expireOverdueRequests`로 흡수).

### 8.8 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- 권한·캐시는 "무효화 호출"이 아니라 **결과(다음 요청부터 0초 지연)** 로 계약한다. Access Control 캐시는 지문 기반으로 자동 갱신되므로 별도 무효화 코드를 두지 않는다.
- **자격 증명(`PATCH`) · Personal Value(`PUT`/`DELETE`) · 변수 저장 직후**: 브로커·스킬 실행은 매 호출마다 DB에서 최신 정책과 KMS 암호화 페이로드를 조회하므로 즉시 반영(세션 재발급 불필요). `payload`가 생략된 `PATCH`는 기존 페이로드를 보존. 자격 증명 삭제 시 해당 호출은 즉시 `404`.
- **세션 폐기 · 위임 철회 직후**: 다음 브로커·스킬 요청(로컬 `serve` 경유 포함)부터 즉시 `403`. 포워드 프록시 경로의 반영 지연은 10.8(poll interval 이내).
- **Access Bundle · Skill · Hook(`PATCH`) 저장 직후**: 활성 세션의 다음 호출부터 새 규칙·스키마·훅 우선순위·활성 상태가 적용.
- **Quota(`PUT`/`DELETE`) 저장 직후**: 한도를 낮춰 이미 초과이면 다음 호출부터 `429`. 한도를 높이거나 삭제하면 즉시 재개되고, 새 한도 기준으로 임계치 이벤트가 다시 발화될 수 있다(Redis Dedup 키 무효화 로직은 없음).
- **Session Log Storage(`PUT`) 저장 직후**: 전환 후 신규 호출부터 새 백엔드가 적용되고 기존 로그 행(`storageBackend`/`storageUri`)은 유지되어 과거 조회·내보내기가 중단되지 않는다. 연결(App Connection) 변경도 저장 시 버킷 검증을 통과해야 한다.

---

## 9. Agent Vault 보안 요구사항 (필수 수정)

> **현황**: S1~S10은 공식 `agent-vault`(`netguard`, `broker`, `mitm`, `oauth`, `ratelimit`)와 대조해 **현재 코드에서 직접 확인된 결함**이며(09 §7.2) 구현 단계의 **필수 수정**이다. 번호는 보안 영향 순이다. 각 항목은 **RED 테스트를 먼저 작성**하고(현재 코드에서 실패 확인), 수정 후 GREEN으로 만든다. 확인되지 않은 부분은 "구현 시 확인"으로 표시한다.

### 9.1 요구사항
| # | 현재 결함 | 필수 수정 요구사항 |
|---|---|---|
| S1 | `fetch`가 리다이렉트를 기본 추종(서비스 코드에 `redirect` 지정 없음). 이동 대상에 SSRF·`allowedHosts` 재검사가 없고 쿼리/커스텀 헤더 인증이 다른 호스트로 샐 수 있음 | `redirect: "manual"`로 3xx를 그대로 반환. 추종 기능을 넣으면 hop마다 SSRF, `allowedHosts`, 자격 증명 재검증 |
| S2 | SSRF 검사가 `dns.lookup` 사전 검사 후 `fetch`가 재resolve(TOCTOU, rebinding). `new URL("http://[::1]/").hostname`이 `[::1]`이라 `net.isIP`가 0(실행 확인), `dns.lookup` 실패를 허용으로 처리하는 경로, `::ffff:7f00:1`(hex mapped)·100.64/10(CGN) 미차단, `startsWith("fc")`가 도메인명에도 걸림 | 연결 시점 검사(undici `Agent`의 `connect.lookup` 또는 소켓 `connect` 훅)에서 **실제 접속 IP** 판정. 대괄호 제거, `Unmap`, 파싱 불가·DNS 실패는 거부(fail-closed). 차단 대역에 100.64/10, `fe80::/10`, `fc00::/7`, `0.0.0.0`, `::` 포함, 메타데이터 주소는 항상 차단. 포워드 프록시 HTTP 포트에도 적용(10.10) |
| S3 | 에이전트 헤더 중 `host/authorization/content-length`만 제거. `x-api-key`처럼 대소문자가 다르면 주입 헤더와 둘 다 남음. `Connection`, `Transfer-Encoding`, `Cookie`, `Proxy-Authorization`, `X-Forwarded-*` 통과 | 주입 헤더 키를 **대소문자 무시로 먼저 제거**, hop-by-hop·`Connection:` 나열 헤더·`Proxy-Authorization`·`Cookie`·`X-Forwarded-*` 제거, **마지막에 주입 헤더 설정**(주입값이 항상 이김) |
| S4 | webhook 훅이 응답 JSON 파싱 실패 시 `allow: true`(fail-open, `resp.json().catch(() => ({ allow: true }))`). 3초 타임아웃·URL 검증 없음 | fail-closed(3초 안에 명시적 `allow`/`deny`가 아니면 거부), 훅 URL에 S2 가드와 userinfo/쿼리/프래그먼트 금지(`https://`만), 로그에는 `scheme://host`만, Standard Webhooks 서명, 본문 prefix·응답 크기 상한(공식 1 MiB, 64 KiB) |
| S5 | `allowedHosts`가 비어 있으면 모든 호스트 허용 | 비어 있으면 **거부**. 공식 `unmatched_host_policy`(`passthrough`/`deny`)에 해당하는 설정을 `trafficPolicy`(`any-host`/`service-hosts`)로 두되 CE 기본값은 `service-hosts`(`deny` 동작) |
| S6 | 요청·응답 크기 상한과 업스트림 타임아웃이 없고 응답을 `text()`로 통째로 읽음(MCP S3 HEAD만 4초) | 요청 본문 상한, 응답 상한, 연결·헤더·전체 타임아웃을 설정값으로 두고 응답은 스트리밍. 마스킹이 필요하면 상한 안에서만 수행하고 초과 시 거부(MCP 본문 32 MiB 초과 413) |
| S7 | 세션 로그에 `targetUrl` 전체 저장(`query_param` 인증 키가 로그에 남을 수 있음) | 쿼리 문자열은 저장하지 않거나 값을 마스킹. `method/host/port/path/status/latency/service/자격 증명 키 이름`만 기록 |
| S8 | `{{credential.*}}`, `{{var.*}}` 치환에 CRLF 가드와 표면별 인코딩이 없는 것으로 보임(정독하지 못함, 구현 시 확인) | 치환 표면(`path/query/header/body`) 선언, 헤더 값의 CR/LF 거부, path `PathEscape`, query `QueryEscape`, JSON/form 본문은 형식별 인코딩 |
| S9 | OAuth refresh에 동일 키 동시 실행 방지가 없고 `tokenUrl`에 SSRF 가드·타임아웃이 없음. 호스트 와일드카드 `*.`가 여러 단계 허용, 경로 패턴을 RegExp로 변환(backtracking 위험) | 동일 키 refresh 합침(만료 5분 전 갱신), `tokenUrl`에 S2·S6 적용, `*.x.y`는 한 단계만, 경로 glob은 RegExp 없이 구현하고 `**` 금지 |
| S10 | 프록시 인증 실패 throttle과 동시성 제한이 없음 | IP별 인증 실패 슬라이딩 윈도(공식: 5분 50회), `(actor, project)`별 토큰 버킷과 동시 요청 상한, 초과 시 `429` + `Retry-After` |

**우리가 공식보다 앞선 부분(유지)**: 응답 속 자격 증명 echo 마스킹(`redactLeakedSecrets`; 6자 미만·인코딩 변형 한계 문서화), HTTP 메서드 allow-list, 훅, PII, 스킬, 월간·토큰 쿼터.

### 9.2 테스트 케이스 (RED 먼저)
- **S1**: Mock 업스트림이 `302 Location: http://169.254.169.254/...`(및 다른 허용 호스트)를 반환 → 브로커 응답이 3xx 그대로이고 두 번째 요청이 발생하지 않음. `query_param` 인증 키가 리다이렉트 대상에 도달하지 않음.
- **S2**: 단위: `[::1]`, `::ffff:7f00:1`, `::ffff:127.0.0.1`, `100.64.0.1`, `fe80::1`, `fc00::1`, `0.0.0.0`, `::`, 메타데이터 주소가 차단되고 `fcdn.example.com` 같은 도메인이 차단되지 않음, 파싱 불가 입력 거부. 통합: DNS가 첫 조회에서 공개 IP, 연결 시 사설 IP를 반환(rebinding)하는 Mock에서 연결이 거부됨, `dns` 실패 시 거부. `allowPrivateNetwork` + 호스트 명시일 때만 허용.
- **S3**: 에이전트가 `X-API-Key`, `x-api-key`, `Cookie`, `Proxy-Authorization`, `X-Forwarded-For`, `Connection: x-api-key`를 보내도 업스트림은 주입값 하나만 받음(대소문자 변형 중복 없음).
- **S4**: 훅 서버 비-JSON 응답, 빈 본문, 3초 초과, `allow` 키 없음, 비-2xx → 모두 거부. `http://`·userinfo·쿼리가 있는 URL 저장 거부, 훅 URL이 사설 IP면 거부. Standard Webhooks 서명 헤더 3종과 HMAC 값 검증, 응답 크기 초과 거부, 로그에 `scheme://host`만.
- **S5**: `allowedHosts: []` 서비스 호출 → 403(전체 허용 회귀 테스트), `trafficPolicy` 기본값이 `service-hosts`, `any-host`에서만 서비스 없는 호스트가 자격 증명 없이 전달됨.
- **S6**: 상한 초과 요청 본문/응답 → 거부, 지연 업스트림 → 타임아웃 오류, 대용량 응답이 메모리에 통째로 적재되지 않음(스트리밍), 마스킹이 상한을 넘으면 거부.
- **S7**: `query_param` 인증 서비스 호출 후 세션 로그에 쿼리 문자열/키 값이 없고 `host/port/path`만 있음. `targetUrl` 컬럼 부재.
- **S8**: 헤더 표면 치환에 `\r\n` 포함 인자 → 400(주입 안 됨), path/query/JSON 본문 특수문자가 표면별로 올바르게 인코딩됨, 선언하지 않은 표면에서의 치환 거부.
- **S9**: 같은 키 동시 refresh N건 → 토큰 엔드포인트 호출 1회, `tokenUrl`이 사설 IP면 거부, `*.example.com`이 `a.b.example.com`을 매칭하지 않음, 경로 패턴에 `**`·악성 정규식 입력(ReDoS)이 안전하게 처리됨.
- **S10**: 같은 IP에서 잘못된 토큰 50회 초과 → 429 + `Retry-After`, 세션별 버킷·동시 요청 상한 초과 → 429.

---

## 10. 포워드 프록시 (HTTPS CONNECT, 8.6-3 대체)

> 사용자 결정(2026-12-11): 공식 문서와 공식 소스(`Infisical/cli`의 `packages/agentvault/*`, 독립판 `agent-vault`의 `internal/ca/soft.go`; `ee/` 미참조) 기준으로 구현한다. **상태: 미구현**(현재 CLI에는 `CONNECT`/`forward`/`tls.` 코드 없음). **공식 CLI 바이너리(`infisical agent-vault proxy`)는 지원하지 않는다**(공식 플랫폼 API 계약 전체를 요구). CE는 자체 프록시 엔티티(`ce_av_proxies`)와 SDK 모양의 CE 계약(4장)을 두고, 포워드 프록시 프로세스는 **프록시 토큰으로 CE 백엔드에 인증**해 bootstrap·heartbeat·resolve·usage·로그 청크를 호출한다. 브로커링 규칙은 백엔드가 담당한다.

### 10.1 프로세스 모델
- 프록시는 에이전트와 **분리된 프로세스**다(`agent-vault-ce-cli serve --mode forward`). 에이전트가 CA 개인키와 오케스트레이터 자격 증명을 읽지 못하는 배치를 문서화한다. 프록시는 프록시 토큰으로 CE REST(`bootstrap`, `resolve` poll, `heartbeat`, `usage`, 로그 청크)를 호출해 세션과 서비스 정의를 받아 집행하고, 같은 프로젝트의 세션만 처리한다.

### 10.2 에이전트 연결
- `HTTPS_PROXY`/`HTTP_PROXY`의 URL userinfo 비밀번호에 세션 토큰을 넣는다(`http://x-agent-vault:<session-token>@<host>:<port>`, 사용자명은 무시). `Proxy-Authorization`에 담긴 토큰은 hop-by-hop 헤더로 취급해 업스트림에 전달하지 않는다. 토큰은 환경 변수로 전달하는 것을 권장한다(프로세스 목록 노출 방지).
- 클라이언트 설정: `NO_PROXY=localhost,127.0.0.1`, `NODE_USE_ENV_PROXY=1`(Node 24 이상 내장 fetch), CA 변수 `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `DENO_CERT`. `SSL_CERT_FILE`은 파일 안의 인증서만 신뢰하므로 `NO_PROXY` HTTPS 호스트를 호출하려면 시스템 인증서를 이어 붙이도록 안내한다.

### 10.3 CA
- **프록시 단위**로 self-signed CA를 하나 생성한다(프로젝트 단위 아님, 같은 설정으로 띄운 여러 인스턴스는 CA 공유). 프록시 토큰을 회전하면 CA도 새로 생성되며 영향(에이전트 재시작, 지문 갱신, 마운트한 `ca.pem` 교체, SOCKS5 클라이언트 재다운로드)을 UI와 문서에 표시한다. 자체 CA(`--ca-cert`/`--ca-key`)는 회전해도 유지하고 백엔드는 지문만 저장한다.
- **CA·leaf 파라미터(공식 소스 확인)**:
  - 키는 ECDSA P-256만 허용(자체 CA도 P-256이 아니면 거부, rustls 호환). 자체 CA는 `IsCA`가 아니면 거부하고 **만료되었거나 아직 유효하지 않으면 기동을 거부**한다.
  - **leaf**: 호스트(SNI)마다 새 P-256 키, 유효기간 **24시간**, `NotBefore`는 1분 전(독립판 5분), `KeyUsage = DigitalSignature`(독립판은 `KeyEncipherment` 추가), `ExtKeyUsage = ServerAuth`, 일련번호 128비트 난수, **`NotAfter`는 루트 `NotAfter`를 넘지 않게 자름**. IP 대상이면 IP SAN, 도메인이면 DNS SAN. 캐시는 호스트별(최대 8192개), 남은 수명 1시간 미만이면 재발급. **leaf는 세션이 확인된 뒤에만 발급**한다.
  - **SNI 검증**: 253바이트 이하, 라벨 1~63자, 영숫자와 `-`만, 라벨이 `-`로 시작·끝 금지.
  - **루트 키 보호**: 독립판은 루트 키를 마스터 키로 AES-GCM 암호화해 DB에 저장하고 메모리에만 복호화한다. 에이전트 프록시 로컬 루트는 디렉터리 `0700`, 키·인증서 파일 `0600`에 원자적으로 쓴다. 플랫폼 프록시의 서버 쪽 루트 생성 파라미터는 클라이언트 소스에서 알 수 없고 `ee/`일 가능성이 있어 읽지 않았다.
  - **공식 루트 유효기간 참고값**: 독립판 10년(NameConstraints 없음, `MaxPathLen` 미지정), 에이전트 프록시 로컬 루트 7일(`MaxPathLenZero`).
  - **CE가 정하는 값(공식 문서에 없는 우리의 선택)**: "루트 CA에 NameConstraints"는 철회(임의 호스트를 가로채는 MITM CA는 허용 호스트 목록으로 제한할 수 없음). (1) 루트 유효기간 **1년**(회전 절차 문서화), (2) `MaxPathLenZero`, (3) leaf는 위 값 그대로, (4) 루트 키는 조직 KMS로 암호화해 DB에 저장하고 프록시 프로세스에만 전달, (5) CA 회전 시 재생성.

### 10.4 CA 배포
- `GET /_agent-vault/ca`가 JSON `{certificate}`를 반환한다(평문 HTTP이므로 **지문 대조 필수**). Proxies 페이지에 SHA-256 지문을 표시하고 CLI는 `--ca-fingerprint SHA256:...`로 핀하며 **불일치하면 실행하지 않는다**. 이 경로는 헬스체크로도 쓴다.

### 10.5 Traffic policy
- 프록시 설정: `Any host`(전부 전달하되 서비스가 있는 호스트에만 자격 증명 주입)와 `Service hosts only`(세션의 서비스가 커버하지 않는 호스트는 403, `Exceptions` 호스트만 예외). Exceptions는 자격 증명을 붙이지 않고 포트 미기재면 모든 포트에 매칭하며 TLS는 복호화하되 차단하지 않는다. **CE 기본값은 `Service hosts only`**(문서 기본값 `Any host`와 다른 의도적 편차, S5와 정합).

### 10.6 응답 계약
- 차단은 TLS 핸드셰이크 후 `403` JSON `{"error":"host_not_allowed","message","hint"}`. 모든 응답에 `X-Agent-Vault-Decision`(`brokered|passthrough|blocked|error|discovery|skills`)과, 서비스가 매칭되면 `X-Agent-Vault-Service`를 붙인다. 403 사유: 호스트 불일치, 포트 불일치(포트 미기재 service는 443만 커버), 메서드/경로 규칙 위반, personal value 미설정, hook 거부, 한도 초과.

### 10.7 DB/SSH
- MITM이 아니라 `agent-vault-ce-cli connect`가 에이전트 로컬 `127.0.0.1` 포트를 열고 프록시로 TLS 접속한다. `connect`는 세션 토큰을 보내기 전에 프록시 CA 지문을 확인한다. 프록시가 서비스 계정으로 로그인하며 에이전트는 비밀번호를 보지 않는다. 세션 로그에는 문(statement)/명령은 기록하되 행 데이터는 기록하지 않는다. SOCKS5 포트(`--socks5-port`, TLS만)는 선택 기능이며 사설·루프백·링크 로컬·클라우드 메타데이터 대상은 기본 차단(서비스가 해당 호스트를 명시한 경우만 허용, Exceptions는 불인정).

### 10.8 장애 처리 (fail-closed)
- 백엔드에 닿지 못하면 마지막으로 받은 세션 데이터를 poll interval 5회 동안만 쓰고 그 뒤에는 자격 증명 없이 전달하지 않고 `502`로 거부한다. 세션 폐기는 poll interval(기본 60초, 10~300초) 안에 반영된다. 시작 시 60초간 연결하지 못하면 캐시(`--data-dir`)로 기동하고 캐시가 없으면 종료한다.

### 10.9 프로토콜 한계 · pinning · WebSocket (문서화 필수)
- HTTP/1.1만 자격 증명을 주입한다(HTTPS와 평문 HTTP 모두). WebSocket, HTTP/2 전용 클라이언트, SOCKS5 포트를 통한 기타 TCP는 실패한다. 에이전트가 HTTPS 요청을 쓰도록 안내한다.
- **pinning / CA 불신 / h2 전용 클라이언트**: 프록시는 TLS 1.2 이상, ALPN `http/1.1`만 제시한다. 핸드셰이크가 실패하면 **HTTP 응답 없이 연결만 닫고** 로그는 debug 수준으로만 남긴다(SOCKS5 문은 1분에 한 번 경고). 별도 오류 본문이 없으며 "pinning 앱은 지원하지 않음"으로 명시한다.
- **WebSocket**: 별도 처리 코드가 없다. 프록시가 요청의 hop-by-hop 헤더(`Connection`과 그 목록, `Proxy-Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `Te`, `Trailer`, `Transfer-Encoding`, **`Upgrade`**)를 제거한 뒤 업스트림으로 보내므로 업스트림은 일반 요청으로 받아 보통 4xx나 일반 응답을 돌려주고 연결은 업그레이드되지 않는다. 정해진 WebSocket 오류 형태는 없으며 업스트림 응답이 그대로 전달된다. CE도 같게 두고 문서화한다.

### 10.10 소스에서 확인한 그 밖의 규칙
- CONNECT 처리는 hijack 전에 모든 HTTP 상태를 결정한다(hijack 후에는 상태를 보낼 수 없음). 세션 토큰이 없으면 `407`. 거절된 세션은 터널을 열지 않고 JSON으로 거절하되, 프록시가 플랫폼 URL 자체에 대해서는 터널 안에서 거절 사유를 전달한다. 터널의 대상 호스트는 CONNECT 줄로 고정되고 내부 요청의 `Host` 헤더는 매칭된 권한으로 덮어쓴다. 평문 HTTP는 absolute-form만 전달하고 `https://`는 CONNECT를 쓰라고 `400`으로 거절한다. 서비스가 443을 커버하는데 평문 HTTP면 거부(자격 증명 평문 전송 방지)하고 MCP 서비스는 어떤 포트든 평문이면 거부한다. 업스트림은 HTTP/1.1만 쓴다(`ForceAttemptHTTP2: false`에 해당). **자격 증명 주입 전에 hop-by-hop 헤더를 제거**해 클라이언트의 `Connection` 헤더가 주입 헤더를 지울 수 없게 한다(S3). 업스트림은 시스템 trust store로 엄격 검증하고, 호스트 검증은 `@ ? # / \ %`와 공백을 거부한다.
- **SSRF 편차**: 공식 HTTP 포트는 사설·링크 로컬 주소로의 연결을 의도적으로 허용하지만 **CE는 HTTP 포트에서도 S2의 연결 시점 IP 검사를 적용**한다(서비스가 해당 호스트를 명시한 경우만 허용).
- 레이트 리밋은 `(actor, project)` 단위 `429` + `Retry-After`(S10). 요청 본문 상한(S6)과 MCP 본문 규칙(2a)을 함께 적용한다.

### 10.11 배포
- 세션 토큰이 평문 HTTP로 가므로 공용 프록시는 사설망 전용이고, 샌드박스에서는 에이전트마다 sidecar를 둔다. HA는 같은 설정으로 여러 인스턴스를 띄우고 앞단은 **L4(TCP) LB**여야 한다(CONNECT를 HTTP LB가 전달하지 않음). 자체 CA를 쓰면 모든 인스턴스에 같은 CA를 준다. 기본 포트는 **17323**(`--listen-host`/`--port`로 변경, 기존 18080은 폐기). 업스트림이 private CA를 쓰면 프록시 머신이 신뢰해야 한다. 프로젝트당 프록시 최대 10개, 3회 하트비트 누락 시 UI `Unreachable`(`ce_av_proxies`, 4장).

### 10.12 포워드 프록시 E2E
- `HTTPS_PROXY`(URL userinfo 토큰) 기반 실전: 서비스 호스트 호출 시 키 주입(`X-Agent-Vault-Decision: brokered`), 미등록 호스트 `service-hosts`에서 403 JSON(`host_not_allowed`), `--ca-fingerprint` 불일치 시 기동/연결 거부, CA 미신뢰 클라이언트는 TLS 오류(응답 없음), WebSocket 업그레이드 미지원, 백엔드 단절 시 캐시 5회 후 502, 세션 폐기가 poll interval 안에 반영, leaf가 24시간·루트 `NotAfter` 클램프·SNI 검증, 평문 HTTP로 443 서비스 호출 거부.

---

## 11. 구현 변경 대상 체크리스트

> 경로는 이 저장소에서 `ee/` 밖에 존재함을 확인한 것만 "확인"으로 표시했고 확인하지 못한 것은 "미확인"이다. **재설계 구현은 미착수다.**

**백엔드 코드 (확인: 모두 존재)**
- [ ] `backend/src/services/agent-vault-ce/agent-vault-ce-fns.ts` — S1~S3, S5, S8, S9 순수 함수(연결 시점 IP 판정, 헤더 규칙, glob, 치환)
- [ ] `backend/src/services/agent-vault-ce/agent-vault-ce-service.ts` (세션 로그 보존 30일 기본값 적용 2026-12-11; 훅 fail-closed·3초 타임아웃·URL 검증은 구현 확인) — S1~S10, 훅 fail-closed, 크기·타임아웃, 로그 쿼리 제거, `handleMcpJsonRpc`/`BUILTIN_AGENT_VAULT_MCP_TOOLS`/`skillsToMcpToolList` 삭제, Recorder·아웃박스·Alert·object-storage·승인 모듈 이전, 세션 API 필드(`ttl`, `label`, `metadata`, `onBehalfOf`, `accessBundle`, 인라인 `services`) — **부분 완료: 승인 훅(202 + `X-Agent-Vault-Approval-Id` 1회성 소비) 구현. 나머지 항목은 미완료**
- [ ] `backend/src/services/agent-vault-ce/agent-vault-ce-dal.ts`, `agent-vault-ce-types.ts` — 컬럼 추가·삭제 반영
- [ ] `backend/src/services/agent-vault-ce/agent-vault-ce-scheduler.ts` — 3종 크론으로 정리(틱 분산)
- [ ] `backend/src/services/agent-vault-ce/agent-vault-ce-mcp-s3-fns.ts` — 이름에서 `mcp` 제거, 자체 S3 클라이언트 제거(object-storage 이전)
- [ ] `backend/src/server/routes/ce/agent-vault-ce-router.ts` — 공식 경로 주 경로 + `/ce/` 별칭, `/proxy/mcp` 라우트 삭제(완료), 레거시 `createAuditLog` → Recorder
- [ ] `backend/src/server/routes/index.ts` — 서비스 주입(`agentVaultCeServiceFactory`는 확인), 아웃박스 소비자·Alert Provider 등록, 승인 리소스 `ce-agent-vault-request` 등록 — **부분 완료(2026-12-11): 승인 리소스 `ce-agent-vault-request` 등록·서비스 주입 완료. 아웃박스 소비자·Alert Provider는 미완료**
- [ ] `backend/src/services/alert/providers/agent-vault-quota-alert-provider.ts` — **신규**(디렉터리 확인; 파일은 신규)
- [ ] `backend/src/services/object-storage/` — 확장 대상(`s3-compatible`, `azure-blob`; 디렉터리 확인, 확장 설계는 09 R6-확장)
- [ ] `backend/src/lib/cron/cron-job.ts` — `CronJobName` 등록 확인(3종, `ce-av-s3-log-uploader`·`ce-av-quota-alert-dispatcher`·`ce-av-approval-expiry-sweep` 제거)

**마이그레이션 (신규, 모두 `down` 포함, `upgrade-impact` 조각 필요)**
- [ ] `..._ce-av-proxies.ts` — `ce_av_proxies` 신설, `ce_av_proxy_cas` 제거(이관 없음), 프로젝트당 10개 제한
- [ ] 자격 증명 `authType` → `credentialType`(4종)+부가 속성, 세션 `bundleIds` 삭제, 위임 `scope`/대상 목록, 훅 `priority` 삭제·서비스당 `hookId` (새 마이그레이션, 파일명 미정)
- [ ] `..._ce-av-mcp-service-type.ts` — 서비스 유형·`transport`·`allowedTools`·`trafficPolicy`·번들 내 호스트 유일성 — **부분 진행(2026-12-11): 순수 함수·마이그레이션(`serviceType`/`transport`/`allowedTools`, 세션 로그 `serviceType`/`mcp`)·DAL·서비스 검증(https URL→허용 호스트 자동 도출, transport 필수, HTTP 서비스에 허용 도구 금지)·브로커 `tools/call` 가로채기(배치 전체 거부, 차단 로그)·라우터 입력 완료. 번들 내 호스트 충돌 검사(MCP 서비스가 낀 같은 호스트 중복 거부, 일반 HTTP끼리는 기존대로 허용)도 완료. 프론트 서비스 생성 입력(v3 `CeAvServicesSection`, v4 `ce-agent-vault-panel.tsx`: 서비스 종류·transport·허용 도구, 목록 MCP 표시) 완료. 서비스 목록의 MCP 행에서 허용 도구를 인라인으로 수정(저장 시 빈 값은 전체 허용으로 되돌림, v3·v4 모두)도 완료. 미착수: 멤버 제공 모드, i18n ko/en**
- [ ] `..._ce-av-log-chunks.ts` — 로그 청크 형식, `targetUrl` 삭제, `host/port/path` 등 추가, 보존 30일
- [ ] `..._ce-object-storage-refs.ts` — S3 자격 증명·`alertWebhookUrl` 컬럼 제거, `connectionId` 추가
- [ ] 세션 필드(`label`, `metadata`, `onBehalfOf`, 인라인 `services`), 위임 `scope`, 훅 범위·웹훅 서명 비밀 컬럼(새 마이그레이션, 파일명 미정)
- 기존 `20261210010000`~`20261210040000`, `20261210090000` 마이그레이션은 수정하지 않는다(확인: 존재).

**삭제 대상**
- [x] `POST /api/v4/ce/agent-vault/proxy/mcp` 및 관련 MCP 코드, `BullMQ` 큐 3종(`ce-av-s3-log-uploader`, `ce-av-quota-alert-dispatcher`) 및 Redis Dedup, `ce-av-approval-expiry-sweep`, `ce_av_session_log_storage`의 S3 자격 증명·`alertWebhookUrl`, `targetUrl`, 프로젝트 CA 구조(변경 범위 미결정)

**CLI**
- [ ] `tools/agent-vault-ce-cli/agent-vault-ce-cli.mjs`, `agent-vault-ce-cli.test.mjs` (확인) — `serve --mode forward`(포트 17323, `--ca-fingerprint`, `--data-dir`), `connect`, `session create|list|revoke`(`--ttl` 문자열), 오류 출력 규약

**프론트엔드 (v3 & v4 모두)**
- [ ] `frontend/src/hooks/api/agentVaultCe/index.ts` (확인)
- [ ] `frontend/src/pages/v4/data/agent-vault/{contract,live,demo}.ts` (확인)
- [ ] v3 `frontend/src/pages/agent-vault/**`(Services, AccessBundles, AccessBundleDetail, OAuthCallback, Sessions, Skills, Hooks, Variables, Proxies, AuditLogs, AccessControl, Settings, `components/CeAgentVaultSections.tsx`, `AgentVaultSettingsPage/components/SessionLogSection.tsx`) (확인)
- [ ] v4 `frontend/src/pages/v4/agent-vault/**`(`ce-agent-vault-v4-panels.tsx`, `AgentVaultServicesPage/ce-agent-vault-panel.tsx`, `AgentVaultSettingsPage/session-logs/session-logs.tsx` 등) (확인). `v4/project/AuditLogsPage/agent-vault/route.tsx`, `v4/project/AccessControlPage/agent-vault/route.tsx`는 **미확인**
- [ ] `ce.agentVault.*` `en`/`ko` 번역 리소스 — **파일 경로 미확인**(키 사용처는 위 컴포넌트에서 확인)

**구현 과제**
- [ ] **`AGENT_VAULT_*` 이벤트 매핑 표 작성**: 카탈로그의 기존 `AGENT_VAULT_*` 45종과 우리 CE 작업(세션 발급/폐기, 서비스·번들·위임·프록시·훅·스킬·쿼터·스토리지 변경 등)을 대조해 재사용/신규(`CE_AV_*`) 구분표를 만들고 08 또는 09에 기록한다(카탈로그 코드 열람 후 작성, 현재 미작성).

**테스트**
- [ ] 수정: `backend/src/services/agent-vault-ce/agent-vault-ce-fns.test.ts`, `agent-vault-ce-service.test.ts`, `backend/src/server/routes/ce/agent-vault-ce-router.test.ts`, `e2e/tests/ce-agent-vault.spec.ts` (모두 확인)
- [ ] 삭제/이전: `agent-vault-ce-mcp-s3.test.ts`(확인; MCP 제거에 따라 이름·내용 정리)
- [ ] 신규: S1~S10 테스트(9.2), 아웃박스 소비자, 쿼터 Provider, 사용량 집계, 포워드 프록시 테스트와 E2E(10.12), MCP 호환 확인 테스트(8.6-4). 과거 명세가 언급한 `agent-vault-ce-broker-service.test.ts`, `agent-vault-ce-s3-logs.test.ts`, `agent-vault-ce-usage.test.ts`는 **현재 저장소에 없음**(신규 작성 대상)

---

## 12. 결정 완료

**사용자 확정 (2026-12-11, "제안대로")** — 모두 본문에 반영됨
1. **프록시 엔티티**: CE 자체 `ce_av_proxies`(토큰 해시, 프록시별 CA(KMS 암호화 키), 지문, 하트비트, 상태), 경로는 공식 모양 `/api/v1/agent-vault/proxies...`(생성·회전·폐기·`ca`), 프로젝트당 최대 10개, 3회 하트비트 누락 시 `Unreachable`, `ce_av_proxy_cas`는 프록시 단위로 대체. 데이터 플레인 `bootstrap/heartbeat/resolve/usage/로그 청크`는 CE 계약(4장). 공식 CLI 바이너리는 미지원.
2. **세션**: 단일 `accessBundle` 또는 인라인 `services[]`, `bundleIds` 폐기(다중 번들은 번들 병합).
3. **위임**: 공식 `scope: all-members|selected`(userIds/groupIds), `maxCalls`는 CE 확장.
4. **훅**: 서비스당 하나, `priority` 다중 훅 폐기(이관 불필요).
5. **자격 증명 유형**: `bearer|basic|passthrough|ssh-key` 4종, 나머지는 부가 속성.
6. **비멱등 호출**: 멱등 키 없음, 자연 키 생성은 `409`, 나머지는 재시도 금지 문서화.
7. **`postgres|mysql|ssh`**: HTTP 서비스와 같은 정의 모델(번들 멤버십이 권한), 문/명령 단위 로그(행 데이터 제외), CLI `connect`.

**문서 사실로 확정**
- 훅 크기 상한(공식 `hook.go`): 요청 본문 prefix 최대 1 MiB, 응답 최대 64 KiB, 초과 시 거부.
- 포워드 프록시 기본 포트 17323(18080 폐기), 로컬 리버스 `serve --credential` 기본 포트는 현행 유지.
- 사용량 레코드 보존 365일 유지, 승인 대기 TTL 30분은 `requestExpirationTime` 기본값.
- `AGENT_VAULT_*` 이벤트 매핑은 구현 과제(11장).

**구현 시 확정할 세부(결정 아님)**: `/proxy-runtime/*` 경로 접두와 필드, 훅 `stage`(pre/post)를 훅 `config`로 옮기는 방식, 위임 기존 `delegateeIdentityId`의 대체 표현.

---

## 13. v3 변경 이력

- **v1.3 (2026-12-09)**: OAuth 자동 주입, Webhook 훅, 스킬 기반 무노출 실행, CLI 완비. 이전 구현 완료 기준.
- **v2.0/2.1 (2026-12-09)**: 외부 S3 세션 로그, 프론트엔드 감사, 포워드 프록시·MCP·운영 계약 초안.
- **v3.0 (2026-12-11, [09](./09-upstream-reuse-redesign.md) R1~R7·R10·R11)**: 세션 로그 스토리지를 공용 object-storage로, 업로더·쿼터 알림·승인 만료를 아웃박스/Alert/승인 모듈로, 감사를 Recorder로, 스케줄러 3종 정리, 웹훅 프로토콜 fail-closed, 역할·로그 형식·보존 30일 정렬, MCP는 공식 `@infisical/mcp`(stdio, 수정 없음) 사용 및 백엔드 MCP 엔드포인트 제거.
- **v3.1 (09 §7)**: 보안 결함 S1~S10 확정, 공식 REST 경로 정렬(OQ-019), 서비스·자격 증명 유형 계약.
- **v3.2 (본 문서)**: 위 결정을 **본문에 직접 반영**하고 별도 "대체" 목록을 제거. 포워드 프록시를 10장으로, 보안 요구사항을 9장으로 통합. 재설계 구현은 미착수.
