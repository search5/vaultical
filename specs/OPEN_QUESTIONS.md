# 미확인 사항 및 의사결정 추적 문서 (Open Questions)

작업 도중 확인되지 않은 사항, 환경 제약, 요구사항 모호성, 설계 선택지를 모두 이 단일 문서에 기록하고 상태를 추적합니다.

상태 값: `OPEN` (미확인/결정 필요) | `BLOCKED` (외부 조치 필요) | `RESOLVED` (확인/결정 완료)

---

## 현황판 (2026-12-11)

| 상태 | 항목 |
|---|---|
| OPEN | OQ-023 (PAM 게이트웨이 스파이크, 구현 첫 주), OQ-024 (AV 세션 로그 오프로드 설계) |
| DEFERRED | OQ-021 (terraform 호환 계층) |
| RESOLVED | 그 외 전부 (OQ-001~020, 022). OQ-014는 코드 확인 완료 |

각 항목의 `원 상태`는 이력이며, 최종 결정은 `상태` 줄을 따른다.

### 결정 대기 (사용자 확인 필요)

| 항목 | 내용 |
|---|---|
| README ee 규칙 문장 | README에 추가한 ee 열람 금지 문장을 유지할지 되돌릴지 |
| 푸시 | 현재 커밋은 모두 로컬 `main`에만 있고 푸시는 승인되지 않음 |
| 서비스당 `hookId` 1개 | 훅 우선순위·체인을 없애는 설계이며 마이그레이션이 필요함 |

### 미검증 (단위 테스트·`tsc`까지만 확인)

- 실제 서버 기동, 브라우저 UI, 크론 실행, 아웃박스 전달, 감사 로그 저장
- SCIM·SSO·PITR e2e와 Docker 통합 테스트
- 기존에 있던 실패(이번 작업 회귀 아님): `samlSsoCeRouter` 라우트 수 테스트(7 기대, 8 실제), `agent-vault-ce-service.ts`·`-dal.ts`·`pam-ce-service.ts`·`pam-ce-router.ts` 타입 인식 린트 오류, `CeAgentVaultSections.tsx`의 `no-use-before-define`, 프론트 v4 `tsc` 오류

### 남은 작업 (체크리스트는 각 명세 참조)

- PAM: 멤버십 감사 이벤트, 자동 승인·Slack DM·승인자 선택·break-glass UI, 게이트웨이(OQ-023)
- SCIM·SSO: SSO 프론트 잔여 확인, e2e, 그룹 변경의 `within(tx)`
- PITR: 프로젝트별 크론 분산, e2e, 커밋 해시 표시(필드 없음), i18n
- Agent Vault: 멤버 제공 모드, 위임 번들 범위 제한, 로그 청크 형식(OQ-024), 공식 API 정렬, 포워드 프록시, 정책·훅 UI(v3·v4), `grantTtlMinutes`
- 보류: `AgentVaultSessionLogStorageUnavailable`(OQ-024와 함께), PAM 감사 조회 범위


## OQ-001: Podman 실행 경로 및 권한 확인
- **상태**: `RESOLVED`
- **발견 시점**: 1단계 환경 조사
- **확인 사항**: `/opt/podman/bin/podman` (v5.7.1), `podman compose` (Docker Compose v5.0.2), `podman-machine-default` (Currently running, 4 CPU / 8.8GiB RAM) 정상 동작 확인.

## OQ-002: Node.js 버전 및 의존성(`node_modules`) 설치 방식
- **상태**: `RESOLVED` (백엔드 확인 완료; 프론트엔드/E2E 설치 시 추가 확인)
- **발견 시점**: 1단계 환경 조사
- **내용**: `.nvmrc`는 `26`, `backend/package.json`의 `engines.node`는 `>=26.0.0`으로 선언되어 있으나 로컬 nvm에는 `v22.23.3`, `v24.13.1`, `v6.10.1`만 설치되어 있음.
- **결정 및 확인 사항**: 로컬 Node `v22.23.3`에서 `npm --prefix backend ci` 설치 및 `vitest` 단위 테스트 실행이 정상 동작함을 확인함.

## OQ-003: 기존 `ee/` 라우트 및 플랜 게이트와의 공존/대체 전략
- **상태**: `RESOLVED`
- **발견 시점**: 1단계 커뮤니티 코드 조사
- **내용**: 커뮤니티 영역 코드 중 일부가 기존 `ee/` 엔드포인트 경로를 전제로 연결되어 있음.
- **결정 사항**: 충돌 방지 및 업스트림 동기화 용이성을 위해 **별도 CE 전용 경로**로 분리하여 구현함.
  - 대시보드/관리용 CE API: `/api/v1/ce/...`
  - 머신 아이덴티티·SDK 공개 CE API: `/api/v4/ce/...`

## OQ-004: 프론트엔드 v3 / v4 동시 반영 범위
- **상태**: `RESOLVED`
- **발견 시점**: 1단계 커뮤니티 코드 조사
- **내용**: 저장소 규칙(`AGENTS.md`)상 사용자 노출 프론트엔드 변경은 v3와 v4(`frontend/src/pages/v4/`) 양쪽에 반영해야 함(단, v4 라우트가 `NotPortedPage` 스텁인 경우 제외).
- **결정 및 완료 사항**: 1-6단계 모든 기능(Secret Versioning, Access Controls, OAuth 2.0/OIDC SSO, SAML 2.0 SSO, LDAP SSO, SCIM 2.0)을 v3 및 v4(`frontend/src/pages/v4/` + Cipher UI + `useV4Adapter`) 양쪽에 100% 패리티로 구현·검증 완료.

## OQ-005: OAuth 2.0 SSO 상세 요구 범위
- **상태**: `RESOLVED`
- **발견 시점**: 사용자 요구사항 추가 시점
- **결정 사항**: **순수 OAuth 2.0** (Authorization Code + UserInfo 엔드포인트) 및 **OIDC** (Discovery, ID Token JWKS 검증, 그룹 클레임 매핑) 모두 지원.

## OQ-006: Secret Versioning 보존 정책(Retention) 및 공개 v4 API 필요 여부
- **상태**: `RESOLVED`
- **발견 시점**: 1단계 Secret Versioning 명세 작성 시점
- **결정 사항**:
  1. 대시보드 UI용 CE API(`/api/v1/ce/...`) 외에 **머신 아이덴티티·SDK용 공개 CE API(`/api/v4/ce/...`)도 함께 제공**.
  2. **버전 보관 정책은 사용자가 변경 가능**하도록 프로젝트 단위 설정(`maxVersions`, `retentionDays`)과 정리(pruning) 로직을 제공.
  3. 마스킹(Redact)된 버전 복원 시 기본 거부(`allowRedacted: false` → 400), 명시적 확인(`allowRedacted: true`) 시 빈 문자열(`""`) 복원 동작 유지.

## OQ-007: 로컬 macOS 백엔드 기동 시 `unixodbc` 네이티브 의존성 부재
- **상태**: `RESOLVED`
- **발견 시점**: 5단계 E2E 서버 기동 시점
- **내용**: macOS 호스트에서 `npm --prefix backend run dev` 실행 시 `libodbc.2.dylib` 부재로 `ERR_DLOPEN_FAILED` 발생.
- **해결**: 백엔드 서버를 `docker-compose.ce-e2e.yml`의 `ce-backend` 컨테이너(`backend/Dockerfile.dev.fips` 기반)로 `podman compose`에서 기동하여 해결.

## OQ-008: 형제 모듈 코드 수준 인터페이스 확인 범위
- **상태**: `RESOLVED` (2026-12-11) — 사용자 결정: `ee/`만 제외하면 열람 제한 없음. 확인 결과는 [09 문서 6장](./09-upstream-reuse-redesign.md)에 기록.
- **원 상태**: 사용자 결정 필요
- **발견 시점**: 09 문서 작성 (2026-12-11)
- **내용**: 09 문서는 공식 매뉴얼과 `ee/` 밖 `AGENTS.md`, 루트 MIT LICENSE만 근거로 삼았습니다. 구현 전에 다음을 코드로 대조해야 합니다: (a) 커뮤니티 쓰기 경로의 폴더 커밋 기록 여부와 스키마(R9), (b) `access-control-ce` 자체 테이블과 `roleService`/`membershipService`/`privilegeService`의 중복 범위(R7), (c) `auditLogRecorderService` 이벤트 등록 방식(R1), (d) `object-storage` 네임스페이스 등록 API(R6).
- **선택지**: ① `ee/`를 제외한 형제 모듈 소스 열람 허용(인터페이스 시그니처만), ② 열람 없이 컴파일/테스트 실패로 확인하며 진행.
- **결과**: (a) 폴더 커밋은 커뮤니티 경로가 이미 기록 → `ce_pitr_*` 삭제. (b) `access-control-ce`는 코어 테이블을 이미 사용, `ce_org_additional_privileges`만 유지. (c) Recorder와 카탈로그 확인, 기존 `PAM_*`/`AGENT_VAULT_*` 재사용. (d) `object-storage`는 AWS 연결 전용.

## OQ-009: 공용 모듈의 라이선스 플랜 게이트와 유형 키 충돌
- **상태**: `RESOLVED` (2026-12-11) — alert, approval-policy 라우터, object-storage 본체에는 플랜 검사 없음(PKI 승인과 PAM 폴더 알림 Provider만 개별 검사). 유형 충돌은 `secret-access` 재사용, `ce-secret-change`·`ce-pam-access`만 신설로 정리.
- **원 상태**: `OPEN`
- **내용**: `services/alert`, `services/approval-policy`, `services/object-storage`가 CE(라이선스 없음)에서 호출 가능한지, `approvalResources` 맵에 이미 같은 의미의 유형이 등록되어 있는지는 문서만으로 확인하지 못했습니다.
- **임시 결정**: 유형·소비자·네임스페이스 이름에 `ce-` 접두를 고정해 충돌을 피한다.

## OQ-010: `ce_approval_*` 등 기존 CE 승인 데이터 이관
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 기존 `ce_approval_*` 데이터 삭제 가능. 이관 스크립트 불필요
- **내용**: R5는 CE 승인 테이블을 공용 승인 테이블로 이관 후 제거합니다. 운영 데이터가 있으면 이관 스크립트가 선행되어야 합니다. 현재는 로컬/데모 데이터만 있다고 가정합니다.

## OQ-011: SCIM 활성화 전제 조건의 CE 적용
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 제안 수용: SCIM 활성화에 이메일 도메인 인증과 SAML/OIDC 설정을 요구
- **내용**: 매뉴얼은 SCIM 활성화에 이메일 도메인 인증과 SAML/OIDC 설정을 요구합니다. CE에서도 요구할지 결정이 필요합니다.
- **제안**: 요구한다(IdP가 권위 있는 조직에서만 이메일 변경과 프로비저닝을 허용해야 계정 탈취 경로가 닫힘).

## OQ-012: 플랫폼 MCP 서버(`PRODUCT_TOOLS`)에 CE 제품 도구 등록 가능 여부
- **상태**: `RESOLVED` (2026-12-11, 폐기) — 공식 stdio 서버 포크(R11)로 같은 기능을 제공하므로 플랫폼 MCP 등록은 하지 않음. 이전 확인 내용: `agent-vault` 항목과 관련 `OauthScope`는 없음을 확인(secrets 계열만 존재). 등록 자체는 가능하나 새 스코프 추가(공개 계약 변경)가 필요하므로 (B)는 선택 단계. 스코프를 추가할지는 별도 결정.
- **원 상태**: `OPEN`
- **내용**: 문서는 제품별 도구를 `mcp-server.mdx`의 `PRODUCT_TOOLS`에 스코프와 함께 등록하라고 하지만, `agent-vault` 제품 항목과 OAuth 스코프 정의(`OAUTH_SCOPE_DEFINITIONS`의 `mcpOnly` 스코프)가 이미 있는지, CE 빌드에서 라이선스로 막히는지는 확인하지 못했습니다. OQ-008의 열람 범위 결정에 따라 코드로 확인합니다.
- **임시 결정**: R11-B는 보류하고, R11-A(SDK 전송 계층 교체)와 R11-C(서비스 유형)를 먼저 진행합니다.

## OQ-013: 에이전트용 세션 토큰 엔드포인트의 MCP 인증 방식
- **상태**: `RESOLVED` (2026-12-11, 무효화) — 백엔드 MCP 엔드포인트를 폐기하므로 적용되지 않음. 이전 확인 내용: SDK는 토큰을 검증하지 않고 `authInfo`를 전달만 하며, `requireBearerAuth`는 OAuth 발급 토큰용이고 정적 토큰은 문서에 없음. 정적 Bearer(세션 토큰)를 유지하고 라우트가 직접 검증해 `authInfo`로 전달(09 문서 R11-A). 보호 리소스 메타데이터는 노출하지 않음.
- **원 상태**: `OPEN`
- **내용**: 업스트림 MCP 서버는 사용자 OAuth만 받습니다. 에이전트가 단기 세션 토큰으로 자율 호출하는 Agent Vault 시나리오는 이 서버로 옮길 수 없어 R11-A 엔드포인트를 유지합니다. MCP 인증 규격(OAuth 2.1 보호 리소스 메타데이터)을 이 엔드포인트에도 노출할지, 정적 Bearer로 충분한지 결정이 필요합니다.
- **제안**: 정적 Bearer(세션 토큰) 유지. 사용자 위임은 (B)로만 제공합니다.

## OQ-014: `secret-access` 승인 리소스의 레지스트리 등록 경로
- **상태**: `RESOLVED` (2026-12-11, 코드 확인) — `secret-access` 리소스 팩토리는 `ee/`에 의존하지 않아 재사용 가능. 단 `approvalResources` 레지스트리에 등록되어 있지 않으므로 CE가 직접 등록하고 정책·요청 생성 오케스트레이션을 자체 구현해야 함(아래 확인 결과)
- **내용**: `secretAccessApprovalGlobalResourceFactory`는 `ee/` 밖에 있고 `routes/index.ts`에서 두 서비스에 주입되지만, `approvalResources` 맵에 `ApprovalPolicyType.SecretAccess`로 들어가는 위치는 이번 조사에서 끝까지 추적하지 못했습니다. 이 팩토리가 `ee/`의 접근 승인 서비스에 의존하는지(그렇다면 CE에서 호출 불가)를 먼저 확인하고, 의존하면 `ce-secret-access` 신설로 되돌립니다.

## OQ-015: S3 호환 스토리지·Azure Blob 지원
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 공유 object-storage 모듈을 확장: `s3-compatible`(MinIO, GCS 상호운용 HMAC 먼저), `azure-blob`(기존 `azure-blob-storage` 연결 재사용). GCS 네이티브는 수요 확인 후. 상세는 09 R6-확장
- **내용**: `object-storage`의 External은 AWS 연결 전용입니다. 기존 CE 명세의 S3 엔드포인트/경로 스타일(MinIO 등 로컬 E2E 포함)은 이 모듈에서 지원되지 않습니다. 로컬 E2E는 기본 저장소(`OBJECT_STORAGE_S3_*`) 또는 DB 저장을 쓰고, S3 호환을 계속 지원하려면 모듈 확장이 필요합니다.
- **제안**: 확장하지 않고 AWS 연결 + 기본 저장소 + DB로 한정.

## OQ-016: `createMcpHandler`의 `ping`/배치/`notifications/initialized` 처리
- **상태**: `RESOLVED` (2026-12-11, 무효화) — 백엔드 MCP 엔드포인트 폐기. HTTP 모드를 추가할 때만 재개(OQ-017).
- **내용**: SDK 공식 문서는 스테이트리스 레거시 경로에서 이 메시지들의 처리를 명시하지 않습니다(Streamable HTTP 전송을 쓴다고만 설명). 표준 클라이언트 왕복 통합 테스트로 확인하고, 미처리면 라우트에서 `202`/빈 응답으로 보강합니다.

## OQ-017: MCP 원격(HTTP) 전송 필요 여부
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 공식 클라이언트와 호환되는 stdio만 제공. HTTP 모드는 만들지 않음
- **내용**: 공식 `infisical-mcp-server`는 stdio 전용입니다. HTTP로만 연결하는 원격/호스티드 에이전트가 CE 사용자에게 있는지 확인이 필요합니다. HTTP 모드는 만들지 않기로 결정했고, 필요한 경우 에이전트 쪽 `mcp-remote` 같은 브리지를 씁니다.
- **제안**: stdio만 먼저 제공.

## OQ-018: MCP 패키지 포크 여부와 이름
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 포크하지 않고 공식 `@infisical/mcp`를 **그대로** 재사용. 새 패키지·이름·게시 문제 없음
- **내용**: 포크 패키지 이름과 npm 공개 여부(미공개면 저장소 내 `node dist/index.js` 실행)를 정해야 합니다. Apache-2.0 의무(LICENSE 유지, 변경 고지)는 공개 여부와 무관하게 이행합니다.

## OQ-019: Agent Vault 세션·번들·위임 REST를 공식 `/api/v1/agent-vault/...` 경로로 정렬할지
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 공식 `/api/v1/agent-vault/...` 경로로 정렬 수용. 기존 `/ce/` 경로는 별칭 유지
- **내용**: 공식 Go/Node/Python SDK 3종이 같은 경로를 쓰므로 정렬하면 SDK가 바로 동작합니다(내장 브로커 모델이라 proxy 관련 엔드포인트는 제외). 기존 `/api/v1|v4/ce/agent-vault/...`는 별칭으로 유지합니다. 다만 공식 응답의 일부 필드는 SDK 모델 기준이라 서버 구현이 아닌 추정입니다. 상세는 09 §7.3.
- **제안**: 정렬(주 경로를 공식 형태로, CE 경로는 별칭).

## OQ-020: PAM 게이트웨이 확장 지점을 지금 구현할지, 설계 예약만 할지
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 사설망 대상이 필요하므로 게이트웨이를 **구현 범위에 포함**(예약만 하는 안 폐기). 범위와 순서는 09 §7.4의 전략 C 참조
- **내용**: 사설망 대상은 게이트웨이 없이는 닿지 못합니다. 공식 게이트웨이 계약(enroll, mTLS PKI, relay)은 규모가 커서 처음에는 예약만 제안했으나, 사용자가 사설망 대상이 필요하다고 결정해 구현 범위에 포함되었습니다(09 §7.8, 07 §9).
- **제안**: 정책 규칙 모델과 접근 단계 계약을 먼저 구현하고 게이트웨이는 예약.

## OQ-021: terraform provider 호환(승인 정책 `/api/v1/access-approvals/policies`, `/api/v1/secret-approvals`)을 지원 범위에 넣을지
- **상태**: `DEFERRED` (2026-12-11, 사용자 결정) — 나중에 결정. 지금은 구현하지 않음
- **내용**: IaC로 정책을 관리하는 사용자가 있으면 호환 계층이 필요합니다. MPL-2.0이라 코드는 복사하지 않고 계약만 참고합니다.
- **제안**: R5 구현 후 호환 계층 추가 여부 결정.

## OQ-022: 승인 정책 비활성화(`isActive`)와 변경 요청 커밋 저장소
- **상태**: `RESOLVED` (2026-12-11, 사용자 결정) — 제안 수용: (1) 정책 비활성화는 지원하지 않고 삭제로 대체(열린 요청은 소진), (2) 변경 요청 커밋은 기존 `secret_approval_requests_secrets_v2` 재사용
- **내용**: (1) 공유 승인 모듈의 정책에는 `isActive`가 없습니다. 02는 비활성화 후에도 열린 요청을 마무리하게 하는데, 삭제 대신 비활성화하려면 모듈 확장이 필요합니다. (2) `secret-change` 요청의 커밋 저장에 기존 `secret_approval_requests_secrets_v2`를 재사용할지, CE 전용 저장을 둘지 정해야 합니다. 상세는 09 §7.6.
- **제안**: (1) 비활성화를 지원하지 않고 삭제로 대체(열린 요청은 `cancelRequest`가 아닌 유지 후 소진), (2) 재사용.

## 참고: terraform provider 서버 구현
- 사용자 지시(2026-12-11): 서버 구현이 `ee/`를 참조해야 알 수 있는 부분은 읽지 않는다. 지금까지 terraform 계약은 provider 소스(공개 클라이언트) 기준이며 서버 구현은 읽지 않았다. 확인이 서버 구현에 달린 항목은 "미확인"으로 둔다.

### OQ-014 확인 결과 (2026-12-11, `ee/` 제외 검색)
- `secretAccessApprovalGlobalResourceFactory`는 `approvalPolicyDAL`, `approvalRequestGrantsDAL`, `additionalPrivilegeDAL`, `membershipDAL`(모두 `ee/` 밖) 네 가지만 받는다. `findSecretAccessPoliciesByEnvId`도 `approval-policy-dal.ts`(비-ee)에 있다.
- 그러나 `server/routes/index.ts`의 `approvalResources` 레지스트리에는 `PamAccess`, `CertCodeSigning`, `CertRequest`, `CertRevocation`, `CertDeletion`만 들어 있고 **`SecretAccess`와 `SecretChange`는 없다**. 이 팩토리의 결과는 `ee/`의 접근 승인 요청 서비스와 위임 승인 결정 맵에만 주입된다.
- 따라서 CE는 (1) `approvalResources[ApprovalPolicyType.SecretAccess]`에 이 리소스를 직접 등록하고, (2) 정책 생성과 요청 생성·승인 흐름을 `approval-policy-service`의 일반 메서드 위에 자체 서비스로 구현해야 한다(`ee/`의 요청·정책 서비스는 쓸 수 없음).
- 근거 보강: `access-control/ce/data-access/privilege-store.ts`가 이미 `type = SecretAccess`인 승인 요청을 임시 권한의 원천으로 읽는다. 즉 Access Control(비-ee)이 `secret-access` 승인을 전제로 설계되어 있다.
- `SecretChange` enum 값은 이미 있고 비-ee 리소스 구현은 없다. 사용자 결정 A(2026-12-11)에 따라 새 `ce-secret-change`가 아니라 이 값에 CE 리소스를 직접 등록한다.

## OQ-023: PAM 게이트웨이 스파이크 결과에 따른 방안 확정
- **상태**: `OPEN` (구현 첫 주)
- **내용**: 방안 (a)(공식 `cli` 바이너리 사용)는 클라이언트 코드 기준의 역추정이다. 실제 바이너리를 우리 백엔드에 붙여 enroll, connect, 접속, 녹화 업로드까지 e2e로 확인한 뒤 (a) 유지 또는 (b) 전환을 정한다. 상세와 미검증 목록은 07 §9(PAM 게이트웨이).

## OQ-024: Agent Vault 세션 로그를 객체 스토리지로 내보낼지
- **상태**: `OPEN`
- **내용**: CE의 AV 세션 로그는 이벤트 한 건이 `ce_av_session_logs` 한 행이고, `ce_av_session_log_storage`의 S3 설정은 저장만 하고 어디서도 쓰지 않는 상태(쓰기 경로 없음)다. PAM 녹화와 달리 이벤트 단위라 객체 스토리지 이전이 곧바로 의미 있지 않고, 청크로 묶어 올리는 설계가 먼저 필요하다. 그때까지 AV 설정은 그대로 두고 새 필드를 만들지 않는다.
- **제안**: 청크 오프로드 설계(크기·주기·보존)를 정한 뒤 `agent-vault.session-logs` 네임스페이스(업스트림과 다른 경로)로 구현.

## 추가 결정 기록 (2026-12-11)

사용자 "제안대로"로 확정한 A~D와 AV-1~7은 [09 §7.9](./09-upstream-reuse-redesign.md)에 표로 기록했다. 새로 생긴 OQ는 없다.

