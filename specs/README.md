# CE 클린룸 엔터프라이즈 기능 구현 명세서

본 디렉터리는 Infisical 커뮤니티 에디션(MIT 라이선스 영역)에 독립적인 클린룸(Clean-Room) 방식으로 다음 8개 기능을 설계·구현하기 위한 명세서 모음입니다. 1~8단계는 v2 구현이 완료되어 있고, 현재는 **v3 재설계(업스트림 공용 모듈 재사용, 보안 수정, 공식 클라이언트 호환) 명세가 확정된 상태이며 구현은 시작하지 않았습니다.**

## 핵심 작업 원칙

1. **`ee/` 절대 미접근 (Clean-Room)**: 저장소 내 어떠한 `ee/` 디렉터리도 열람, 검색, 참조하지 않습니다(`ee/LICENSE` 포함). `ee/` 밖의 형제 모듈 소스, 공식 매뉴얼, 공개 저장소(MIT)는 열람할 수 있습니다(2026-12-11 결정). 서버 구현이 `ee/`에 있는 계약(예: terraform provider의 서버 쪽)은 읽지 않고 "미확인"으로 둡니다.
2. **명세 우선 (Spec-First)**: 모든 기능은 명세서를 먼저 작성한 뒤 구현합니다. 명세에 없는 기능을 추가하거나 동작을 변경할 경우 반드시 명세서를 먼저 갱신합니다.
3. **TDD 기반 개발**: 명세의 각 요구사항에 대해 실패하는 테스트(Red)를 먼저 작성하고, 최소 구현(Green) 후 리팩터링(Refactor)합니다.
4. **단일 미확인 사항 문서 유지**: 작업 중 확인되지 않는 사항, 환경 제약, 의사결정 필요 항목은 모두 [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) 한 곳에 누적 기록하여 누락을 방지합니다.
5. **실제 환경 검증**: 통합 및 브라우저 E2E 검증은 `podman compose`로 구동한 실제 환경에서 Playwright로 수행합니다.

## 구현 로드맵 및 순서

| 순서 | 기능 | 명세 문서 | 상태 | 선정 근거 |
| --- | --- | --- | --- | --- |
| 1 | **Secret Versioning** | [01-secret-versioning.md](./01-secret-versioning.md) | 완료 (단위 테스트 35건 + Podman/Playwright E2E + 스크린샷 5장) | 커뮤니티 영역에 `secret_versions_v2` DAL 및 조회 기반이 이미 존재하여, 전체 파이프라인(명세 → TDD → API → UI → Podman/Playwright)을 가장 안전하게 검증 가능 |
| 2 | **Access Controls** | [02-access-controls.md](./02-access-controls.md) | 완료 (단위 테스트 34건 + Podman/Playwright E2E + 스크린샷 3장) | `domains/platform/access-control/ce` 기반 위에 커스텀 역할·추가 권한·그룹 관리 확장. 이후 SSO/SCIM 권한 제어의 토대 |
| 3 | **OAuth 2.0 / OIDC SSO** | [03-oauth2-sso.md](./03-oauth2-sso.md) | 완료 (단위 테스트 12건 + 공통 SSO 4건 + Podman/Playwright E2E + 스크린샷 8장) | 조직별 SSO 공통 파이프라인(설정·도메인/사용자 매핑·세션/JWT 발급) 수립 |
| 4 | **SAML 2.0 SSO** | [04-saml-sso.md](./04-saml-sso.md) | 완료 (단위 테스트 9건 + Podman/Playwright E2E + 스크린샷 7장) | 공통 SSO 파이프라인 위에 SAML 2.0 SP 메타데이터·AuthnRequest·ACS 응답 검증 구현 |
| 5 | **LDAP SSO** | [05-ldap-sso.md](./05-ldap-sso.md) | 완료 (단위 테스트 14건 + Podman/Playwright E2E + 스크린샷 7장) | 조직별 LDAP 연결·바인드 인증·사용자/그룹 검색 및 그룹 동기화 구현 |
| 6 | **SCIM 2.0** | [06-scim.md](./06-scim.md) | 완료 (단위 테스트 12건 + Podman/Playwright E2E + 스크린샷 4장) | SCIM 2.0 토큰 관리 및 Users/Groups 자동 프로비저닝 API 구현 |
| 7 | **PAM (Privileged Access Manager)** | [07-pam.md](./07-pam.md) | 완료 (v1.5: 11종 리소스 + 웹 SSH/WASM RDP + Data Explorer + Asciicast 플레이어 + Cron 3종 + 사이드바 전 페이지 + LDAP/Cloud Discovery + 통합 CLI, 단위 16건 + 11종 실전 컨테이너 E2E + 스크린샷 10장) | 특권 리소스·계정 볼팅, JIT 승인(공용 승인 모듈 `ce-pam-access`로 전환됨, 09 §7.10), 웹+네이티브 11종 DB/인프라 브로커링, DB/S3 녹화, 자동 탐색·Posture |
| 8 | **Agent Vault** | [08-agent-vault.md](./08-agent-vault.md) | 완료 (v1.3: Phase 1-4 + OAuth 자동 주입·Webhook 훅·스킬 패스워드/변수 무노출 실행 + 전 페이지 + Cron 2종 + CLI `exec`/`serve`/`list`/`skill`, 단위 9건 + Mock LLM/OAuth/Webhook/Skill/CLI E2E + 스크린샷 6장) | AI 에이전트용 자격 증명 무노출 HTTP 브로커 프록시(SSRF 방어), 번들·위임·OAuth, 스킬/훅, LLM 사용량·쿼터 통제 |
| 10 | **시크릿 변경 승인 CE 대체 구현** | [10-secret-change-ce.md](./10-secret-change-ce.md) | 명세 확정, P1(정책 조회) 완료 | `ee/` 승인 서비스를 쓰는 비-ee 소비자 약 10곳을 CE 소유 구현으로 교체 |

## 공통 기술 기준

- **백엔드**: Fastify 4 + TypeScript + Zod 입력 검증 + Knex(PostgreSQL). `backend/CODE_QUALITY.md` 기준 준수(사용자 친화적 에러 메시지, 모든 입력 바운드 검증, 트랜잭션 `tx` 전달, 감사 로그 기록).
- **프론트엔드**: React 19 + TanStack Router + React Query. 저장소 정책에 따라 v3 및 v4(`frontend/src/pages/v4/`) 양쪽 반영(v4가 `NotPortedPage` 스텁인 경우 제외).
- **테스트**:
  - 백엔드 단위 테스트: Vitest (`backend/vitest.unit.config.mts`)
  - 브라우저 E2E 테스트: Playwright (`podman compose`로 띄운 로컬 스택 대상)


## README.md 대조 및 1-8단계 프론트엔드 정밀 감사 Full-Feature 보완 로드맵 (2026-12-09)

루트 `README.md`와 1-8단계 v3/v4 프론트엔드 구현을 전수 대조하여 확인된 모든 누락 항목을 각 단계 명세서에 데이터 모델·API·v3/v4 UI·어댑터·i18n·테스트 계획까지 포함한 Full-Feature 명세로 확장 반영했습니다.

| 단계 | 보완 명세 버전 | `README.md` 대조 확장 (백엔드·DB 포함) | 프론트엔드 v3/v4·어댑터·i18n 보완 요약 |
| --- | --- | --- | --- |
| 1. Secret Versioning | v2.0 ([7절](./01-secret-versioning.md)) | **Point-in-Time Recovery (PITR)** (`ce_pitr_commits`, `ce_pitr_commit_changes`, v1/v4 롤백 API) | PITR 타임라인 드로어(v3/v4), 버전 히스토리 `ko` i18n, Diff 태그/코멘트 상세, v4 Redacted 경고 후 복원 |
| 2. Access Controls | v2.0 ([6절](./02-access-controls.md)) | **Access Requests & Approval Workflows** (`ce_approval_policies`, `ce_approval_requests`, `ce_approval_reviews`, `ce_access_grants`) | CE 승인 정책/접근 요청/변경 요청 리뷰·Merge UI(v3/v4), 커스텀 역할 임시 할당 UI, 다중 규칙 빌더·`PATCH` 모달 |
| 3. OAuth 2.0 / OIDC SSO | v1.2 ([7절](./03-oauth2-sso.md)) | - | v3 `LoginSsoPage` / v4 `SsoLoginPage` `ce.auth.*` `ko` i18n |
| 4. SAML 2.0 SSO | v1.2 ([7절](./04-saml-sso.md)) | - | v3/v4 SP Metadata `.xml` 직접 다운로드 버튼, SAML 로그인 페이지 `ko` i18n |
| 5. LDAP SSO | v1.2 ([9절](./05-ldap-sso.md)) | - | v3 `LoginLDAPPage` / v4 `LdapLoginPage` 전체 `ce.auth.*` `ko` i18n |
| 6. SCIM 2.0 | v1.2 ([9절](./06-scim.md)) | - | `V4QueryResult.refetch` 노출 및 v4 SCIM 이벤트 로그 Refresh 버튼 |
| 7. PAM | v2.0 ([8절](./07-pam.md)) | **Active Directory (`windows-ad`)** 12번째 리소스·LDAPS 로테이션 + **S3 녹화 런타임 설정**(`ce_pam_settings`) | v3 미연동 6페이지·v4 미연동 9페이지 마운트, 8종 `PATCH`/`DELETE` 훅·UI, 중첩 폴더 트리, v4 WASM RDP/Asciicast/Data Explorer, Break-Glass·Reject v4 패리티, Discovery/Templates/Posture/세분화 권한, `ko` i18n |
| 8. Agent Vault | v2.0 ([8절](./08-agent-vault.md)) | **Session Logs 외부 Amazon S3 버킷 암호화 저장**(`ce_av_session_log_storage`) + `byDay`/`byCredential` 집계·Webhook 임계치 알림 | 6종 `PATCH`/`DELETE` 훅·UI, 인증 타입별/다중 번들/Skill JSON Schema 폼, Access Bundle Detail·OAuth Callback CE 연동, v4 Audit Logs·Delegations 마운트, 모델별 비용 차트·스코프별 쿼터, `useV4Adapter("agentVault")` 통합, `ko` i18n |


## `README.md` 전체 플랫폼 기능 중 Stages 1-8 범위 외 현황 (향후 Stages 9+ 후보)

- **CE에 이미 기본 구현됨**: Secret Syncs, Secret Sharing, Machine Auth Methods (K8s/GCP/Azure/AWS/OIDC/Universal), Certificate Management 코어(Internal/External CA, Lifecycle, Syncs, Alerting, Code Signing), KMS 코어, Audit Logs 코어.
- **Stages 1-8 범위 외 미명세 항목 (추후 단계화 후보)**:
  - Secrets Management: **Secret Rotation** (Secrets Manager용), **Dynamic Secrets**, **Honey Tokens**
  - Secret Scanning: **Repository Scanning**
  - Certificate Management: **Certificate Discovery**
  - KMS: **KMIP**
  - General Platform: **Audit Log Streaming**, **Gateway**


## 전 단계 백그라운드 워커·스케줄러·비동기 처리 공통 운영 불변식 (v3)

모든 CE 백그라운드 작업(1-8단계 Cron 정기 작업과 아웃박스 소비자)은 v3에서 다음 공통 운영 규칙을 따른다.

1. **멀티 파드 중복 실행 방지**: 모든 정기 작업은 업스트림 Cron Manager(`CronJobName` 등록, 플릿 전체에서 정확히 한 번 실행)에 등록한다. 핸들러 안에 자체 락을 두지 않는다. 파드마다 필요한 로컬 상태(예: 소켓 정리)는 `startLocalRefresh`를 쓴다(09 R3).
2. **항목별 에러 격리**: 단일 조직·프로젝트·계정 처리 실패가 전체 배치 중단으로 이어지지 않도록 항목별 `try/catch`로 격리하고 구조화 로그(`logger.warn`/`logger.error`)를 남긴다.
3. **비동기 부수 효과는 트랜잭셔널 아웃박스**: 녹화·로그 업로드, 쿼터 알림, 계정 삭제 후처리 같은 부수 효과는 `eventEmitterService.within(tx).emit`으로 같은 트랜잭션에 기록하고 소비자가 `Delivered`/`Retry`/`Failed`를 반환한다. 전달은 최소 한 번이므로 소비자는 멱등이어야 하며, 마지막 시도(`isFinalAttempt`)에 안전 폴백을 둔다(09 R2). 기능별 BullMQ 큐를 새로 만들지 않는다.
4. **알림은 공용 Alert 모듈의 Provider**: 만료 임박(SAML 인증서, SCIM 토큰), 쿼터 임계치, 연결 상태 알림은 `services/alert`의 `IResourceAlertProvider`로 등록한다. 자체 발송과 Redis 중복 억제 키를 만들지 않는다(09 R4).

## v3 재설계 (2026-12-11 확정, 구현 미착수)

**문서 지도**
- [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md): v3 목표 설계의 단일 기준. R1~R11(공용 모듈 재사용), 마이그레이션·테스트·적용 순서, 검증 결과(6장), 공식 저장소 대조(7장: 라이선스 판정, Agent Vault 보안 결함 S1~S10, 공식 API 정렬, PAM 게이트웨이, 승인 필드 대조). 01~08 본문과 충돌하면 이 문서가 우선합니다.
- 01~08: 각 기능 명세. 본문이 v3 설계로 갱신되어 있고 문서 끝에 '구현 변경 대상'과 'v3 변경 이력'이 있습니다.
- [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md): 결정 추적(현황판 포함). 남은 항목은 OQ-023(게이트웨이 스파이크)과 보류 중인 OQ-021(terraform 호환)뿐입니다.
- [LOCAL_DEPLOYMENT_AND_AGENT_SKILLS.md](./LOCAL_DEPLOYMENT_AND_AGENT_SKILLS.md): 로컬 배포와 에이전트 연결 가이드(v3 변경 예고 포함).

**주요 결정 요약**
| 영역 | 결정 |
|---|---|
| 공용 모듈 | 감사(Recorder), 아웃박스, Cron Manager, Alert Provider, `approval-policy`, 접근 제어 도메인, `user_aliases`, `folder-commit`을 재사용하고 독자 설계를 삭제 |
| 승인 | `secret-access` 재사용(레지스트리 등록과 오케스트레이션은 CE가 구현), `secret-change`(CE 리소스 등록)·`ce-pam-access`·`ce-agent-vault-request` 신설, 기존 `ce_approval_*` 삭제, 정책 비활성화 없음 |
| 스토리지 | 공유 `object-storage` 모듈을 확장(`s3-compatible`, `azure-blob`, GCS는 S3 상호운용) 후 PAM·AV가 이전 |
| MCP | 공식 `@infisical/mcp`를 수정 없이 사용(stdio), 백엔드 MCP 엔드포인트 제거 |
| Agent Vault | 보안 결함 S1~S10 선수정, 공식 `/api/v1/agent-vault/...` 경로 정렬(기존은 별칭), 프록시 단위 CA 포워드 프록시 구현, 기본 트래픽 정책 `service-hosts` |
| PAM | 정책 규칙·접근 단계 계약 선적용, 사설망은 공식 MIT `cli` 게이트웨이를 데이터 플레인으로(스파이크 후 확정) |
| SCIM | 활성화에 이메일 도메인 인증과 활성 SAML/OIDC 설정을 요구(LDAP 단독은 불충족) |
| 호환 | PITR, SCIM, SSO 설정은 공식 클라이언트 호환 대상 아님. terraform 호환은 보류 |
