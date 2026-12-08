# CE 클린룸 엔터프라이즈 기능 구현 명세서

본 디렉터리는 Infisical 커뮤니티 에디션(MIT 라이선스 영역)에 독립적인 클린룸(Clean-Room) 방식으로 다음 6개 기능을 설계·구현하기 위한 명세서 모음입니다.

## 핵심 작업 원칙

1. **`ee/` 절대 미접근 (Clean-Room)**: 저장소 내 어떠한 `ee/` 디렉터리도 열람, 검색, 참조하지 않습니다.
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
| 7 | **PAM (Privileged Access Manager)** | [07-pam.md](./07-pam.md) | 명세 확정 (Draft v1.1, Phase 1-4) | 특권 리소스·계정 볼팅, JIT 승인, 웹+네이티브 DB/SSH/Web/RDP 브로커링, DB/S3 녹화, 자동 탐색·Posture |
| 8 | **Agent Vault** | [08-agent-vault.md](./08-agent-vault.md) | 명세 확정 (Draft v1.1, Phase 1-4) | AI 에이전트용 자격 증명 무노출 HTTP 브로커 프록시(SSRF 방어), 번들·위임·OAuth, 스킬/훅, LLM 사용량·쿼터 통제 |

## 공통 기술 기준

- **백엔드**: Fastify 4 + TypeScript + Zod 입력 검증 + Knex(PostgreSQL). `backend/CODE_QUALITY.md` 기준 준수(사용자 친화적 에러 메시지, 모든 입력 바운드 검증, 트랜잭션 `tx` 전달, 감사 로그 기록).
- **프론트엔드**: React 19 + TanStack Router + React Query. 저장소 정책에 따라 v3 및 v4(`frontend/src/pages/v4/`) 양쪽 반영(v4가 `NotPortedPage` 스텁인 경우 제외).
- **테스트**:
  - 백엔드 단위 테스트: Vitest (`backend/vitest.unit.config.mts`)
  - 브라우저 E2E 테스트: Playwright (`podman compose`로 띄운 로컬 스택 대상)
