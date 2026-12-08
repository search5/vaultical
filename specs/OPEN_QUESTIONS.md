# 미확인 사항 및 의사결정 추적 문서 (Open Questions)

작업 도중 확인되지 않은 사항, 환경 제약, 요구사항 모호성, 설계 선택지를 모두 이 단일 문서에 기록하고 상태를 추적합니다.

상태 값: `OPEN` (미확인/결정 필요) | `BLOCKED` (외부 조치 필요) | `RESOLVED` (확인/결정 완료)

---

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
