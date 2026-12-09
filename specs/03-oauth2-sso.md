# 03. OAuth 2.0 / OIDC SSO 명세서 (CE Clean-Room)

- **상태**: Draft v1.3 (브라우저 콜백 에러 시 `/login?ceSsoError=...` 리다이렉트 및 v3/v4 로그인 화면 에러 배너 표시 추가)
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright + Mock OAuth 2.0/OIDC IdP)
- **관련 문서**: [README.md](./README.md), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (`OQ-003`, `OQ-005`)

---

## 1. 목적 및 배경

조직(Organization) 단위로 **순수 OAuth 2.0** (Authorization Code Flow + UserInfo API) 및 **OpenID Connect (OIDC)** (Discovery, ID Token JWKS 서명 검증, Nonce, PKCE, 그룹 클레임 매핑) 기반 SSO 로그인을 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

또한 본 단계에서 **공통 CE SSO 세션·프로비저닝 파이프라인(`sso-ce-session-service.ts`)**을 수립하여, 향후 4단계(SAML SSO) 및 5단계(LDAP SSO)에서도 동일한 사용자 JIT(Just-In-Time) 프로비저닝, 조직 멤버십 부여, 그룹 동기화, 세션 토큰 발급, 감사 로그 기록을 재사용한다.

---

## 2. 지원 모드 및 도메인 규칙 (Invariants)

### 2.1. 지원 프로토콜 모드 (`protocolMode`)
1. **`oidc` (OpenID Connect)**:
   - `configurationType: "discovery"`: `discoveryUrl` (`/.well-known/openid-configuration`)에서 `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `issuer`를 자동 조회.
   - `configurationType: "custom"`: `issuer`, `authorizationEndpoint`, `tokenEndpoint`, `jwksUri`, `userinfoEndpoint`(선택)를 직접 지정.
   - 토큰 교환 응답의 `id_token`을 `jose` (`createRemoteJWKSet` + `jwtVerify`)로 **서명·`iss`·`aud`·`exp`·`nonce`** 검증.
   - 이메일/이름/그룹 클레임은 `id_token` 우선, 누락 시 `userinfo_endpoint` 보조 조회.
2. **`oauth2` (순수 OAuth 2.0)**:
   - `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint` 필수 (`jwksUri` 및 `id_token` 불필요).
   - Authorization Code 교환으로 `access_token` 획득 후 `userinfoEndpoint`에 `Authorization: Bearer <access_token>`으로 사용자 프로필 조회.
   - 사용자 정의 클레임 매핑(`emailClaim`, `nameClaim`, `groupsClaim`)으로 프로필 필드 추출 (기본값: `email`, `name`, `groups`).

### 2.2. 보안 불변식
1. **CSRF 및 리플레이 방지 (`state`, `nonce`, PKCE `S256`)**:
   - 로그인 시작(`GET /api/v1/ce/sso/oauth2/login/:orgSlug`) 시 암호학적으로 안전한 `state`(32바이트 hex), `nonce`(OIDC용), PKCE `code_verifier`/`code_challenge`(S256)를 생성하고 Redis(`keyStore`)에 **10분 TTL**로 저장한다.
   - 콜백(`GET /api/v1/ce/sso/oauth2/callback`)에서 `state`는 1회 소비(조회 즉시 삭제)하여 리플레이를 차단한다. 불일치/만료 시 `BadRequestError` (400).
2. **도메인 허용 목록 (`allowedEmailDomains`)**:
   - 설정된 경우 로그인 사용자의 이메일 도메인이 허용 목록에 포함되어야 한다. 미포함 시 `ForbiddenRequestError` (403).
3. **비밀값 암호화 (`clientSecret`)**:
   - `clientSecret`은 조직 KMS 데이터 키(AES-256-GCM)로 암호화하여 저장하며, 조회 API 응답에는 절대 평문을 반환하지 않는다 (`hasClientSecret: boolean`만 반환).
4. **URL 안전성 검증 (SSRF 1차 방어)**:
   - `discoveryUrl`, `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `jwksUri`는 `https://` 스킴을 기본 요구하며, 로컬 개발/E2E 환경(`NODE_ENV !== "production"` 또는 `ALLOW_INSECURE_CE_SSO_URLS=true`)에서만 `http://localhost` / `http://127.0.0.1` / Docker 내부 호스트를 허용한다.
5. **사용자 JIT 프로비저닝 & 조직 멤버십**:
   - 이메일 기준으로 기존 사용자를 조회하고, 없으면 신규 사용자(`users`, `isAccepted: true`, `authMethods: [AuthMethod.OIDC]`)를 생성한다.
   - 해당 조직에 멤버십이 없으면 기본 역할(`defaultOrgRole`, 기본값 `"member"`)로 조직 멤버십(`memberships` + `membership_roles`)을 자동 생성한다.
   - `manageGroupMemberships: true`이고 IdP에서 그룹 목록(`groupsClaim`)이 전달된 경우, 조직 내 `slug` 또는 `name`이 일치하는 CE 그룹(`groups`)에 사용자 소속을 동기화한다.
6. **권한 검사**:
   - 설정 조회/생성/수정/삭제: `OrgPermissionSubjects.Sso`에 대한 `Read` / `Create` / `Edit` / `Delete` 권한 필수.
   - 로그인 시작(`/login/:orgSlug`) 및 콜백(`/callback`): 비인증 공개 엔드포인트 (단, 설정이 `isActive: true`인 조직만 허용).
7. **감사 로그**:
   - 설정 생성/수정/삭제: 조직 스코프 감사 로그 기록 (`EventType.UPDATE_ORG`, `name: "ce-oauth2-sso:..."`).
   - SSO 로그인 성공: `EventType.USER_LOGIN` 기록 (`email`, `orgId`, `protocolMode`).

---

## 3. 데이터베이스 스키마 (신규 마이그레이션)

테이블명: `ce_oauth2_configs` (조직당 1개, `orgId` UNIQUE)

| 컬럼 | 타입 | 설명 |
| --- | --- | --- |
| `id` | `uuid` PK | 설정 ID |
| `orgId` | `uuid` NOT NULL UNIQUE FK(`organizations.id` CASCADE) | 소속 조직 |
| `protocolMode` | `varchar(16)` NOT NULL (`'oidc'` \| `'oauth2'`) | 프로토콜 모드 |
| `configurationType` | `varchar(16)` NOT NULL (`'discovery'` \| `'custom'`) | 설정 방식 |
| `isActive` | `boolean` NOT NULL DEFAULT `false` | 활성화 여부 |
| `displayName` | `varchar(64)` NOT NULL DEFAULT `'SSO'` | 로그인 버튼 표시명 |
| `discoveryUrl` | `varchar(512)` NULL | OIDC Discovery URL |
| `issuer` | `varchar(512)` NULL | OIDC Issuer |
| `authorizationEndpoint` | `varchar(512)` NULL | Authorization Endpoint |
| `tokenEndpoint` | `varchar(512)` NULL | Token Endpoint |
| `userinfoEndpoint` | `varchar(512)` NULL | UserInfo Endpoint |
| `jwksUri` | `varchar(512)` NULL | OIDC JWKS URI |
| `clientId` | `varchar(256)` NOT NULL | OAuth Client ID |
| `encryptedClientSecret` | `bytea` NULL | 암호화된 Client Secret (Public PKCE 클라이언트 허용) |
| `scopes` | `varchar(512)` NOT NULL DEFAULT `'openid email profile'` | 요청 스코프 |
| `emailClaim` | `varchar(64)` NOT NULL DEFAULT `'email'` | 이메일 클레임명 |
| `nameClaim` | `varchar(64)` NOT NULL DEFAULT `'name'` | 이름 클레임명 |
| `groupsClaim` | `varchar(64)` NOT NULL DEFAULT `'groups'` | 그룹 클레임명 |
| `allowedEmailDomains` | `text` NULL | 쉼표 구분 허용 도메인 목록 |
| `manageGroupMemberships` | `boolean` NOT NULL DEFAULT `false` | IdP 그룹 자동 동기화 여부 |
| `usePkce` | `boolean` NOT NULL DEFAULT `true` | PKCE (S256) 사용 여부 |
| `createdAt` / `updatedAt` | `timestamptz` | 타임스탬프 |

---

## 4. API 명세 (별도 CE 경로)

### 4.1. 관리용 CE API (`/api/v1/ce/sso/oauth2/...` 및 `/api/v4/ce/sso/oauth2/...`)
- v1 인증: `AuthMode.JWT`, `AuthMode.OAUTH`
- v4 인증: `AuthMode.JWT`, `AuthMode.IDENTITY_ACCESS_TOKEN`, `AuthMode.OAUTH`

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/config` | 현재 조직의 CE OAuth 2.0 / OIDC 설정 조회 (미설정 시 `{ config: null }`) |
| `PUT` | `/config` | 설정 생성 또는 수정 (`clientSecret` 생략 시 기존 암호화 값 유지) |
| `DELETE` | `/config` | 설정 삭제 |
| `POST` | `/config/test-discovery` | 입력한 `discoveryUrl`에 접속해 엔드포인트 메타데이터 미리보기 검증 |

### 4.2. 공개 SSO 로그인 엔드포인트 (`/api/v1/ce/sso/oauth2/...`)
- 인증: 없음 (공개)

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/providers/:orgSlug` | 조직 슬러그로 활성화된 CE OAuth 2.0/OIDC SSO 메타데이터(`enabled`, `displayName`, `protocolMode`) 조회 |
| `GET` | `/resolve` | `?orgSlug=...` 또는 `?domain=...`으로 활성화된 CE OAuth 2.0/OIDC 조직(`enabled`, `orgSlug`, `displayName`, `protocolMode`) 조회 |
| `GET` | `/login/:orgSlug` | `state`/`nonce`/`PKCE` 생성·저장 후 IdP `authorizationEndpoint`로 `302` 리다이렉트 |
| `GET` | `/callback` | `?code=...&state=...` 검증 → 토큰 교환 → OIDC ID Token JWKS 검증 또는 OAuth2 UserInfo 조회 → JIT 프로비저닝·그룹 동기화 → Infisical 세션 쿠키(`jid`) 발급 후 대시보드로 `302` 리다이렉트 (브라우저 요청 `Accept: text/html`에서 에러 발생 시 `/login?ceSsoError=...`로 `302` 리다이렉트, API 요청 시 400/403 JSON 반환) |

---

## 5. 프론트엔드 UI 명세 (v3 / v4 패리티)

### 5.1. 조직 SSO 설정 화면
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/`에 **`CeOAuth2SsoSection`** 마운트
- **v4**: `frontend/src/pages/v4/organization/SsoPage/`에 **`CeOAuth2SsoSection`** 마운트 (`useV4Adapter` 경유)
- **제공 기능**:
  - 프로토콜 모드 선택 (`OIDC` / `OAuth 2.0`), 설정 방식 선택 (`Discovery URL` / `Custom Endpoints`)
  - Discovery URL 테스트 버튼 (`Test Discovery`) 및 Callback URL 복사 표시 (`{origin}/api/v1/ce/sso/oauth2/callback`)
  - `Client ID`, `Client Secret` (저장됨 배지 표시, 수정 시 선택 입력), `Scopes`, 클레임 매핑(`email`, `name`, `groups`), `Allowed Email Domains`, `PKCE` 토글, `Sync Group Memberships` 토글, `Enable SSO` 토글
  - 저장(`PUT`), 삭제(`DELETE`), 권한 게이팅(`OrgPermissionSubjects.Sso`), 에러 알림 토스트

### 5.2. 로그인 화면 (`LoginPage` → `LoginSsoPage` / `SsoLoginPage` — v3 / v4 패리티)
- 메인 로그인 화면(`/login`)의 기존 디자인을 변경하지 않고, 기존 **View SSO options → OIDC**(`/login/oidc`) 흐름에 자연스럽게 통합한다.
- v3(`LoginSsoPage.tsx`) 및 v4(`SsoLoginPage.tsx`)의 OIDC 로그인 제출 시 입력한 Work Email의 도메인 또는 `organizationSlug`로 `/api/v1/ce/sso/oauth2/resolve`를 조회하고, 활성화된 CE OAuth 2.0 / OIDC 설정이 있으면 `/api/v1/ce/sso/oauth2/login/:orgSlug`로 자동 이동한다(미설정 시 기존 `/api/v1/sso/oidc/login`으로 fallback).

---

## 6. TDD 테스트 및 E2E 계획

### 6.1. 백엔드 단위/서비스/라우터 테스트
1. `oauth2-sso-ce-fns.test.ts`:
   - PKCE `S256` 코드 챌린지 생성·검증, `buildAuthorizationUrl` 파라미터 구성
   - OIDC/OAuth2 설정 검증(필수 엔드포인트, 허용 도메인 매칭, URL 스킴 검증)
   - 클레임 추출(`email`, `name`, `groups` — 문자열/배열/중첩 경로 처리)
2. `oauth2-sso-ce-service.test.ts`:
   - 설정 CRUD + 권한 체크(`Sso:Read/Edit/Delete`) + `clientSecret` 암호화 저장 및 비노출 확인
   - OIDC 모드: Mock JWKS로 서명된 유효 `id_token` 검증 성공, 위조 서명·불일치 `nonce`/`aud`/`iss` 거부
   - 순수 OAuth 2.0 모드: 토큰 교환 + UserInfo 응답으로 사용자 프로필 추출 및 로그인
   - 도메인 제한 위반 시 403 거부, `state` 재사용(리플레이) 시 400 거부
   - `manageGroupMemberships: true` 시 일치하는 CE 그룹에 사용자 자동 추가
3. `oauth2-sso-ce-router.test.ts`:
   - v1/v4 관리 엔드포인트 및 공개 로그인/콜백 라우트 등록, Zod 검증, 감사 로그 호출 확인

### 6.2. 브라우저 E2E 테스트 (Playwright + Podman Compose + 로컬 Mock OIDC/OAuth2 IdP)
- 파일: `e2e/tests/ce-oauth2-sso.spec.ts`
- 스크린샷 디렉터리: `e2e/screenshots/oauth2-sso/`
- 테스트 내부에 Node `http.createServer` + `jose` RS256 키쌍으로 **실제 OIDC + 순수 OAuth 2.0 Mock IdP**를 구동:
  1. 조직 Settings → SSO 탭에서 CE OIDC SSO 설정 저장 및 활성화 (스크린샷)
  2. 새 브라우저 컨텍스트에서 로그인 화면 → 조직 슬러그로 CE OIDC SSO 로그인 → Mock IdP 리다이렉트 → 콜백 → JIT 신규 사용자 자동 생성 + 대시보드 로그인 성공 확인 (스크린샷)
  3. 순수 OAuth 2.0 모드(`protocolMode: "oauth2"`)로 전환 → UserInfo 기반 로그인 성공 확인
  4. 허용되지 않은 이메일 도메인 로그인 시 거부 확인


---

## 7. 프론트엔드 정밀 감사 Full-Feature 보완 명세 (v1.2)

> 2026-12-09 v3/v4 프론트엔드 전수 감사 결과를 반영한 보완 명세입니다.

### 7.1 SSO 로그인 페이지 v3/v4 `ko` i18n 전면 적용
- **대상 파일**:
  - v3: `frontend/src/pages/auth/LoginSsoPage/LoginSsoPage.tsx`
  - v4: `frontend/src/pages/v4/auth/SsoLoginPage/SsoLoginPage.tsx` (`useTranslation()` 신규 도입)
  - 번역 리소스: `frontend/public/locales/{en,ko}/translations.json` (`ce.auth.*`)
- **추가 번역 키 계약**:
  - `ce.auth.ssoPageTitle` (`"{{type}} Login"` / `"{{type}} 로그인"`)
  - `ce.auth.ssoHeading` (`"Log in with {{type}}"` / `"{{type}}로 로그인"`)
  - `ce.auth.workEmailLabel` (`"Work Email"` / `"업무용 이메일"`)
  - `ce.auth.workEmailPlaceholder` (`"you@company.com"` / `"you@company.com"`)
  - `ce.auth.continueWithProvider` (`"Continue with {{type}}"` / `"{{type}}로 계속하기"`)
  - `ce.auth.backToLogin` (`"Back"` / `"뒤로"`)
  - `ce.auth.invalidWorkEmail` (`"Enter a valid work email first"` / `"올바른 업무용 이메일을 먼저 입력해 주세요."`)
- **검증 기준**: `ko` 로케일에서 v3/v4 OIDC 로그인 화면 진입 시 모든 제목·라벨·버튼·유효성 툴팁이 한국어로 표시됨을 Playwright로 확인한다.


### 7.2 교차 감사 추가 정책·에러 코드·v4 어댑터·i18n 계약 (v1.3)
1. **조직 Enforce SSO · Break-Glass · Auto-Provision · 그룹 Full Sync**:
   - `ce_oauth2_sso_configs`에 `enforceSso` (boolean 기본 `false`), `autoProvisionUsers` (boolean 기본 `true`), `pruneRemovedGroupMemberships` (boolean 기본 `true`) 컬럼을 추가한다.
   - `enforceSso: true`인 조직 소속 사용자는 이메일/비밀번호 로그인 시 `403`으로 차단하고 OIDC SSO 로그인으로 안내하되, 조직 관리자(`admin`) 전용 **Break-Glass 로그인 경로(`/login/admin`)**로 우회 복구를 허용한다.
   - `manageGroupMemberships: true` + `pruneRemovedGroupMemberships: true` 시 IdP 클레임에서 제거된 그룹 멤버십도 CE 그룹에서 자동 회수(Full Sync)한다.
2. **API 에러 코드 및 `v4/data/sso` 어댑터 계약**:
   - `POST /config/test-discovery`: SSRF 차단 URL 또는 원격 연결 실패/타임아웃(5초) 시 사용자 친화적 메시지와 함께 `400 BadRequestError` 반환.
   - `frontend/src/pages/v4/data/sso/{contract,live,demo}.ts`: `useCeOAuth2Config`, `useUpsertCeOAuth2Config`, `useDeleteCeOAuth2Config`, `useTestCeOAuth2Discovery` 및 데모 픽스처 명시.
3. **설정 화면 `ko` i18n 및 v4 E2E 기준**:
   - v3 `CeOAuth2SsoSection.tsx` 및 v4 `ce-oauth2-section.tsx`의 모든 필드(`enforceSso`, `autoProvisionUsers`, `pruneRemovedGroupMemberships` 포함)에 `ce.oauth2Sso.*` `en`/`ko` 키를 적용하고, v4 SSO 설정 화면 스크린샷을 E2E 검증에 포함한다.


### 7.3 백그라운드 스케줄러 명세
- **`ce-sso-oidc-jwks-refresh`** (Cron: 매 1시간 `0 * * * *`, 분산 락 적용):
  - 활성화된 OIDC 조직 설정(`isActive: true`, `protocolMode: "oidc"`)의 Discovery 문서 및 JWKS 키셋을 백그라운드에서 사전 갱신하여 IdP 키 로테이션 시 로그인 지연이나 일시적 검증 실패를 방지한다.
  - 원격 IdP 장애 시 기존 캐시된 마지막 정상 JWKS를 유지하고 `logger.warn`을 기록한다.
- **`ce-sso-state-cleanup`**: OAuth `state`/PKCE verifier는 Redis TTL(600초)로 자동 만료되며, DB 폴백 저장 시 만료 레코드를 매 15분 정리한다.


### 7.4 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **설정 저장(`PUT`) 직후**:
  - 해당 조직의 Discovery/JWKS 캐시(`ce:sso:oidc:jwks:<orgId>`)를 **즉시 무효화**하여 다음 로그인 요청에서 새 `discoveryUrl`/`jwksUri`를 즉시 반영한다.
  - `clientSecret` 필드가 빈 문자열이거나 생략된 `PUT` 요청은 기존 KMS 암호화 `clientSecret`을 **보존**(덮어쓰기 방지)하고, 새 값이 전달된 경우에만 재암호화 교체한다.
  - `allowedEmailDomains` 변경 시 이미 로그인된 기존 세션은 유지하되 다음 로그인 시도부터 새 도메인 목록을 즉시 적용한다.
- **조직 잠김(Lockout) 방지 안전장치**:
  - `enforceSso: true` 저장은 `isActive === true`이고 필수 설정(`clientId`, `clientSecret`, `discoveryUrl` 또는 `authorizationUrl`+`tokenUrl`)이 모두 유효한 경우에만 허용하며, 미완성 상태에서 시도 시 `400 BadRequestError`로 거부한다.
  - `isActive: false`로 비활성화하거나 설정을 삭제(`DELETE`)하면 `enforceSso`를 **자동으로 `false`로 안전 해제**하고, 로그인 리졸버(`/resolve`)가 즉시 비활성 상태를 반환한다.
