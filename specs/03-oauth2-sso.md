# 03. OAuth 2.0 / OIDC SSO 명세서 (CE Clean-Room)

- **상태**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영). **재설계 구현은 아직 시작하지 않았습니다.** 현재 코드는 이전 구현(v1.3)이며, 이 문서의 요구사항과 차이가 나는 부분은 11장 체크리스트가 구현 변경 대상입니다.
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright + Mock OAuth 2.0/OIDC IdP)
- **관련 문서**: [README.md](./README.md), [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1·R3·R8), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (`OQ-003`, `OQ-005`, `OQ-011`)
- **호환 범위**: SSO(OIDC/SAML/LDAP) 설정 API는 공식 SDK와 terraform에 계약이 없으므로 **공식 클라이언트 호환 대상이 아닙니다**(09 §7.5).

---

## 1. 목적 및 배경

조직(Organization) 단위로 **순수 OAuth 2.0** (Authorization Code Flow + UserInfo API) 및 **OpenID Connect (OIDC)** (Discovery, ID Token JWKS 서명 검증, Nonce, PKCE, 그룹 클레임 매핑) 기반 SSO 로그인을 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

또한 **공통 CE SSO 세션·프로비저닝 파이프라인(`sso-ce-session-service.ts`)**을 두어, SAML SSO([04](./04-saml-sso.md))와 LDAP SSO([05](./05-ldap-sso.md))도 동일한 사용자 JIT(Just-In-Time) 프로비저닝, 조직 멤버십 부여, 그룹 동기화, 세션 토큰 발급, 감사 로그 기록을 재사용한다. 사용자 식별·프로필 동기화·감사·요청 한도 규칙은 이 문서 2.3~2.5가 정의하고 04·05·06이 같은 문장으로 따른다.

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
   - 로그인 시작(`GET /api/v1/ce/sso/oauth2/login/:orgSlug`) 시 암호학적으로 안전한 `state`(32바이트 hex), `nonce`(OIDC용), PKCE `code_verifier`/`code_challenge`(S256)를 생성하고 Redis(`keyStore`)에 **10분 TTL**로 저장한다. 이 값은 파드 간 공유 상태이므로 프로세스 로컬 캐시를 쓰지 않는다.
   - 콜백(`GET /api/v1/ce/sso/oauth2/callback`)에서 `state`는 1회 소비(조회 즉시 삭제)하여 리플레이를 차단한다. 불일치/만료 시 `BadRequestError` (400).
   - `state`/PKCE verifier는 Redis TTL(600초)로만 만료되며 별도 정리 작업을 두지 않는다.
2. **도메인 허용 목록 (`allowedEmailDomains`)**:
   - 설정된 경우 로그인 사용자의 이메일 도메인이 허용 목록에 포함되어야 한다. 미포함 시 `ForbiddenRequestError` (403).
3. **비밀값 암호화 (`clientSecret`)**:
   - `clientSecret`은 조직 KMS 데이터 키(AES-256-GCM)로 암호화하여 저장하며, 조회 API 응답에는 절대 평문을 반환하지 않는다 (`hasClientSecret: boolean`만 반환).
4. **URL 안전성 검증 (SSRF 1차 방어)**:
   - `discoveryUrl`, `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `jwksUri`는 `https://` 스킴을 기본 요구하며, 로컬 개발/E2E 환경(`NODE_ENV !== "production"` 또는 `ALLOW_INSECURE_CE_SSO_URLS=true`)에서만 `http://localhost` / `http://127.0.0.1` / Docker 내부 호스트를 허용한다.
5. **권한 검사**:
   - 설정 조회/생성/수정/삭제: `OrgPermissionSubjects.Sso`에 대한 `Read` / `Create` / `Edit` / `Delete` 권한 필수. 거부는 `permission.assert(...)`로 던져 permission-denied 감사 이벤트가 자동 기록되게 한다(`ForbiddenRequestError` 직접 throw 금지).
   - 로그인 시작(`/login/:orgSlug`) 및 콜백(`/callback`): 비인증 공개 엔드포인트 (단, 설정이 `isActive: true`인 조직만 허용).

### 2.3. 사용자 식별 · JIT 프로비저닝 · 조직 멤버십 (공통 규칙)

> 04·05·06이 같은 규칙을 따른다. 규칙 출처는 09 R8과 `services/user-alias`의 규칙이다.

1. **사용자 해석 순서**: 이메일(`users.username`) 정확 조회를 먼저 하고, **실패한 뒤에만** `user_aliases`로 해석한다. alias 해석은 `orgId`와 조직 범위 alias 유형으로 스코프하고, `externalId`는 **대소문자 구분 정확 일치**로 비교하며, 모호하면 오류(추측 금지), 결과는 `id`로 중복 제거한다. OIDC `sub`는 alias `externalId`로 저장한다.
2. **신규 사용자**: 어느 쪽으로도 찾지 못하고 `autoProvisionUsers: true`이면 신규 사용자(`users`, `isAccepted: true`, `authMethods: [AuthMethod.OIDC]`)를 생성한다.
3. **프로비저닝된 placeholder 채택 (OIDC 전용)**: SCIM이 미리 만들어 둔 placeholder가 **로그인 조직의 멤버십을 가진 경우에만** 채택한다. 사람이 이미 점유한 계정(수락·이메일 인증·비밀번호 보유)은 거부하고, 비활성 멤버십은 `ForbiddenRequestError`로 거부하며(`null`을 반환해 새 계정이 활성 멤버십으로 생기는 사고 방지), 유니크 위반 복구는 savepoint 안에서 한다. SAML과 LDAP은 채택 대상이 아니다. 채택은 *초대되었으나 아직 수락하지 않은* placeholder에만 적용되며, SCIM이 만든 계정(수락·이메일 인증 완료)은 채택이 아니라 SCIM이 저장한 alias로 매칭된다([06](./06-scim.md) 2.3).
4. **조직 멤버십**: 해당 조직에 멤버십이 없으면 기본 역할(`defaultOrgRole`, 기본값 `"member"`)로 조직 멤버십(`memberships` + `membership_roles`)을 자동 생성한다.
5. **그룹 동기화**: `manageGroupMemberships: true`이고 IdP에서 그룹 목록(`groupsClaim`)이 전달된 경우, 조직 내 `slug` 또는 `name`이 일치하는 CE 그룹(`groups`)에 사용자 소속을 동기화한다. CE 그룹은 독자 구현을 유지하되 멤버십 변경은 Access Control 서비스의 `within(tx)` 합류를 따르고, 제거 시 `access-control.membership.removed.v1` / `organization.membership.removed.v1` 이벤트가 중복 발행되지 않게 한다(`emitRemovalEvent:false` 규칙). 권한은 별도 캐시 무효화 호출 없이 다음 요청부터 반영된다(09 R7).
6. **프로필 동기화는 로그인을 절대 실패시키지 않는다**: 조직이 SSO를 강제하고 해당 이메일 도메인을 소유한 경우에만 이름·이메일을 동기화하며, 이메일은 소유 도메인에서 소유 도메인으로만 바꾼다. 새 주소가 이미 다른 계정에 점유되어 있으면 이름만 동기화하고 건너뛴 사유를 감사 기록한다. 동기화 중 오류는 로그인에 영향 없이 기존 사용자 값을 그대로 쓴다. SCIM 쪽 이메일 변경 규칙은 [06](./06-scim.md) 2.3과 같다(점유 시 SCIM은 `409`).
7. **조직 SSO 정책 검사 단일화**: 조직 SSO 강제(`enforceSso`) 판정은 인증 플러그인이 **요청당 한 번** 세션에 대해 수행한다. `sso-ce-session-service`는 이와 중복되는 판정을 두지 않고, 로그인 시점 정책(`sso-ce-policy-fns`: 허용 도메인, 자동 프로비저닝 여부 등)만 담당한다.

### 2.4. 감사 로그
- 모든 기록은 `auditLogRecorderService.record(actor, { event, projectId? })`로 한다. 레거시 `auditLogService`와 `EventType.UPDATE_ORG name:"ce-..."` 우회는 쓰지 않는다. 기록 실패는 던지지 않고 요청을 실패시키지 않는다.
- 설정 생성/수정/삭제는 SSO 설정 전용 이벤트(업스트림 카탈로그에 없으면 `CE_*`로 추가)로 조직 스코프 기록하고, 로그인 성공은 기존 `EventType.USER_LOGIN`(`email`, `orgId`, `protocolMode`)을 쓴다. 이벤트 페이로드 타입은 서비스 DTO를 import하지 않는 스냅샷 타입으로 카탈로그(`domains/platform/audit-log/ce/models/catalog/`)가 소유한다.
- **DB 트랜잭션 커밋 후** 기록한다(롤백된 쓰기의 감사 레코드는 허위 기록).
- 자체 호스팅에서 감사 보존이 없으면 이벤트가 드롭되므로, placeholder 채택은 `logger.info`를 최소 보장선으로 함께 남긴다.

### 2.5. 요청 한도
- 공개 로그인 시작/콜백/`resolve`/`providers` 라우트는 인증 토큰이 없으므로 `readLimit`/`writeLimit` 프리셋 대신 **로그인 전용 요청 한도**를 쓴다. SCIM 라우트는 별도의 SCIM 전용 한도를 쓴다([06](./06-scim.md) 2.2).

---

## 3. 데이터베이스 스키마

테이블명: `ce_oauth2_configs` (조직당 1개, `orgId` UNIQUE). 구현된 마이그레이션은 `20261208150000_ce-oauth2-configs.ts`, 정책 컬럼은 `20261210070000_ce-sso-scim-enhancements.ts`와 `20261210100000_ce-sso-configs-columns-fix.ts`에서 추가되었다(재설계로 인한 스키마 변경 없음).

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
| `pruneRemovedGroupMemberships` | `boolean` NOT NULL DEFAULT `true` | `manageGroupMemberships`와 함께 IdP 클레임에서 제거된 그룹 멤버십을 회수(Full Sync) |
| `autoProvisionUsers` | `boolean` NOT NULL DEFAULT `true` | 최초 로그인 시 신규 사용자 자동 생성 여부 |
| `enforceSso` | `boolean` NOT NULL DEFAULT `false` | 조직 SSO 강제 여부 |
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
| `PUT` | `/config` | 설정 생성 또는 수정 (`clientSecret` 생략·빈 문자열 시 기존 암호화 값 유지) |
| `DELETE` | `/config` | 설정 삭제 |
| `POST` | `/config/test-discovery` | 입력한 `discoveryUrl`에 접속해 엔드포인트 메타데이터 미리보기 검증. SSRF 차단 URL 또는 원격 연결 실패/타임아웃(5초) 시 사용자 친화적 메시지와 함께 `400 BadRequestError` |

### 4.2. 공개 SSO 로그인 엔드포인트 (`/api/v1/ce/sso/oauth2/...`)
- 인증: 없음 (공개). 요청 한도는 2.5.

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/providers/:orgSlug` | 조직 슬러그로 활성화된 CE OAuth 2.0/OIDC SSO 메타데이터(`enabled`, `displayName`, `protocolMode`) 조회 |
| `GET` | `/resolve` | `?orgSlug=...` 또는 `?domain=...`으로 활성화된 CE OAuth 2.0/OIDC 조직(`enabled`, `orgSlug`, `displayName`, `protocolMode`) 조회 |
| `GET` | `/login/:orgSlug` | `state`/`nonce`/`PKCE` 생성·저장 후 IdP `authorizationEndpoint`로 `302` 리다이렉트 |
| `GET` | `/callback` | `?code=...&state=...` 검증 → 토큰 교환 → OIDC ID Token JWKS 검증 또는 OAuth2 UserInfo 조회 → 2.3 규칙으로 사용자 식별·프로비저닝·그룹 동기화 → Infisical 세션 쿠키(`jid`) 발급 후 대시보드로 `302` 리다이렉트. 브라우저 요청(`Accept: text/html`)에서 에러가 나면 `/login?ceSsoError=...`로 `302`, API 요청이면 400/403 JSON |

---

## 5. 설정 정책 및 저장 후 런타임 반응

### 5.1. 조직 Enforce SSO · Break-Glass · Auto-Provision · 그룹 Full Sync
- `enforceSso: true`인 조직 소속 사용자는 이메일/비밀번호 로그인 시 `403`으로 차단하고 OIDC SSO 로그인으로 안내한다. 판정은 인증 플러그인이 하며(2.3-7), 조직 관리자(`admin`) 전용 **Break-Glass 로그인 경로(`/login/admin`)**로 우회 복구를 허용한다.
- `autoProvisionUsers: false`이면 신규 사용자 생성을 하지 않는다(기존 사용자·채택 가능한 placeholder만 로그인).
- `manageGroupMemberships: true` + `pruneRemovedGroupMemberships: true` 시 IdP 클레임에서 제거된 그룹 멤버십도 CE 그룹에서 회수한다(Full Sync).

### 5.2. 설정 저장(`PUT`) 직후
- 현재 구현에는 Discovery/JWKS 영속 캐시가 없으므로 무효화할 대상이 없다. 설정을 바꾸면 다음 로그인 요청이 새 `discoveryUrl`/`jwksUri`를 그대로 사용한다.
- `clientSecret`이 빈 문자열이거나 생략되면 기존 KMS 암호화 값을 **보존**하고, 새 값이 전달된 경우에만 재암호화 교체한다.
- `allowedEmailDomains` 변경 시 이미 로그인된 세션은 유지하되 다음 로그인 시도부터 새 목록을 적용한다.

### 5.3. 조직 잠김(Lockout) 방지
- `enforceSso: true` 저장은 `isActive === true`이고 필수 설정(`clientId`, `clientSecret`, `discoveryUrl` 또는 `authorizationEndpoint`+`tokenEndpoint`)이 모두 유효한 경우에만 허용하며, 미완성 상태면 `400 BadRequestError`로 거부한다.
- `isActive: false`로 비활성화하거나 설정을 삭제하면 `enforceSso`를 **자동으로 `false`로 해제**하고, `/resolve`가 즉시 비활성 상태를 반환한다.

### 5.4. SCIM 활성화 전제와의 관계
- 활성 OIDC 설정(`protocolMode: "oidc"`만 해당하며 순수 OAuth 2.0 모드는 `id_token` 서명 검증이 없어 해당하지 않음)은 [06](./06-scim.md) 2.1의 SCIM 활성화 전제 중 한 축이다. 설정을 삭제·비활성화해 전제가 깨지면 기존 SCIM 토큰은 계속 동작하고 새 토큰 발급만 거부되며 관리자에게 경고된다.

---

## 6. 백그라운드 작업

- **JWKS 사전 갱신 크론은 두지 않는다(R3 구현 결과)**: 검증기는 로그인 호출마다 JWKS 해석기를 새로 만들고 영속 캐시가 없어 미리 갱신할 대상이 없다. `ce-sso-oidc-jwks-refresh` 크론과 `CronJobName.CeSsoOidcJwksRefresh`는 삭제했다. 캐시를 도입하려면 그때 `startLocalRefresh`(프로세스 메모리) 또는 keyStore 공유 캐시와 크론 중 하나로 정한다.
- `state`/PKCE 정리용 DB 폴백이나 정리 크론은 두지 않는다(2.2-1).

---

## 7. 프론트엔드 UI 명세 (v3 / v4 패리티)

### 7.1. 조직 SSO 설정 화면
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/`에 **`CeOAuth2SsoSection`** 마운트
- **v4**: `frontend/src/pages/v4/organization/SsoPage/sso/`에 **`CeOAuth2SsoSection`**(`ce-oauth2-section.tsx`) 마운트 (`useV4Adapter` 경유)
- **제공 기능**:
  - 프로토콜 모드 선택 (`OIDC` / `OAuth 2.0`), 설정 방식 선택 (`Discovery URL` / `Custom Endpoints`)
  - Discovery URL 테스트 버튼 (`Test Discovery`) 및 Callback URL 복사 표시 (`{origin}/api/v1/ce/sso/oauth2/callback`)
  - `Client ID`, `Client Secret` (저장됨 배지 표시, 수정 시 선택 입력), `Scopes`, 클레임 매핑(`email`, `name`, `groups`), `Allowed Email Domains`, `PKCE` 토글, `Sync Group Memberships` 토글, `Enforce SSO`, `Auto-Provision Users`, `Prune Removed Group Memberships`, `Enable SSO` 토글
  - 저장(`PUT`), 삭제(`DELETE`), 권한 게이팅(`OrgPermissionSubjects.Sso`), 에러 알림 토스트
- **v4 어댑터**: `frontend/src/pages/v4/data/sso/{contract,live,demo}.ts`에 `useCeOAuth2Config`, `useUpsertCeOAuth2Config`, `useDeleteCeOAuth2Config`, `useTestCeOAuth2Discovery`와 데모 픽스처를 둔다.

### 7.2. 로그인 화면 (`LoginPage` → `LoginSsoPage` / `SsoLoginPage`)
- 메인 로그인 화면(`/login`)의 기존 디자인을 변경하지 않고, 기존 **View SSO options → OIDC**(`/login/oidc`) 흐름에 통합한다.
- v3(`frontend/src/pages/auth/LoginSsoPage/LoginSsoPage.tsx`) 및 v4(`frontend/src/pages/v4/auth/SsoLoginPage/SsoLoginPage.tsx`)의 OIDC 로그인 제출 시 입력한 Work Email 도메인 또는 `organizationSlug`로 `/api/v1/ce/sso/oauth2/resolve`를 조회하고, 활성 CE 설정이 있으면 `/api/v1/ce/sso/oauth2/login/:orgSlug`로 이동한다(미설정 시 기존 `/api/v1/sso/oidc/login`으로 fallback).
- 콜백 에러로 `/login?ceSsoError=...`에 도착하면 v3/v4 로그인 화면에 에러 배너를 표시한다.

### 7.3. i18n (`en`/`ko`)
- 번역 리소스: `frontend/public/locales/{en,ko}/translations.json`.
- 로그인 화면(`ce.auth.*`, v4 `SsoLoginPage`는 `useTranslation()` 도입):
  - `ce.auth.ssoPageTitle` (`"{{type}} Login"` / `"{{type}} 로그인"`)
  - `ce.auth.ssoHeading` (`"Log in with {{type}}"` / `"{{type}}로 로그인"`)
  - `ce.auth.workEmailLabel` (`"Work Email"` / `"업무용 이메일"`)
  - `ce.auth.workEmailPlaceholder` (`"you@company.com"` / `"you@company.com"`)
  - `ce.auth.continueWithProvider` (`"Continue with {{type}}"` / `"{{type}}로 계속하기"`)
  - `ce.auth.backToLogin` (`"Back"` / `"뒤로"`)
  - `ce.auth.invalidWorkEmail` (`"Enter a valid work email first"` / `"올바른 업무용 이메일을 먼저 입력해 주세요."`)
- 설정 화면: v3 `CeOAuth2SsoSection.tsx`와 v4 `ce-oauth2-section.tsx`의 모든 필드(`enforceSso`, `autoProvisionUsers`, `pruneRemovedGroupMemberships` 포함)에 `ce.oauth2Sso.*` `en`/`ko` 키를 적용한다.
- 검증: `ko` 로케일에서 v3/v4 로그인 화면과 설정 화면의 모든 제목·라벨·버튼·툴팁이 한국어로 표시됨을 Playwright로 확인하고, v4 SSO 설정 화면 스크린샷을 포함한다.

---

## 8. TDD 테스트 및 E2E 계획

### 8.1. 백엔드 단위/서비스/라우터 테스트
1. `oauth2-sso-ce-fns.test.ts`:
   - PKCE `S256` 코드 챌린지 생성·검증, `buildAuthorizationUrl` 파라미터 구성
   - OIDC/OAuth2 설정 검증(필수 엔드포인트, 허용 도메인 매칭, URL 스킴 검증)
   - 클레임 추출(`email`, `name`, `groups` — 문자열/배열/중첩 경로 처리)
2. `oauth2-sso-ce-service.test.ts`:
   - 설정 CRUD + 권한 체크(`Sso:Read/Edit/Delete`) + `clientSecret` 암호화 저장 및 비노출 확인
   - OIDC 모드: Mock JWKS로 서명된 유효 `id_token` 검증 성공, 위조 서명·불일치 `nonce`/`aud`/`iss` 거부
   - 순수 OAuth 2.0 모드: 토큰 교환 + UserInfo 응답으로 사용자 프로필 추출 및 로그인
   - 도메인 제한 위반 시 403 거부, `state` 재사용(리플레이) 시 400 거부
   - `manageGroupMemberships: true` 시 일치하는 CE 그룹에 사용자 자동 추가, Full Sync 시 제거된 그룹 회수
   - 2.3 규칙: 이메일 조회 실패 후에만 alias 해석, 다른 조직 alias 미해석, `externalId` 대소문자 구분, 모호 alias 오류, `id` 중복 제거
   - placeholder 채택: 로그인 조직 멤버십 보유 시 채택, 사람이 점유한 계정 거부, 비활성 멤버십은 `ForbiddenRequestError`(새 계정 미생성)
   - 프로필 동기화: 소유 도메인 → 소유 도메인만 이메일 변경, 점유된 주소는 이름만 동기화하고 건너뛴 사유 감사 기록, 동기화 예외가 로그인을 실패시키지 않음
   - `sso-ce-session-service`가 `enforceSso`를 중복 판정하지 않음
3. `oauth2-sso-ce-router.test.ts`:
   - v1/v4 관리 엔드포인트 및 공개 로그인/콜백 라우트 등록, Zod 검증, 로그인 전용 요청 한도 적용
4. 감사 로그: 커밋 후 Recorder 호출(롤백 시 미기록), 설정 변경 전용 이벤트, 카탈로그 타입이 DTO와 호환되는지 컴파일 타임 확인.
5. JWKS 갱신 작업이 다중 파드에서 의도한 방식(로컬 갱신 또는 단일 실행)으로 동작.

### 8.2. 브라우저 E2E 테스트 (Playwright + Podman Compose + 로컬 Mock OIDC/OAuth2 IdP)
- 파일: `e2e/tests/ce-oauth2-sso.spec.ts`
- 스크린샷 디렉터리: `e2e/screenshots/oauth2-sso/`
- 테스트 내부에 Node `http.createServer` + `jose` RS256 키쌍으로 **실제 OIDC + 순수 OAuth 2.0 Mock IdP**를 구동:
  1. 조직 Settings → SSO 탭에서 CE OIDC SSO 설정 저장 및 활성화 (스크린샷)
  2. 새 브라우저 컨텍스트에서 로그인 화면 → 조직 슬러그로 CE OIDC SSO 로그인 → Mock IdP 리다이렉트 → 콜백 → JIT 신규 사용자 자동 생성 + 대시보드 로그인 성공 확인 (스크린샷)
  3. 순수 OAuth 2.0 모드(`protocolMode: "oauth2"`)로 전환 → UserInfo 기반 로그인 성공 확인
  4. 허용되지 않은 이메일 도메인 로그인 시 거부 확인
  5. SCIM이 미리 만든 placeholder 사용자가 OIDC 로그인으로 채택되어 중복 계정 없이 로그인됨 확인(비활성 멤버십이면 거부)

---

## 9. 미결 사항 (결정 필요, 이 문서에서 임의로 정하지 않음)
- **JWKS 갱신 방식**: 위 6장 — 메모리 캐시(`startLocalRefresh`)인지 공유 캐시(크론)인지 구현 시 확정(09 R3).
- **alias 유형·키**: CE OIDC가 저장하는 alias의 `UserAliasType`(기존 OIDC 유형 재사용 여부)과, 순수 OAuth 2.0 모드에서 alias `externalId`로 쓸 식별자(`sub`가 없는 UserInfo의 경우)가 09에 정의되어 있지 않다.
- **감사 이벤트 이름**: SSO 설정 변경과 placeholder 채택 이벤트의 카탈로그 이름은 업스트림 카탈로그 확인 후 확정(09 R1은 `CE_*` 규칙만 정함). 공개 로그인 라우트에서 Recorder에 넘길 actor 형태도 확인이 필요하다.

---

## 10. v3 변경 이력 (09 문서 R1·R3·R8 반영)
- 감사 로그를 Recorder + 전용 이벤트로 교체, `UPDATE_ORG` 우회 폐기 (09 R1).
- 사용자 식별을 alias 규칙·placeholder 채택·프로필 동기화 무중단 규칙으로 정렬 (09 R8).
- JWKS 갱신의 "분산 락 적용" 문구 삭제, 메모리/공유 캐시에 따른 `startLocalRefresh`/크론 구분 (09 R3).
- 조직 SSO 강제 판정 중복 제거, 공개 라우트 로그인 전용 요청 한도 (09 R8).
- `state` 정리 작업 항목 삭제(Redis TTL만 사용).
- 이전 v1.2~v1.3 보완 절(프론트엔드 감사, 교차 감사 정책, 스케줄러, 런타임 반응 계약)을 본문 3~8장으로 병합.

---

## 11. 구현 변경 대상 체크리스트 (구현 미착수)
경로는 `backend/src/` 기준이며 모두 `ee/` 밖입니다. 존재 확인은 `ls`로 했고, 항목 내용은 코드 열람 전 계획입니다.

**코드**
- [ ] `services/sso-ce/sso-ce-session-service.ts` (존재 확인): 사용자 해석을 이메일 → alias 순서로 변경, OIDC placeholder 채택, 프로필 동기화(무중단), `enforceSso` 중복 판정 삭제, 레거시 감사 호출 → Recorder, 그룹 변경을 `within(tx)`/중복 제거 이벤트 규칙에 맞춤 — **부분 완료(2026-12-11): 이메일 → alias 순서 해석(`resolveUsersBySsoExternalId`, 모호하면 `ForbiddenRequestError`), OIDC 전용 placeholder 채택(`adoptProvisionedShadowUser`), 첫 로그인 alias 저장(OIDC `sub`, SAML NameID), 로그인 후 무중단 프로필 동기화(`syncSsoUserProfile`, SSO 강제+도메인 소유일 때만). 미완료: LDAP alias 키(OQ), `enforceSso` 중복 판정 삭제 확인, Recorder 전환, 그룹 변경 `within(tx)` 정렬** — **확인(2026-12-11): `sso-ce-session-service.ts`에 `enforceSso` 참조 없음(중복 판정 이미 제거). 강제 판정은 인증 플러그인 한 곳, 저장 검증은 `sso-ce-policy-fns.ts`**
- [ ] `services/sso-ce/sso-ce-policy-fns.ts` (존재 확인): 로그인 시점 정책만 남기고 강제 판정 로직 제거 여부 점검
- [ ] `services/oauth2-sso-ce/oauth2-sso-ce-service.ts` (존재 확인): `UPDATE_ORG name:"ce-oauth2-sso:..."` 제거 → 전용 이벤트 + 커밋 후 Recorder, 권한 거부를 `permission.assert`로, JWKS 캐시 무효화 유지 — **부분 완료 추가(2026-12-11): 권한 거부를 `permission.assert`로 전환 완료**
- [x] `server/routes/ce/oauth2-sso-ce-router.ts` (존재 확인): 공개 라우트에 로그인 전용 요청 한도 적용 — 완료(2026-12-11): 공개 라우트(`providers`, `resolve`, `login`, `callback`) 모두 `authRateLimit`, `sso-public-rate-limit.test.ts`로 검증
- [x] `lib/cron/cron-job.ts`와 `server/routes/index.ts`의 `CeSsoOidcJwksRefresh` 크론 삭제(핸들러가 빈 조회뿐이었음)
- [x] `domains/platform/audit-log/ce/models/catalog/` (디렉터리 존재 확인): SSO 설정 이벤트 페이로드 스냅샷 타입 추가 — 완료: `CE_SSO_CONFIG_UPSERT`/`DELETE`(`TCeSsoProtocol`)
- [ ] 프론트엔드: `frontend/src/hooks/api/oauth2SsoCe/`, `frontend/src/pages/v4/data/sso/{contract,live,demo}.ts`, v3 `CeOAuth2SsoSection.tsx`, v4 `sso/ce-oauth2-section.tsx` (모두 존재 확인): 정책 필드·i18n 키가 3장·7장과 일치하는지 점검(스키마 변경 없음)

**마이그레이션**
- 재설계로 인한 신규 마이그레이션 없음(`ce_oauth2_configs` 유지).

**테스트**
- [ ] `services/oauth2-sso-ce/*.test.ts`, `services/sso-ce/sso-ce-session-service.test.ts` (존재 확인): 8.1의 alias·채택·프로필 동기화·Recorder 케이스 추가, 감사 로그 `UPDATE_ORG` 어서션 삭제
- [ ] `server/routes/ce/oauth2-sso-ce-router.test.ts` (존재 확인): 요청 한도 케이스 추가
- [ ] `e2e/tests/ce-oauth2-sso.spec.ts` (존재 확인): 8.2-5 시나리오 추가

**삭제**
- [x] 레거시 `auditLogService` 호출과 `ce-oauth2-sso:` 이름 문자열 — 완료: 서비스·라우트에 `UPDATE_ORG` 우회와 `ce-*-sso:` 문자열 없음(Recorder 사용)
- [ ] JWKS 갱신 핸들러 안의 분산 락 코드(있다면)
