# 04. SAML 2.0 SSO 명세서 (CE Clean-Room)

- **상태**: Draft v1.1 (브라우저 ACS 에러 시 `/login?ceSsoError=...` 리다이렉트 및 v3/v4 로그인 화면 에러 배너 표시 추가)
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright + 로컬 RS256 XML-DSig Mock SAML IdP)
- **관련 문서**: [README.md](./README.md), [03-oauth2-sso.md](./03-oauth2-sso.md), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md)

---

## 1. 목적 및 배경

조직(Organization) 단위로 **SAML 2.0 SSO** (SP Metadata XML 제공, SP-Initiated HTTP-Redirect AuthnRequest, HTTP-POST ACS 서명/어설션 검증, 선택적 IdP-Initiated 지원, 그룹 속성 동기화)를 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

사용자 JIT 프로비저닝, 조직 기본 역할 멤버십 부여, CE 그룹 자동 동기화, Infisical 세션 토큰(`jid`) 발급은 3단계에서 구축한 공통 파이프라인 **`ssoCeSessionService`**를 재사용한다.

---

## 2. 도메인 규칙 및 보안 불변식 (Invariants)

1. **X.509 인증서 검증**:
   - IdP 서명 검증용 X.509 인증서(`idpCert`, PEM 형식)는 저장 시 유효한 X.509 인증서(`crypto.X509Certificate`)인지 파싱 검증하며, 유효하지 않으면 `BadRequestError` (400).
   - 인증서는 조직 KMS 데이터 키(AES-256-GCM)로 암호화 저장하며, 조회 응답에는 인증서 지문(`certFingerprint`)과 만료일(`certNotAfter`) 및 `hasIdpCert: boolean`을 반환한다(필요 시 관리 UI 표시용 요약 제공).
2. **XML-DSig 서명 및 어설션 검증 (`@node-saml/node-saml`)**:
   - ACS(`POST /api/v1/ce/sso/saml/acs/:orgSlug`)로 수신한 `SAMLResponse`는 **반드시 등록된 IdP X.509 인증서로 유효한 XML-DSig 서명**(`wantAssertionsSigned` 또는 `wantAuthnResponseSigned`)을 통과해야 한다. 위조·무서명·변조된 응답은 `BadRequestError` (400)로 거부한다.
   - `AudienceRestriction`이 SP Entity ID와 일치해야 하며, `NotBefore` / `NotOnOrAfter` 타임스탬프 유효 기간을 검증한다.
3. **리플레이 및 CSRF 방지 (`InResponseTo` & Assertion ID 캐시)**:
   - SP-Initiated 로그인 시작(`GET /api/v1/ce/sso/saml/login/:orgSlug`) 시 생성된 `AuthnRequest` ID를 Redis(`keyStore`)에 **10분 TTL**로 저장한다.
   - `allowIdpInitiated: false`(기본값)인 경우 ACS 응답의 `InResponseTo`가 Redis에 존재하는 유효한 요청 ID여야 하며, 1회 소비(조회 즉시 삭제)하여 리플레이를 차단한다.
   - `allowIdpInitiated: true`인 경우에도 수신한 `Assertion` ID를 Redis에 `NotOnOrAfter`까지(최소 10분) 기록하여 동일 어설션의 재전송(리플레이)을 차단한다.
4. **URL 안전성 검증**:
   - `entryPoint`(IdP SSO URL)는 `https://`를 기본 요구하며, 비프로덕션(`NODE_ENV !== "production"` 또는 `ALLOW_INSECURE_CE_SSO_URLS=true`)에서만 `http://`를 허용한다.
5. **도메인 허용 목록 (`allowedEmailDomains`)**:
   - 설정된 경우 SAML 어설션에서 추출한 이메일 도메인이 허용 목록에 포함되어야 한다. 미포함 시 `ForbiddenRequestError` (403).
6. **속성 매핑 (Attribute Mapping)**:
   - 이메일: `emailAttribute`(기본값 `email`, 미존재 시 `NameID` fallback)
   - 이름: `firstNameAttribute`(기본값 `firstName`), `lastNameAttribute`(기본값 `lastName`), 또는 `displayName` 분리
   - 그룹: `groupsAttribute`(기본값 `groups`, 문자열 또는 문자열 배열 지원) → `manageGroupMemberships: true`일 때 CE 그룹 자동 동기화
7. **권한 검사 및 감사 로그**:
   - 설정 조회/저장/삭제: `OrgPermissionSubjects.Sso`에 대한 `Read` / `Edit` / `Delete` 권한 필수.
   - 설정 변경 시 `EventType.UPDATE_ORG` (`name: "ce-saml-sso:..."`), 로그인 성공 시 `EventType.USER_LOGIN` (`authProvider: AuthMethod.OKTA_SAML` 또는 설정된 SAML `AuthMethod`) 기록.

---

## 3. 데이터베이스 스키마 (신규 마이그레이션)

테이블명: `ce_saml_configs` (조직당 1개, `orgId` UNIQUE)

| 컬럼 | 타입 | 설명 |
| --- | --- | --- |
| `id` | `uuid` PK | 설정 ID |
| `orgId` | `uuid` NOT NULL UNIQUE FK(`organizations.id` CASCADE) | 소속 조직 |
| `isActive` | `boolean` NOT NULL DEFAULT `false` | 활성화 여부 |
| `displayName` | `varchar(64)` NOT NULL DEFAULT `'SAML SSO'` | 표시명 |
| `entryPoint` | `varchar(512)` NOT NULL | IdP SSO URL (HTTP-Redirect) |
| `issuer` | `varchar(512)` NOT NULL | SP Entity ID (기본값: `{origin}/api/v1/ce/sso/saml/metadata/{orgSlug}`) |
| `idpIssuer` | `varchar(512)` NULL | IdP Entity ID (선택 검증) |
| `encryptedIdpCert` | `bytea` NOT NULL | KMS 암호화된 IdP X.509 PEM 인증서 |
| `certFingerprint` | `varchar(128)` NULL | 인증서 SHA-256 지문 |
| `certNotAfter` | `timestamptz` NULL | 인증서 만료 시각 |
| `emailAttribute` | `varchar(128)` NOT NULL DEFAULT `'email'` | 이메일 속성명 |
| `firstNameAttribute` | `varchar(128)` NOT NULL DEFAULT `'firstName'` | 이름 속성명 |
| `lastNameAttribute` | `varchar(128)` NOT NULL DEFAULT `'lastName'` | 성 속성명 |
| `groupsAttribute` | `varchar(128)` NOT NULL DEFAULT `'groups'` | 그룹 속성명 |
| `allowedEmailDomains` | `text` NULL | 쉼표 구분 허용 도메인 목록 |
| `manageGroupMemberships` | `boolean` NOT NULL DEFAULT `false` | 그룹 자동 동기화 여부 |
| `allowIdpInitiated` | `boolean` NOT NULL DEFAULT `false` | IdP-Initiated 로그인 허용 여부 |
| `wantAssertionsSigned` | `boolean` NOT NULL DEFAULT `true` | Assertion 서명 필수 여부 |
| `createdAt` / `updatedAt` | `timestamptz` | 타임스탬프 |

---

## 4. API 명세 (별도 CE 경로)

### 4.1. 관리용 CE API (`/api/v1/ce/sso/saml/...` 및 `/api/v4/ce/sso/saml/...`)
- v1 인증: `AuthMode.JWT`, `AuthMode.OAUTH`
- v4 인증: `AuthMode.JWT`, `AuthMode.IDENTITY_ACCESS_TOKEN`, `AuthMode.OAUTH`

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/config` | 현재 조직의 CE SAML 2.0 설정 조회 (미설정 시 `{ config: null }`) |
| `PUT` | `/config` | 설정 생성 또는 수정 (`idpCert` 생략 시 기존 암호화 인증서 유지) |
| `DELETE` | `/config` | 설정 삭제 |

### 4.2. 공개 SAML 엔드포인트 (`/api/v1/ce/sso/saml/...`)
- 인증: 없음 (공개)

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/resolve` | `?orgSlug=...` 또는 `?domain=...`으로 활성화된 CE SAML 조직(`enabled`, `orgSlug`, `displayName`) 조회 |
| `GET` | `/metadata/:orgSlug` | SP Metadata XML (`application/xml`) 반환 (EntityID, ACS URL, NameIDFormat 포함) |
| `GET` | `/login/:orgSlug` | SAML `AuthnRequest` 생성·Redis ID 저장 후 IdP `entryPoint`로 `302` 리다이렉트 |
| `POST` | `/acs/:orgSlug` | `application/x-www-form-urlencoded` (`SAMLResponse`, `RelayState`) 검증 → JIT 프로비저닝·그룹 동기화 → `jid` 쿠키 발급 후 `/login/select-organization`으로 `302` 리다이렉트 (브라우저 요청 `Accept: text/html`에서 에러 발생 시 `/login?ceSsoError=...`로 `302` 리다이렉트, API 요청 시 400/403 JSON 반환) |

---

## 5. 프론트엔드 UI 명세 (v3 / v4 패리티)

### 5.1. 조직 SSO 설정 화면
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/`에 **`CeSamlSsoSection`** 마운트
- **v4**: `frontend/src/pages/v4/organization/SsoPage/sso/`에 **`CeSamlSsoSection`** 마운트 (`useV4Adapter("sso")` 경유)
- **제공 기능**:
  - SP Metadata URL 및 ACS URL 표시 + 각각 **Copy** 버튼 (Metadata XML 열기 링크 포함)
  - IdP SSO URL (`entryPoint`), SP Entity ID (`issuer`), IdP X.509 Certificate (`textarea`, 저장 시 지문·만료일 배지 표시)
  - 속성 매핑(`email`, `firstName`, `lastName`, `groups`), `Allowed Email Domains`, `Enable CE SAML SSO`, `Sync Group Memberships`, `Allow IdP-Initiated Login`, `Require Signed Assertions`
  - 저장(`PUT`), 삭제(`DELETE`), 권한 게이팅(`OrgPermissionSubjects.Sso`), 에러 알림 토스트

### 5.2. 네이티브 로그인 화면 통합 (v3 / v4 패리티)
- 기존 **View SSO options → SAML** (`/login/saml`) 화면(`LoginSsoPage.tsx`, `SsoLoginPage.tsx`)에서 Work Email 도메인 또는 `organizationSlug`로 `/api/v1/ce/sso/saml/resolve` 조회 후, 활성 CE SAML 설정이 있으면 자동으로 `/api/v1/ce/sso/saml/login/:orgSlug`로 이동한다(미설정 시 기존 경로 fallback).

---

## 6. TDD 테스트 및 E2E 계획

### 6.1. 백엔드 단위/서비스/라우터 테스트
1. `saml-sso-ce-fns.test.ts`:
   - PEM X.509 인증서 파싱·지문/만료일 추출·잘못된 PEM 거부
   - SAML 설정 검증(`entryPoint` URL, `allowedEmailDomains`)
   - SAML 어설션 프로필에서 이메일(`NameID` fallback), 이름, 그룹 배열 추출
2. `saml-sso-ce-service.test.ts`:
   - 설정 CRUD + 권한 체크 + 인증서 암호화 저장 및 비노출
   - SP Metadata XML 생성 검증
   - 실제 RS256 키쌍으로 XML-DSig 서명된 SAML Response 검증 성공 + 위조 서명 거부 + 리플레이(`InResponseTo`/Assertion ID) 거부 + `allowIdpInitiated: false` 시 IdP-Initiated 거부 + 도메인 제한 403 거부
3. `saml-sso-ce-router.test.ts`:
   - v1(7개: 관리 3 + 공개 4) / v4(3개: 관리 3) 라우트 등록, 감사 로그 확인

### 6.2. 브라우저 E2E 테스트 (Playwright + Podman Compose + 로컬 RS256 XML-DSig Mock SAML IdP)
- 파일: `e2e/tests/ce-saml-sso.spec.ts`
- 스크린샷 디렉터리: `e2e/screenshots/saml-sso/`
- 테스트 내부에 Node `http.createServer` + 자가 서명 X.509 인증서 + `xml-crypto` RS256 XML-DSig 서명 Mock SAML IdP를 구동:
  1. 조직 Settings → SSO 탭에서 CE SAML 2.0 설정 저장 및 SP Metadata XML 엔드포인트 확인 (스크린샷)
  2. 네이티브 로그인 화면 **View SSO options → SAML → Work Email** → SP-Initiated AuthnRequest → Mock IdP 자동 POST 폼 → ACS 검증 → JIT 신규 사용자 로그인 완료 대시보드 (스크린샷)
  3. SAML 그룹 속성 자동 동기화 결과 확인 (스크린샷)
  4. 비허용 도메인 403 차단 및 위조 서명 400 거부 확인 (스크린샷)


---

## 7. 프론트엔드 정밀 감사 Full-Feature 보완 명세 (v1.2)

> 2026-12-09 v3/v4 프론트엔드 전수 감사 결과를 반영한 보완 명세입니다.

### 7.1 SP Metadata XML 직접 다운로드 컨트롤 추가 (v3 & v4)
- **대상 파일**:
  - v3: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/CeSamlSsoSection.tsx`
  - v4: `frontend/src/pages/v4/organization/SsoPage/sso/ce-saml-section.tsx`
- **동작 명세**:
  - SP Metadata URL 행에 기존 `Copy` 버튼 옆에 `Download XML` 버튼(`data-testid="ce-saml-download-metadata-btn"`)을 배치한다.
  - 클릭 시 `/api/v1/ce/sso/saml/metadata/:orgSlug` 응답을 `infisical-sp-metadata-<orgSlug>.xml` 파일명으로 즉시 로컬 다운로드한다(`download` 속성 또는 `fetch` + `Blob` 다운로드, 백엔드 `Content-Disposition: attachment` 옵션 호환).
  - 번역 키: `ce.samlSso.downloadMetadataXml` (`"Download XML"` / `"XML 다운로드"`).

### 7.2 SAML 로그인 페이지 v3/v4 `ko` i18n 전면 적용
- 3단계 `ce.auth.*` 공통 키(`ssoPageTitle`, `ssoHeading`, `workEmailLabel`, `continueWithProvider`, `backToLogin`, `invalidWorkEmail`)를 v3 `LoginSsoPage.tsx` 및 v4 `SsoLoginPage.tsx`의 `type="SAML"` 경로에도 동일하게 적용한다.

### 7.3 보완 검증 기준
- Playwright E2E(`e2e/tests/ce-saml-sso.spec.ts`)에서 `ce-saml-download-metadata-btn` 클릭 시 `download` 이벤트가 발생하고 다운로드된 XML 본문에 `<EntityDescriptor` 및 `AssertionConsumerService`가 포함됨을 검증한다.


### 7.4 교차 감사 추가 정책·IdP Metadata 임포트·v4 어댑터·i18n 계약 (v1.3)
1. **조직 Enforce SSO · Break-Glass · Auto-Provision · 그룹 Full Sync**:
   - `ce_saml_sso_configs`에 `enforceSso` (boolean 기본 `false`), `autoProvisionUsers` (boolean 기본 `true`), `pruneRemovedGroupMemberships` (boolean 기본 `true`)를 추가하며, 3단계와 동일한 Break-Glass 관리자 복구 및 그룹 Full Sync 규칙을 적용한다.
2. **IdP Metadata XML 임포트 및 Non-Goal 범위 명시**:
   - 관리자가 IdP Metadata XML URL 또는 XML 파일을 붙여넣기/업로드하면 `entryPoint`, `idpIssuer`, `idpCert`를 자동 추출하는 `POST /api/v1|v4/ce/sso/saml/config/parse-idp-metadata` 및 UI 임포트 버튼을 제공한다.
   - **Non-Goal 명시**: SAML Single Logout (SLO) 및 XML `EncryptedAssertion` 복호화는 본 CE 범위 외로 명시하며, 수신 시 `400`으로 명확한 안내 메시지를 반환한다.
3. **v4 어댑터 및 설정 화면 `ko` i18n**:
   - `frontend/src/pages/v4/data/sso/{contract,live,demo}.ts`에 `useCeSamlConfig`, `useUpsertCeSamlConfig`, `useDeleteCeSamlConfig`, `useParseCeSamlIdpMetadata` 및 데모 픽스처를 등록하고, v3/v4 `CeSamlSsoSection` 전체 필드에 `ce.samlSso.*` `en`/`ko` 키를 적용한다.


### 7.5 백그라운드 스케줄러 명세
- **`ce-saml-cert-expiry-monitor`** (Cron: 매일 03:00 UTC, 분산 락 적용):
  - 활성화된 `ce_saml_sso_configs`의 IdP X.509 인증서 만료일(`notAfter`)을 점검하여 만료 30일·7일·1일 전 및 만료 시 조직 관리자에게 경고 알림(이메일/Webhook/공통 Alerting, 동일 임계치 1회 중복 억제) 및 감사 로그를 기록한다.
- **`ce-saml-replay-cache-cleanup`**: SAML `Assertion ID` 및 `InResponseTo` 리플레이 방지 키는 Redis TTL로 자동 만료한다.


### 7.6 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **설정 저장(`PUT`) 직후**:
  - 새 `idpCert`가 전달되면 즉시 X.509 파싱을 수행해 `certFingerprint`와 `certExpiresAt`을 재계산·저장하고, 이전 인증서의 만료 알림 Dedup 키를 무효화한다(`idpCert` 생략 시 기존 KMS 암호화 인증서 보존).
  - `allowIdpInitiated`, `wantAssertionsSigned`, `allowedEmailDomains`, 속성 매핑 변경은 **다음 AuthnRequest 및 ACS POST 요청부터 즉시 적용**된다.
- **조직 잠김(Lockout) 방지 안전장치**:
  - `enforceSso: true` 저장은 `isActive === true`이고 `entryPoint`, `idpCert`가 유효하게 설정된 경우에만 허용한다(미완성 시 `400 BadRequestError`).
  - `isActive: false`로 비활성화하거나 설정 삭제(`DELETE`) 시 `enforceSso`를 **자동으로 `false`로 안전 해제**하며, SAML 리졸버 및 ACS 엔드포인트가 즉시 요청을 거부한다.
