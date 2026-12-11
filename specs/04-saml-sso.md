# 04. SAML 2.0 SSO 명세서 (CE Clean-Room)

- **상태**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영). **재설계 구현은 아직 시작하지 않았습니다.** 현재 코드는 이전 구현(v1.3)이며, 이 문서와 차이가 나는 부분은 10장 체크리스트가 구현 변경 대상입니다.
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright + 로컬 RS256 XML-DSig Mock SAML IdP)
- **관련 문서**: [README.md](./README.md), [03-oauth2-sso.md](./03-oauth2-sso.md) (공통 사용자 식별 규칙 2.3), [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1·R2·R3·R4·R8), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md)
- **호환 범위**: SAML 설정 API는 공식 SDK와 terraform에 계약이 없으므로 **공식 클라이언트 호환 대상이 아닙니다**(09 §7.5).

---

## 1. 목적 및 배경

조직(Organization) 단위로 **SAML 2.0 SSO** (SP Metadata XML 제공, SP-Initiated HTTP-Redirect AuthnRequest, HTTP-POST ACS 서명/어설션 검증, 선택적 IdP-Initiated 지원, 그룹 속성 동기화)를 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

사용자 JIT 프로비저닝, 조직 기본 역할 멤버십 부여, CE 그룹 동기화, Infisical 세션 토큰(`jid`) 발급은 공통 파이프라인 **`ssoCeSessionService`**를 재사용하며, 사용자 식별·프로필 동기화·감사·요청 한도의 공통 규칙은 [03 문서 2.3~2.5](./03-oauth2-sso.md)를 따른다.

---

## 2. 도메인 규칙 및 보안 불변식 (Invariants)

1. **X.509 인증서 검증**:
   - IdP 서명 검증용 X.509 인증서(`idpCert`, PEM 형식)는 저장 시 유효한 X.509 인증서(`crypto.X509Certificate`)인지 파싱 검증하며, 유효하지 않으면 `BadRequestError` (400).
   - 인증서는 조직 KMS 데이터 키(AES-256-GCM)로 암호화 저장하며, 조회 응답에는 인증서 지문(`certFingerprint`)과 만료일(`certNotAfter`) 및 `hasIdpCert: boolean`을 반환한다.
2. **XML-DSig 서명 및 어설션 검증 (`@node-saml/node-saml`)**:
   - ACS(`POST /api/v1/ce/sso/saml/acs/:orgSlug`)로 수신한 `SAMLResponse`는 **반드시 등록된 IdP X.509 인증서로 유효한 XML-DSig 서명**(`wantAssertionsSigned` 또는 `wantAuthnResponseSigned`)을 통과해야 한다. 위조·무서명·변조된 응답은 `BadRequestError` (400)로 거부한다.
   - `AudienceRestriction`이 SP Entity ID와 일치해야 하며, `NotBefore` / `NotOnOrAfter` 타임스탬프 유효 기간을 검증한다.
   - **Non-Goal**: SAML Single Logout(SLO)과 XML `EncryptedAssertion` 복호화는 범위 외이며, 수신 시 `400`으로 명확한 안내 메시지를 반환한다.
3. **리플레이 및 CSRF 방지 (`InResponseTo` & Assertion ID 캐시)**:
   - SP-Initiated 로그인 시작(`GET /api/v1/ce/sso/saml/login/:orgSlug`) 시 생성된 `AuthnRequest` ID를 Redis(`keyStore`)에 **10분 TTL**로 저장한다.
   - `allowIdpInitiated: false`(기본값)이면 ACS 응답의 `InResponseTo`가 Redis에 존재하는 유효한 요청 ID여야 하며, 1회 소비(조회 즉시 삭제, 원자적)하여 리플레이를 차단한다.
   - `allowIdpInitiated: true`인 경우에도 수신한 `Assertion` ID를 Redis에 `NotOnOrAfter`까지(최소 10분) 기록하여 동일 어설션의 재전송을 차단한다.
   - 이 키들은 파드 간 공유 상태이므로 `ce-` 접두 + TTL로 keyStore에 두고 프로세스 로컬 캐시를 쓰지 않는다. 별도 정리 작업은 없다(Redis TTL).
4. **URL 안전성 검증**:
   - `entryPoint`(IdP SSO URL)는 `https://`를 기본 요구하며, 비프로덕션(`NODE_ENV !== "production"` 또는 `ALLOW_INSECURE_CE_SSO_URLS=true`)에서만 `http://`를 허용한다.
5. **도메인 허용 목록 (`allowedEmailDomains`)**:
   - 설정된 경우 SAML 어설션에서 추출한 이메일 도메인이 허용 목록에 포함되어야 한다. 미포함 시 `ForbiddenRequestError` (403).
6. **속성 매핑 (Attribute Mapping)**:
   - 이메일: `emailAttribute`(기본값 `email`, 미존재 시 `NameID` fallback)
   - 이름: `firstNameAttribute`(기본값 `firstName`), `lastNameAttribute`(기본값 `lastName`), 또는 `displayName` 분리
   - 그룹: `groupsAttribute`(기본값 `groups`, 문자열 또는 문자열 배열 지원) → `manageGroupMemberships: true`일 때 CE 그룹 동기화
7. **사용자 식별과 프로필 동기화 (03 문서 2.3 공통 규칙)**:
   - 이메일(`users.username`) 정확 조회가 **실패한 뒤에만** `user_aliases`로 해석한다(`orgId`와 조직 범위 alias 유형으로 스코프, `externalId`는 대소문자 구분 정확 일치, 모호하면 오류, `id`로 중복 제거).
   - **SAML은 프로비저닝된 placeholder 채택 대상이 아니다**(업스트림이 의도적으로 제외, OIDC 전용).
   - 프로필 동기화는 조직이 SSO를 강제하고 도메인을 소유한 경우에만 하며(소유 도메인 → 소유 도메인으로만 이메일 변경), 새 주소가 점유되어 있으면 이름만 동기화하고 건너뛴 사유를 감사 기록한다. **프로필 동기화는 로그인을 절대 실패시키지 않는다.**
   - 그룹 소속 변경은 Access Control 서비스의 `within(tx)` 합류를 따르고 제거 이벤트를 중복 발행하지 않는다(`emitRemovalEvent:false`).
   - 조직 SSO 강제 판정은 인증 플러그인이 요청당 한 번 수행하며 ACS 서비스에서 중복 판정하지 않는다.
8. **권한 검사 및 감사 로그**:
   - 설정 조회/저장/삭제: `OrgPermissionSubjects.Sso`에 대한 `Read` / `Edit` / `Delete` 권한 필수. 거부는 `permission.assert(...)`로 던진다.
   - 모든 감사 기록은 `auditLogRecorderService.record(actor, { event })`로 **트랜잭션 커밋 후** 한다. 설정 변경은 SAML 설정 전용 이벤트(카탈로그에 없으면 `CE_*` 추가), 로그인 성공은 `EventType.USER_LOGIN`(`authProvider: AuthMethod.OKTA_SAML` 또는 설정된 SAML `AuthMethod`)을 쓴다. 레거시 `auditLogService`와 `UPDATE_ORG name:"ce-saml-sso:..."` 우회는 쓰지 않는다.
9. **요청 한도**: 공개 로그인/ACS/`resolve`/`metadata` 라우트는 로그인 전용 요청 한도를 쓴다(03 문서 2.5).

---

## 3. 데이터베이스 스키마

테이블명: `ce_saml_configs` (조직당 1개, `orgId` UNIQUE). 구현된 마이그레이션은 `20261208160000_ce-saml-configs.ts`, 정책 컬럼은 `20261210070000_ce-sso-scim-enhancements.ts`와 `20261210100000_ce-sso-configs-columns-fix.ts`에서 추가되었다(재설계로 인한 스키마 변경 없음).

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
| `manageGroupMemberships` | `boolean` NOT NULL DEFAULT `false` | 그룹 동기화 여부 |
| `pruneRemovedGroupMemberships` | `boolean` NOT NULL DEFAULT `true` | 어설션에서 제거된 그룹 멤버십 회수(Full Sync) |
| `autoProvisionUsers` | `boolean` NOT NULL DEFAULT `true` | 최초 로그인 시 신규 사용자 자동 생성 여부 |
| `enforceSso` | `boolean` NOT NULL DEFAULT `false` | 조직 SSO 강제 여부 |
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
| `DELETE` | `/config` | 설정 삭제. 해당 설정의 `saml.certificate` 알림을 함께 정리한다(5.2) |
| `POST` | `/config/parse-idp-metadata` | IdP Metadata XML URL 또는 XML 본문에서 `entryPoint`, `idpIssuer`, `idpCert`를 추출해 반환 |

### 4.2. 공개 SAML 엔드포인트 (`/api/v1/ce/sso/saml/...`)
- 인증: 없음 (공개). 요청 한도는 2장 9항.

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/resolve` | `?orgSlug=...` 또는 `?domain=...`으로 활성화된 CE SAML 조직(`enabled`, `orgSlug`, `displayName`) 조회 |
| `GET` | `/metadata/:orgSlug` | SP Metadata XML (`application/xml`) 반환 (EntityID, ACS URL, NameIDFormat 포함) |
| `GET` | `/login/:orgSlug` | SAML `AuthnRequest` 생성·Redis ID 저장 후 IdP `entryPoint`로 `302` 리다이렉트 |
| `POST` | `/acs/:orgSlug` | `application/x-www-form-urlencoded` (`SAMLResponse`, `RelayState`) 검증 → 2장 7항 규칙으로 사용자 식별·프로비저닝·그룹 동기화 → `jid` 쿠키 발급 후 `/login/select-organization`으로 `302`. 브라우저 요청(`Accept: text/html`)에서 에러가 나면 `/login?ceSsoError=...`로 `302`, API 요청이면 400/403 JSON |

---

## 5. 설정 정책, 저장 후 런타임 반응, 알림

### 5.1. Enforce SSO · Break-Glass · Auto-Provision · 그룹 Full Sync
- `enforceSso: true`, `autoProvisionUsers`, `pruneRemovedGroupMemberships`는 [03 문서 5.1](./03-oauth2-sso.md)과 같은 의미다. `enforceSso` 판정은 인증 플러그인이 하며 관리자 Break-Glass(`/login/admin`)로 복구한다.

### 5.2. 인증서 만료 알림 (`saml.certificate` Alert Provider)
- `services/alert/providers/`에 `saml.certificate` `IResourceAlertProvider`를 구현하고 `alertProviderRegistry.register(...)`로 등록한다(트리거: Scheduled, `findScheduledTargets`가 활성 설정의 `certNotAfter`를 스캔). 임계치는 만료 30일·7일·1일 전과 만료 시이며, 채널(이메일, Slack, 웹훅, PagerDuty), 수신자 해석, 중복 억제, 이력은 알림 모듈이 담당한다. 자체 경고 메일 발송과 이전 인증서의 Dedup 키 무효화 로직은 두지 않는다.
- 설정을 삭제하거나 활성 설정에서 분리하는 모든 경로는 `alertService.deleteAlertsForDeletedResource`를 호출한다(`alerts.resourceId`에 FK가 없어 자동 정리되지 않음).
- 알림 모듈 본체와 CE Provider는 플랜(라이선스) 검사를 넣지 않는다.
- 기존 `ce-saml-cert-expiry-monitor` 크론은 Provider 스캔으로 흡수되어 삭제된다.

### 5.3. 설정 저장(`PUT`) 직후
- 새 `idpCert`가 전달되면 즉시 X.509 파싱으로 `certFingerprint`와 `certNotAfter`를 재계산·저장한다(`idpCert` 생략 시 기존 KMS 암호화 인증서 보존). 알림은 Provider가 다음 스캔에서 새 `certNotAfter`를 읽으므로 별도 호출이 필요 없다.
- `allowIdpInitiated`, `wantAssertionsSigned`, `allowedEmailDomains`, 속성 매핑 변경은 **다음 AuthnRequest 및 ACS POST 요청부터 즉시 적용**된다.

### 5.4. 조직 잠김(Lockout) 방지
- `enforceSso: true` 저장은 `isActive === true`이고 `entryPoint`, `idpCert`가 유효하게 설정된 경우에만 허용한다(미완성 시 `400 BadRequestError`).
- `isActive: false`로 비활성화하거나 설정 삭제 시 `enforceSso`를 **자동으로 `false`로 해제**하며, SAML 리졸버 및 ACS 엔드포인트가 즉시 요청을 거부한다.

### 5.5. SCIM 활성화 전제와의 관계
- 활성(`isActive`) SAML 설정은 [06](./06-scim.md) 2.1의 SCIM 활성화 전제(인증된 이메일 도메인 + 활성 SAML/OIDC) 중 한 축이다. 전제가 깨져도 기존 SCIM 토큰은 유지되고 새 토큰 발급만 거부된다.

---

## 6. 프론트엔드 UI 명세 (v3 / v4 패리티)

### 6.1. 조직 SSO 설정 화면
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/CeSamlSsoSection.tsx` 마운트
- **v4**: `frontend/src/pages/v4/organization/SsoPage/sso/ce-saml-section.tsx` 마운트 (`useV4Adapter("sso")` 경유)
- **제공 기능**:
  - SP Metadata URL 및 ACS URL 표시 + 각각 **Copy** 버튼, Metadata XML 열기 링크, **`Download XML`** 버튼(`data-testid="ce-saml-download-metadata-btn"`; 클릭 시 `/api/v1/ce/sso/saml/metadata/:orgSlug`를 `infisical-sp-metadata-<orgSlug>.xml`로 즉시 다운로드, `download` 속성 또는 `fetch` + `Blob`)
  - IdP SSO URL (`entryPoint`), SP Entity ID (`issuer`), IdP X.509 Certificate (`textarea`, 저장 시 지문·만료일 배지 표시)
  - **IdP Metadata 임포트**(URL 또는 XML 파일 붙여넣기/업로드 → `POST /config/parse-idp-metadata`) 버튼
  - 속성 매핑(`email`, `firstName`, `lastName`, `groups`), `Allowed Email Domains`, `Enable CE SAML SSO`, `Sync Group Memberships`, `Allow IdP-Initiated Login`, `Require Signed Assertions`, `Enforce SSO`, `Auto-Provision Users`, `Prune Removed Group Memberships`
  - 저장(`PUT`), 삭제(`DELETE`), 권한 게이팅(`OrgPermissionSubjects.Sso`), 에러 알림 토스트
- **v4 어댑터**: `frontend/src/pages/v4/data/sso/{contract,live,demo}.ts`에 `useCeSamlConfig`, `useUpsertCeSamlConfig`, `useDeleteCeSamlConfig`, `useParseCeSamlIdpMetadata`와 데모 픽스처를 둔다.

### 6.2. 네이티브 로그인 화면 통합
- 기존 **View SSO options → SAML** (`/login/saml`) 화면(v3 `LoginSsoPage.tsx`, v4 `SsoLoginPage.tsx`)에서 Work Email 도메인 또는 `organizationSlug`로 `/api/v1/ce/sso/saml/resolve` 조회 후, 활성 CE SAML 설정이 있으면 `/api/v1/ce/sso/saml/login/:orgSlug`로 이동한다(미설정 시 기존 경로 fallback). 에러 리다이렉트(`/login?ceSsoError=...`) 시 로그인 화면에 에러 배너를 표시한다.

### 6.3. i18n (`en`/`ko`)
- 로그인 화면은 03 문서 7.3의 `ce.auth.*` 공통 키(`ssoPageTitle`, `ssoHeading`, `workEmailLabel`, `continueWithProvider`, `backToLogin`, `invalidWorkEmail`)를 `type="SAML"` 경로에도 동일하게 적용한다.
- 설정 화면 전체 필드는 `ce.samlSso.*` 키를 쓰며 `ce.samlSso.downloadMetadataXml`(`"Download XML"` / `"XML 다운로드"`)을 포함한다.

---

## 7. TDD 테스트 및 E2E 계획

### 7.1. 백엔드 단위/서비스/라우터 테스트
1. `saml-sso-ce-fns.test.ts`:
   - PEM X.509 인증서 파싱·지문/만료일 추출·잘못된 PEM 거부
   - SAML 설정 검증(`entryPoint` URL, `allowedEmailDomains`)
   - SAML 어설션 프로필에서 이메일(`NameID` fallback), 이름, 그룹 배열 추출
2. `saml-sso-ce-service.test.ts`:
   - 설정 CRUD + 권한 체크 + 인증서 암호화 저장 및 비노출
   - SP Metadata XML 생성 검증, IdP Metadata 파싱
   - 실제 RS256 키쌍으로 XML-DSig 서명된 SAML Response 검증 성공 + 위조 서명 거부 + 리플레이(`InResponseTo`/Assertion ID) 거부 + `allowIdpInitiated: false` 시 IdP-Initiated 거부 + 도메인 제한 403 거부 + SLO/`EncryptedAssertion` 400
   - 사용자 식별: 이메일 조회 실패 후에만 alias 해석, 모호 alias 오류, SAML에서 placeholder 채택 안 함
   - 프로필 동기화가 로그인을 실패시키지 않음, 점유된 주소에는 이름만 동기화하고 사유 기록
   - `saml.certificate` Provider: 만료 임계치 도달 시 대상 반환, 설정 삭제 시 알림 정리, 인증서 교체 후 새 `certNotAfter` 기준
   - 감사: 커밋 후 Recorder 호출, 전용 이벤트
3. `saml-sso-ce-router.test.ts`:
   - v1(관리 4 + 공개 4) / v4(관리 4) 라우트 등록, 로그인 전용 요청 한도

### 7.2. 브라우저 E2E 테스트 (Playwright + Podman Compose + 로컬 RS256 XML-DSig Mock SAML IdP)
- 파일: `e2e/tests/ce-saml-sso.spec.ts`
- 스크린샷 디렉터리: `e2e/screenshots/saml-sso/`
- 테스트 내부에 Node `http.createServer` + 자가 서명 X.509 인증서 + `xml-crypto` RS256 XML-DSig 서명 Mock SAML IdP를 구동:
  1. 조직 Settings → SSO 탭에서 CE SAML 2.0 설정 저장 및 SP Metadata XML 엔드포인트 확인 (스크린샷)
  2. `ce-saml-download-metadata-btn` 클릭 시 `download` 이벤트가 발생하고 XML 본문에 `<EntityDescriptor` 및 `AssertionConsumerService`가 포함됨을 검증
  3. 네이티브 로그인 화면 **View SSO options → SAML → Work Email** → SP-Initiated AuthnRequest → Mock IdP 자동 POST 폼 → ACS 검증 → JIT 신규 사용자 로그인 완료 대시보드 (스크린샷)
  4. SAML 그룹 속성 동기화 결과 확인 (스크린샷)
  5. 비허용 도메인 403 차단 및 위조 서명 400 거부 확인 (스크린샷)

---

## 8. 미결 사항 (결정 필요, 이 문서에서 임의로 정하지 않음)
- **알림 규칙 생성 방식**: `saml.certificate` 알림을 관리자가 알림 설정에서 직접 만드는지, 설정 저장 시 기본 알림을 자동 생성하는지 09에 정의되어 있지 않다. 이전 명세의 "조직 관리자에게 자동 경고"를 유지하려면 후자가 필요하다.
- **감사 이벤트 이름**: SAML 설정 변경 이벤트의 카탈로그 이름과 공개 ACS 라우트에서 Recorder에 넘길 actor 형태는 업스트림 카탈로그 확인 후 확정.
- **alias 유형**: 공통 질문(03 9장) — 어떤 `UserAliasType`을 쓰고 어떤 식별자(`NameID` 또는 속성)를 `externalId`로 저장하는지.

---

## 9. v3 변경 이력 (09 문서 R1·R3·R4·R8 반영)
- 감사 로그를 Recorder + 전용 이벤트로 교체, `UPDATE_ORG` 우회 폐기 (09 R1).
- 인증서 만료 경고를 자체 발송에서 `saml.certificate` Alert Provider로 교체, `ce-saml-cert-expiry-monitor` 크론 폐기, 삭제 시 알림 정리 (09 R4).
- 사용자 식별·프로필 동기화·placeholder 비채택 규칙을 03 문서 2.3과 정렬 (09 R8).
- 스케줄러 "분산 락 적용" 문구 삭제, 리플레이 캐시는 keyStore 공유 상태로 명시 (09 R3).
- 로그인 전용 요청 한도 (09 R8).
- 이전 v1.2~v1.3 보완 절(Metadata 다운로드, 교차 감사 정책, IdP Metadata 임포트, 런타임 반응 계약)을 본문 병합.

---

## 10. 구현 변경 대상 체크리스트 (구현 미착수)
경로는 `backend/src/` 기준이며 모두 `ee/` 밖입니다. "존재 확인"은 `ls`로 확인한 것입니다.

**코드**
- [ ] `services/saml-sso-ce/saml-sso-ce-service.ts` (존재 확인): `UPDATE_ORG name:"ce-saml-sso:..."` 제거 → 전용 이벤트 + 커밋 후 Recorder, 권한 거부 `permission.assert`, 설정 삭제 시 `alertService.deleteAlertsForDeletedResource`, 인증서 만료 Dedup 키 무효화 코드 삭제 — **부분 완료 추가(2026-12-11): 권한 거부를 `permission.assert`로 전환 완료**
- [ ] `services/saml-sso-ce/saml-sso-ce-fns.ts`, `saml-sso-ce-dal.ts` (존재 확인): 변경 필요 여부 점검(스키마 변경 없음)
- [ ] `services/sso-ce/sso-ce-session-service.ts` (존재 확인): 03 문서 체크리스트와 공통(alias 해석, 프로필 동기화, 강제 판정 중복 삭제) — **부분 완료(2026-12-11): 이메일 → alias 순서 해석(`resolveUsersBySsoExternalId`, 모호하면 `ForbiddenRequestError`), OIDC 전용 placeholder 채택(`adoptProvisionedShadowUser`), 첫 로그인 alias 저장(OIDC `sub`, SAML NameID), 로그인 후 무중단 프로필 동기화(`syncSsoUserProfile`, SSO 강제+도메인 소유일 때만). 미완료: LDAP alias 키(OQ), `enforceSso` 중복 판정 삭제 확인, Recorder 전환, 그룹 변경 `within(tx)` 정렬**
- [x] `services/alert/providers/saml-certificate-alert-provider.ts` 신규(파일명은 기존 Provider 명명 규칙 `<name>-alert-provider.ts` 기준 예정, 디렉터리 존재 확인) + `server/routes/index.ts`에 `alertProviderRegistry.register` 추가 (구현: 조직 단위 알림만 지원하므로 설정 삭제 시 정리할 리소스 바인딩 알림이 없다. 알림 규칙 생성 UI(v3/v4)는 미구현)
- [x] `lib/cron/cron-job.ts` (존재 확인, `CeSamlCertExpiryMonitor`): 크론 등록과 핸들러 삭제 — 완료 확인(2026-12-11): `cron-job.ts`에 해당 크론·핸들러가 없고 만료 알림은 `saml.certificate` Alert Provider가 담당
- [x] `server/routes/ce/saml-sso-ce-router.ts` (존재 확인): 공개 라우트 로그인 전용 요청 한도 — 완료(2026-12-11): 공개 `resolve`/`metadata`/`login`/`acs` 모두 `authRateLimit`
- [x] `domains/platform/audit-log/ce/models/catalog/` (존재 확인): SAML 설정 이벤트 페이로드 스냅샷 타입 — 완료: 공용 `CE_SSO_CONFIG_*` 이벤트(protocol=saml)
- [ ] 프론트엔드: `frontend/src/hooks/api/samlSsoCe/`, v3 `CeSamlSsoSection.tsx`, v4 `sso/ce-saml-section.tsx`, `pages/v4/data/sso/*.ts` (모두 존재 확인): 알림 안내 문구가 필요하면 추가, 나머지는 변경 없음

**마이그레이션**
- 재설계로 인한 신규 마이그레이션 없음. 알림 Provider가 `supportsMultipleAlertsPerEvent`를 쓰면 `alert_unique_single_per_event` 인덱스 `NOT IN` 목록에 `saml.certificate` 추가가 필요하다(**미확인**, 사용 여부는 구현 시 결정).

**테스트**
- [ ] `services/saml-sso-ce/*.test.ts`, `server/routes/ce/saml-sso-ce-router.test.ts` (존재 확인): 7.1의 alias, 알림 Provider, Recorder, 요청 한도 케이스 추가, 인증서 만료 자체 경고/Dedup 테스트 삭제
- [ ] `e2e/tests/ce-saml-sso.spec.ts` (존재 확인): 변경 없음 또는 7.2 시나리오 정합 확인

**삭제**
- [x] `ce-saml-cert-expiry-monitor` 핸들러와 자체 경고 발송 코드, 레거시 `auditLogService` 호출
