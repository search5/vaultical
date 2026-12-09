# 06. SCIM 2.0 Provisioning (CE Clean-Room 명세서)

- **버전**: v1.0
- **작성일**: 2026-12-08
- **상태**: 구현 및 E2E 검증 완료
- **범위**: Infisical CE(Community Edition) 환경에서 외부 IdP(Okta, Microsoft Entra ID, Google Workspace, OneLogin, JumpCloud 등)가 조직의 사용자와 그룹을 자동 프로비저닝·동기화·비활성화할 수 있는 **SCIM 2.0 (RFC 7643 / RFC 7644)** 서버, 조직 단위 Bearer 토큰 관리, SCIM 이벤트 로그 및 v3/v4 Provisioning 관리 UI.
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, RFC 7643 (SCIM Core Schema) 및 RFC 7644 (SCIM Protocol) 공개 표준과 기존 CE 조직·멤버십·CE 그룹 테이블 위에 독자 설계한다.

---

## 1. 목적 및 배경

1. 3-5단계에서 구현한 OAuth 2.0/OIDC, SAML 2.0, LDAP SSO는 사용자가 로그인할 때(JIT) 계정을 생성하지만, 퇴사자 즉시 비활성화·그룹 멤버십 사전 동기화 등 **라이프사이클 자동화**에는 SCIM 2.0 프로비저닝이 필요하다.
2. 조직 관리자가 CE 전용 SCIM 2.0 Base URL(`/api/v1/ce/scim/v2`)과 Bearer 토큰을 발급해 외부 IdP에 등록하면, IdP가 표준 SCIM 2.0 프로토콜로 사용자(`Users`)와 그룹(`Groups`)을 생성·조회·수정·비활성화·삭제할 수 있게 한다.
3. 프로비저닝된 그룹은 2단계(Access Controls)에서 구축한 조직 CE 그룹(`groups` / `user_group_membership`)과 동일 테이블을 공유하므로, 그룹 기반 역할·접근 제어가 즉시 연동된다.

---

## 2. 핵심 요구사항 (Functional Requirements)

### 2.1 SCIM Bearer 토큰 관리 (조직 단위)
- 조직 관리자가 `OrgPermissionSubjects.Scim` 권한으로 조직별 SCIM Bearer 토큰을 생성·조회·폐기할 수 있다.
- 토큰 형식: `scim_ce_<64자리 소문자 hex>` (crypto.randomBytes(32)).
- 보안 저장:
  - DB(`ce_scim_tokens`)에는 토큰의 **SHA-256 해시(`tokenHash`)**와 화면 식별용 앞 14자(`tokenPrefix`, 예: `scim_ce_a1b2c3`)만 저장한다.
  - 평문 토큰은 **생성 응답 시 1회만 반환**하며, 이후 목록 조회 API에서는 절대 반환하지 않는다.
- 만료(`ttlDays`): 선택값(1-3650일). 생략 또는 `null`이면 무기한 토큰으로 발급한다.
- 마지막 사용 시각(`lastUsedAt`): 해당 토큰으로 SCIM 2.0 요청이 인증될 때마다 갱신한다.
- 폐기(`DELETE /tokens/:tokenId`): DB에서 즉시 삭제하며, 삭제 직후 해당 토큰으로 요청 시 `401 Unauthorized` SCIM 에러를 반환한다.

### 2.2 SCIM 2.0 프로토콜 공통 규격 (`/api/v1/ce/scim/v2/...`)
- **인증**: `Authorization: Bearer <token>` 헤더 필수. 누락·불일치·만료 시 `401`과 SCIM 표준 에러 본문을 반환한다.
- **Content-Type**:
  - 요청: `application/scim+json` 및 `application/json` 모두 파싱 지원.
  - 응답: 모든 SCIM 2.0 응답(에러 포함)은 `Content-Type: application/scim+json; charset=utf-8` 헤더로 반환한다.
- **표준 에러 형식 (RFC 7644 §3.12)**:
  ```json
  {
    "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
    "status": "404",
    "scimType": "uniqueness",
    "detail": "User with this email already exists in the organization."
  }
  ```
- **Discovery 엔드포인트**:
  - `GET /ServiceProviderConfig`: `patch.supported: true`, `filter.supported: true`, `bulk.supported: false`, `etag.supported: false`, `authenticationSchemes: [{ type: "oauthbearertoken", ... }]` 반환.
  - `GET /ResourceTypes`: `User`, `Group` 리소스 타입 정의 반환.
  - `GET /Schemas`: `urn:ietf:params:scim:schemas:core:2.0:User`, `urn:ietf:params:scim:schemas:core:2.0:Group` 스키마 정의 반환.

### 2.3 SCIM 2.0 Users (`/api/v1/ce/scim/v2/Users`)
- 리소스 표현 (RFC 7643 §4.1):
  - `schemas`: `["urn:ietf:params:scim:schemas:core:2.0:User"]`
  - `id`: 사용자 UUID (`users.id`)
  - `externalId`: IdP 외부 식별자 (선택, `ce_scim_user_links` 또는 멤버십 메타로 보관 가능 — 본 명세에서는 `ce_scim_external_ids` 테이블로 `orgId + resourceType + resourceId ↔ externalId` 매핑 관리)
  - `userName`: 정규화된 소문자 이메일 (`users.email`)
  - `name`: `{ givenName, familyName, formatted }`
  - `displayName`: `firstName + lastName` 또는 `email`
  - `emails`: `[{ value: email, type: "work", primary: true }]`
  - `active`: 조직 멤버십 활성 여부 (`memberships.isActive`)
  - `meta`: `{ resourceType: "User", created, lastModified, location }`
- 지원 연산:
  1. `GET /Users`:
     - 쿼리: `startIndex` (1-based, 기본 1), `count` (기본 100, 최대 200), `filter` (선택).
     - 지원 필터: `userName eq "..."`, `emails.value eq "..."`, `externalId eq "..."` (대소문자 무시, 큰따옴표 값 파싱).
     - 응답: `urn:ietf:params:scim:api:messages:2.0:ListResponse` (`totalResults`, `startIndex`, `itemsPerPage`, `Resources`).
  2. `GET /Users/:id`: 조직 소속 사용자 단건 조회. 미소속/미존재 시 `404`.
  3. `POST /Users`:
     - 이메일 추출: `userName` (이메일 형식) 또는 `emails` 중 `primary: true` 또는 첫 번째 값. 유효한 이메일이 아니면 `400` (`invalidValue`).
     - 이미 해당 조직 멤버로 존재하면 `409 Conflict` (`scimType: "uniqueness"`).
     - 신규 사용자면 `users` 레코드 생성(`isAccepted: true`, `isEmailVerified: true`, `authMethods: []`), 기존 사용자면 재사용.
     - 조직 `memberships` (`status: "accepted"`, `isActive: body.active ?? true`) 및 `membership_roles` (`organizations.defaultMembershipRole || "member"`) 생성.
     - `externalId`가 있으면 `ce_scim_external_ids`에 저장.
     - 응답: `201 Created` + SCIM User 리소스.
  4. `PUT /Users/:id`:
     - `name.givenName`, `name.familyName`, `active`, `externalId` 전체 갱신.
     - `active: false` → `memberships.isActive = false` (조직 접근 즉시 비활성화), `active: true` → 재활성화.
     - 응답: `200 OK` + 갱신된 SCIM User 리소스.
  5. `PATCH /Users/:id`:
     - `schemas`에 `urn:ietf:params:scim:api:messages:2.0:PatchOp` 포함, `Operations` 배열 순차 적용.
     - Okta / Entra ID 호환 연산 모두 지원:
       - `path: "active"`, `value: false | true | "false" | "true"`
       - `path` 생략 + `value: { active: false, name: { givenName, familyName }, externalId }`
       - `path: "name.givenName"`, `path: "name.familyName"`, `path: "externalId"`, `path: "userName"`
     - 응답: `200 OK` + 갱신된 SCIM User 리소스.
  6. `DELETE /Users/:id`:
     - 해당 조직의 `user_group_membership`에서 제거 후 `memberships` 삭제(`membership_roles` cascade) 및 `ce_scim_external_ids` 정리.
     - 응답: `204 No Content`.

### 2.4 SCIM 2.0 Groups (`/api/v1/ce/scim/v2/Groups`)
- 리소스 표현 (RFC 7643 §4.2):
  - `schemas`: `["urn:ietf:params:scim:schemas:core:2.0:Group"]`
  - `id`: 그룹 UUID (`groups.id`)
  - `externalId`: IdP 외부 그룹 ID (선택, `ce_scim_external_ids`)
  - `displayName`: 그룹명 (`groups.name`)
  - `members`: `[{ value: userId, display: email, $ref: ".../Users/<userId>" }]`
  - `meta`: `{ resourceType: "Group", created, lastModified, location }`
- 지원 연산:
  1. `GET /Groups`:
     - `startIndex`, `count`, `filter` (`displayName eq "..."`, `externalId eq "..."`) 지원, `ListResponse` 반환.
  2. `GET /Groups/:id`: 조직 소속 그룹 단건 + 멤버 목록 조회. 미존재 시 `404`.
  3. `POST /Groups`:
     - `displayName` 필수. `slug`는 `displayName`을 kebab-case로 정규화하여 생성.
     - 동일 조직 내 이름 또는 슬러그 충돌 시 `409 Conflict` (`scimType: "uniqueness"`).
     - `groups` 테이블에 생성 후 `members` 배열이 주어지면 조직 소속 `userId`만 `user_group_membership`에 연결.
     - 응답: `201 Created` + SCIM Group 리소스.
  4. `PUT /Groups/:id`:
     - `displayName`, `externalId`, `members` 전체 교체 (기존 멤버 중 새 목록에 없는 멤버 제거, 새 멤버 추가).
     - 응답: `200 OK` + 갱신된 SCIM Group 리소스.
  5. `PATCH /Groups/:id`:
     - `Operations` 배열 순차 적용:
       - `op: "replace"` + `path: "displayName"` (또는 path 없이 `value: { displayName }`): 그룹명 변경.
       - `op: "add"` + `path: "members"` + `value: [{ value: userId }]` (또는 `{ value: userId }`): 멤버 추가(중복 무시).
       - `op: "replace"` + `path: "members"` + `value: [{ value: userId }]`: 멤버 전체 교체.
       - `op: "remove"` + `path: "members[value eq \"<userId>\"]"`: 특정 멤버 제거.
       - `op: "remove"` + `path: "members"` + `value: [{ value: userId }]`: 지정된 멤버들 제거 (value 미지정 시 전체 멤버 제거).
     - 응답: `200 OK` + 갱신된 SCIM Group 리소스.
  6. `DELETE /Groups/:id`:
     - 조직 소속 `groups` 행 삭제(`user_group_membership` cascade) 및 `ce_scim_external_ids` 정리.
     - 응답: `204 No Content`.

### 2.5 SCIM 프로비저닝 이벤트 로그 (`ce_scim_events`)
- 모든 SCIM 2.0 변경 요청(`POST`, `PUT`, `PATCH`, `DELETE` on `/Users`, `/Groups`) 실행 후 결과를 `ce_scim_events`에 기록한다.
- 기록 항목: `orgId`, `tokenId` (nullable, 토큰 삭제 후에도 로그 유지), `method`, `path`, `resourceType` (`User` | `Group`), `resourceId`, `statusCode`, `summary`, `createdAt`.
- 관리 API `GET /api/v1/ce/scim/events` (및 `/api/v4/ce/scim/events`)에서 최신순 최대 100건 조회 가능.

---

## 3. 데이터 모델 (DB 마이그레이션)

신규 마이그레이션: `backend/src/db/migrations/20261208180000_ce-scim-tables.ts`

1. **`ce_scim_tokens`**:
   - `id` (`uuid` PK, default `gen_random_uuid()`)
   - `orgId` (`uuid` NOT NULL, FK → `organizations.id` ON DELETE CASCADE)
   - `description` (`string(255)` NOT NULL, default `""`)
   - `tokenPrefix` (`string(32)` NOT NULL)
   - `tokenHash` (`string(128)` NOT NULL, UNIQUE)
   - `ttlDays` (`integer` NULL)
   - `expiresAt` (`timestamp` NULL)
   - `lastUsedAt` (`timestamp` NULL)
   - `createdByUserId` (`uuid` NULL, FK → `users.id` ON DELETE SET NULL)
   - `createdAt`, `updatedAt` (`timestamps`)
2. **`ce_scim_external_ids`**:
   - `id` (`uuid` PK)
   - `orgId` (`uuid` NOT NULL, FK → `organizations.id` ON DELETE CASCADE)
   - `resourceType` (`string(16)` NOT NULL — `'User'` | `'Group'`)
   - `resourceId` (`uuid` NOT NULL)
   - `externalId` (`string(512)` NOT NULL)
   - `createdAt`, `updatedAt`
   - UNIQUE `(orgId, resourceType, resourceId)`
   - INDEX `(orgId, resourceType, externalId)`
3. **`ce_scim_events`**:
   - `id` (`uuid` PK)
   - `orgId` (`uuid` NOT NULL, FK → `organizations.id` ON DELETE CASCADE)
   - `tokenId` (`uuid` NULL, FK → `ce_scim_tokens.id` ON DELETE SET NULL)
   - `method` (`string(16)` NOT NULL)
   - `path` (`string(512)` NOT NULL)
   - `resourceType` (`string(16)` NOT NULL)
   - `resourceId` (`string(128)` NULL)
   - `statusCode` (`integer` NOT NULL)
   - `summary` (`string(512)` NOT NULL)
   - `createdAt` (`timestamp` NOT NULL, default `now()`)
   - INDEX `(orgId, createdAt)`

---

## 4. API 명세

### 4.1 관리 API (인증 필요 — v1 및 v4 미러링)
- `GET /api/v1/ce/scim/tokens` & `GET /api/v4/ce/scim/tokens` (`OrgPermissionActions.Read` on `Scim`)
- `POST /api/v1/ce/scim/tokens` & `POST /api/v4/ce/scim/tokens` (`OrgPermissionActions.Create` on `Scim`)
  - 본문: `{ description: string, ttlDays?: number | null }`
  - 응답: `{ token: TCeScimTokenPublic, scimToken: string }` (평문 1회 반환)
- `DELETE /api/v1/ce/scim/tokens/:tokenId` & `DELETE /api/v4/ce/scim/tokens/:tokenId` (`OrgPermissionActions.Delete` on `Scim`)
- `GET /api/v1/ce/scim/events` & `GET /api/v4/ce/scim/events` (`OrgPermissionActions.Read` on `Scim`, `limit` 기본 50, 최대 100)

### 4.2 SCIM 2.0 프로비저닝 API (SCIM Bearer 토큰 인증 — `/api/v1/ce/scim/v2`)
- `GET /ServiceProviderConfig`, `GET /ResourceTypes`, `GET /Schemas`
- `GET /Users`, `GET /Users/:id`, `POST /Users`, `PUT /Users/:id`, `PATCH /Users/:id`, `DELETE /Users/:id`
- `GET /Groups`, `GET /Groups/:id`, `POST /Groups`, `PUT /Groups/:id`, `PATCH /Groups/:id`, `DELETE /Groups/:id`

---

## 5. 백엔드 모듈 구조

- `backend/src/services/scim-ce/scim-ce-types.ts`: SCIM 2.0 User/Group/ListResponse/PatchOp/Error 타입 및 관리 DTO.
- `backend/src/services/scim-ce/scim-ce-fns.ts`: 순수 함수
  - `generateScimToken()`: `{ rawToken, tokenPrefix, tokenHash }`
  - `hashScimToken(rawToken)`: SHA-256 hex
  - `parseScimFilter(filter)`: `{ attr, value } | null` (`userName eq "..."`, `emails.value eq "..."`, `displayName eq "..."`, `externalId eq "..."`)
  - `parseScimMemberRemovalPath(path)`: `members[value eq "..."]`에서 `userId` 추출
  - `extractScimEmail(payload)`: `userName` / `emails`에서 정규화 이메일 추출
  - `slugifyGroupName(displayName)`: kebab-case 슬러그 생성
  - `formatScimUser(...)`, `formatScimGroup(...)`, `formatScimListResponse(...)`, `formatScimError(...)`
- `backend/src/services/scim-ce/scim-ce-dal.ts`: `ce_scim_tokens`, `ce_scim_external_ids`, `ce_scim_events` 및 조직 Users/Groups 트랜잭션 DAL.
- `backend/src/services/scim-ce/scim-ce-service.ts`: 토큰 관리(권한 체크), Bearer 토큰 인증, Users/Groups 전체 CRUD + PatchOp, 이벤트 기록.
- `backend/src/server/routes/ce/scim-ce-router.ts`: v1/v4 관리 라우터 + `/api/v1/ce/scim/v2` 프로비저닝 라우터(`application/scim+json` content-type parser 및 SCIM 에러 핸들러 포함).
- `backend/src/server/routes/index.ts`, `v1/index.ts`, `v4/index.ts`, `fastify.d.ts`: DI 배선.

---

## 6. 프론트엔드 설계 (v3 & v4 패리티)

### 6.1 API 훅 및 v4 어댑터
- `frontend/src/hooks/api/scimCe/index.ts`:
  - `useListCeScimTokens()`
  - `useCreateCeScimToken()`
  - `useDeleteCeScimToken()`
  - `useListCeScimEvents(limit?)`
- `frontend/src/pages/v4/data/sso/`: `contract.ts`, `live.ts`, `demo.ts`에 `ceScim` 메서드 확장 (`useCeScimTokens`, `useCreateCeScimToken`, `useDeleteCeScimToken`, `useCeScimEvents`).

### 6.2 Provisioning 탭 UI (v3 & v4)
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgProvisioningTab/CeScimSection.tsx` → `OrgProvisioningTab.tsx`에 마운트.
- **v4**: `frontend/src/pages/v4/organization/SsoPage/provisioning/ce-scim-section.tsx` → `ProvisioningTab.tsx`에 마운트 (`@infisical/cipher/ui/*` + `useV4Adapter("sso")` 전용).
- UI 구성 요소 (양쪽 동일 기능):
  - **SCIM 2.0 Base URL** (`${window.location.origin}/api/v1/ce/scim/v2`) 읽기 전용 표시 및 복사 버튼.
  - **토큰 발급 폼**: Description 입력, TTL(일수, 선택) 입력, **Generate SCIM Token** 버튼 (`OrgPermissionActions.Create` 게이팅).
  - **1회용 토큰 표시 배너** (`data-testid="ce-scim-new-token-banner"`): 생성 직후 평문 토큰 표시 + 복사 버튼 + 닫기 버튼.
  - **발급된 토큰 테이블** (`data-testid="ce-scim-tokens-list"`): Description, Prefix, Expires At, Last Used, Revoke 버튼 (`OrgPermissionActions.Delete` 게이팅).
  - **SCIM 이벤트 로그 테이블** (`data-testid="ce-scim-events-list"`): Time, Method, Resource, Status, Summary + Refresh 버튼.

---

## 7. 테스트 및 검증 계획

### 7.1 백엔드 단위 테스트 (Vitest)
- `scim-ce-fns.test.ts`: 토큰 생성/해시, `parseScimFilter`, `parseScimMemberRemovalPath`, `extractScimEmail`, `slugifyGroupName`, SCIM 리소스/에러 포맷터.
- `scim-ce-service.test.ts`: 토큰 생성/조회/폐기/권한 거부, 만료/유효 Bearer 인증, Users CRUD + 중복 409 + PatchOp(`active: false`, pathless object), Groups CRUD + 중복 409 + PatchOp(`add`/`replace`/`remove` with filter path), 이벤트 기록.
- `scim-ce-router.test.ts`: v1/v4 관리 라우트 및 v1 SCIM 2.0 프로비저닝 라우트 전체 등록 검증.

### 7.2 실제 브라우저 E2E 테스트 (Playwright)
- 테스트 파일: `e2e/tests/ce-scim.spec.ts`
- 검증 시나리오 및 전체 스크린샷 (`e2e/screenshots/scim/`):
  1. `01-org-ce-scim-token-created.png`: Provisioning 탭에서 SCIM 토큰 생성 후 1회용 평문 토큰 배너와 SCIM Base URL 확인.
  2. `02-scim-provisioned-group-members.png`: 발급된 Bearer 토큰으로 실제 HTTP SCIM 2.0 호출(`GET /ServiceProviderConfig`, `POST /Users`, `GET /Users?filter=userName eq "..."`, `POST /Groups`, `PATCH /Groups/:id` 멤버 추가, `PATCH /Users/:id` 비활성화/재활성화) 수행 후 조직 CE Groups 화면에 SCIM 그룹 및 멤버가 실시간 반영된 모습 확인.
  3. `03-scim-events-log.png`: Provisioning 탭의 CE SCIM Events 테이블에 User/Group 프로비저닝 이력이 기록된 화면 확인.
  4. `04-scim-token-revoked.png`: SCIM 토큰 폐기 후 목록에서 제거되고, 폐기된 토큰으로 `GET /api/v1/ce/scim/v2/Users` 호출 시 `401` SCIM 표준 에러 반환 검증.

---

## 8. 미확인 사항
- 현재 추가 미확인 사항 없음. (기존 `specs/OPEN_QUESTIONS.md` 유지)


---

## 9. 프론트엔드 정밀 감사 Full-Feature 보완 명세 (v1.2)

> 2026-12-09 v3/v4 프론트엔드 전수 감사 결과를 반영한 보완 명세입니다.

### 9.1 v4 SCIM 이벤트 로그 Refresh 버튼 패리티
- **대상 파일**:
  - `frontend/src/pages/v4/data/contract.ts`: `V4QueryResult<TData>`에 옵셔널 `refetch?: () => unknown;` 추가 (기존 live React Query 반환값과 자동 호환, demo 어댑터는 no-op 또는 생략 허용).
  - `frontend/src/pages/v4/organization/SsoPage/provisioning/ce-scim-section.tsx`: `CE SCIM Events` `SettingsCard` 헤더 `actions` 슬롯에 **Refresh 버튼**(`data-testid="ce-scim-events-refresh-btn"`, 키 `ce.common.refresh`)을 배치하고 클릭 시 `refetchEvents?.()`를 호출한다.
- **검증 기준**: v4 Provisioning 탭에서 SCIM 이벤트 생성 직후 `ce-scim-events-refresh-btn` 클릭 시 최신 이벤트 행이 즉시 갱신됨을 확인한다.


### 9.2 교차 감사 추가 프로토콜·세션 무효화·감사 로그·i18n 계약 (v1.3)
1. **사용자 비활성화 시 즉시 세션 무효화 및 SCIM 그룹→프로젝트/역할 연동**:
   - `PATCH /Users/:id` 또는 `PUT /Users/:id`로 `active: false`가 전달되면 조직 멤버십 비활성화와 동시에 해당 사용자의 기존 활성 JWT/Refresh 토큰 세션을 즉시 무효화(`authTokenVersion` 증가 또는 세션 삭제)한다.
   - SCIM으로 프로비저닝된 CE 그룹(`ce_groups`)은 2단계 Access Controls의 프로젝트 그룹 할당 및 조직 커스텀 역할 매핑(`ce_group_role_mappings`)과 자동 연동되어 IdP 그룹 변경이 프로젝트 접근 권한에 즉시 반영된다.
2. **표준 에러 계약 및 공통 Audit Log 연동**:
   - 미지원 복합 SCIM 필터(`and`, `or`, `co`, `sw`, `pr` 등) 수신 시 RFC 7644 표준 에러 `{ schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: "400", scimType: "invalidFilter", detail: "..." }`를 반환한다.
   - `ce_scim_events` 기록과 병행하여 Infisical 공통 `auditLogService`에도 `CE_SCIM_TOKEN_*`, `CE_SCIM_USER_*`, `CE_SCIM_GROUP_*` 이벤트를 기록한다.
3. **설정 화면 `ko` i18n 계약**:
   - v3 `CeScimSection.tsx` 및 v4 `ce-scim-section.tsx` 전체 문구(Base URL 복사, 토큰 생성/폐기, 이벤트 테이블, Refresh 버튼 포함)에 `ce.scim.*` 및 `ce.common.refresh` `en`/`ko` 키를 적용하고 `ko` 로케일에서 검증한다.


### 9.3 백그라운드 스케줄러 명세
- **`ce-scim-token-expiry-sweep`** (Cron: 매일 03:30 UTC, 분산 락 적용):
  - 만료된 `ce_scim_tokens`를 정리(또는 만료 상태 표시)하고, 만료 14일·3일 전 토큰에 대해 조직 관리자에게 갱신 경고 알림(중복 억제)을 발송한다.
- **`ce-scim-events-retention-sweep`** (Cron: 매일 04:00 UTC, 분산 락 적용):
  - `ce_scim_events` 테이블의 보존 기간(기본 90일)을 초과한 오래된 프로비저닝 이벤트 레코드를 배치 삭제하여 테이블 무한 비대화를 방지한다.


### 9.4 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **SCIM 토큰 생성(`POST /tokens`) 직후**:
  - 평문 Bearer 토큰은 생성 응답에 **단 1회만 반환**하며(DB에는 SHA-256 해시만 저장, 재조회 불가), 생성 즉시 `/api/v1/ce/scim/v2/*` 호출에 유효하다.
- **SCIM 토큰 폐기(`DELETE /tokens/:id`) 직후**:
  - 별도 토큰 캐시 없이 매 요청마다 DB 해시를 검증하므로, 폐기 즉시 다음 SCIM API 요청부터 **0초 지연으로 `401 Unauthorized`** 를 반환한다.
- **SCIM 사용자 비활성화(`active: false`) 직후**:
  - 조직 멤버십 비활성화와 동시에 해당 사용자의 기존 활성 JWT/Refresh 세션을 즉시 무효화하여 다음 API 호출을 차단한다.
