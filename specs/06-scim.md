# 06. SCIM 2.0 Provisioning (CE Clean-Room 명세서)

- **버전**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영)
- **작성일**: 2026-12-08 (v3.0 개정 2026-12-11)
- **상태**: 설계 확정, **재설계 구현은 아직 시작하지 않았습니다.** 이전 구현(v1.3)의 "구현 및 E2E 검증 완료"는 이전 코드 기준이며, 이 문서와 차이가 나는 부분은 10장 체크리스트가 구현 변경 대상입니다.
- **범위**: Infisical CE(Community Edition) 환경에서 외부 IdP(Okta, Microsoft Entra ID, Google Workspace, OneLogin, JumpCloud 등)가 조직의 사용자와 그룹을 자동 프로비저닝·동기화·비활성화할 수 있는 **SCIM 2.0 (RFC 7643 / RFC 7644)** 서버, 조직 단위 Bearer 토큰 관리, SCIM 이벤트 로그 및 v3/v4 Provisioning 관리 UI.
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, RFC 7643 (SCIM Core Schema) 및 RFC 7644 (SCIM Protocol) 공개 표준과 기존 CE 조직·멤버십·CE 그룹 테이블 위에 독자 설계한다.
- **관련 문서**: [03-oauth2-sso.md](./03-oauth2-sso.md) (공통 사용자 식별 규칙 2.3~2.5), [04](./04-saml-sso.md), [05](./05-ldap-sso.md), [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1·R2·R3·R4·R8), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (`OQ-011`)
- **호환 범위**: SCIM은 공식 SDK와 terraform에 계약이 없으므로 **공식 클라이언트 호환 대상이 아닙니다**(09 §7.5). 호환 대상은 RFC 7644 표준과 IdP(Okta, Entra ID 등)입니다.

---

## 1. 목적 및 배경

1. OAuth 2.0/OIDC, SAML 2.0, LDAP SSO는 사용자가 로그인할 때(JIT) 계정을 생성하지만, 퇴사자 즉시 비활성화·그룹 멤버십 사전 동기화 등 **라이프사이클 자동화**에는 SCIM 2.0 프로비저닝이 필요하다.
2. 조직 관리자가 CE 전용 SCIM 2.0 Base URL(`/api/v1/ce/scim/v2`)과 Bearer 토큰을 발급해 외부 IdP에 등록하면, IdP가 표준 SCIM 2.0 프로토콜로 사용자(`Users`)와 그룹(`Groups`)을 생성·조회·수정·비활성화·삭제할 수 있게 한다.
3. 프로비저닝된 그룹은 Access Controls에서 구축한 조직 CE 그룹(`groups` / `user_group_membership`)과 동일 테이블을 공유하므로, 그룹 기반 역할·접근 제어가 연동된다.

---

## 2. 핵심 요구사항 (Functional Requirements)

### 2.1 SCIM 활성화 전제와 Bearer 토큰 관리 (조직 단위)
- **활성화 전제 (OQ-011, 사용자 결정 2026-12-11)**: 조직에 **인증된 이메일 도메인이 있고, 활성(`isActive`) 상태의 SAML 또는 OIDC 설정이 있어야** SCIM을 활성화한다(IdP가 권위 있는 조직에서만 프로비저닝과 이메일 변경을 허용해야 계정 탈취 경로가 닫힘). LDAP만 설정되었거나 설정이 비활성이면 충족하지 않는다. LDAP은 SAML/OIDC와 함께 쓸 수 있으나, 이메일 원천이 SCIM을 보내는 IdP와 다르면 LDAP 로그인 프로필 동기화와 SCIM 이메일 변경이 서로 덮어쓸 수 있으므로(마지막 쓰기 우선) 같은 원천을 쓰는 구성을 권장한다. OIDC는 `protocolMode: "oidc"`(discovery, custom 모두)만 인정한다. 순수 OAuth 2.0 모드(`protocolMode: "oauth2"`)는 `id_token` 서명 검증 없이 UserInfo 클레임을 그대로 쓰므로 인정하지 않는다(03 2.1).
  - 검증 시점: **SCIM 토큰 생성(및 SCIM 활성화) 시**. 미충족이면 `400 BadRequestError`로 거부하고, 메시지에 부족한 전제(이메일 도메인 미인증, 활성 SAML/OIDC 없음)를 구체적으로 적는다. UI도 같은 사유를 안내한다.
  - 전제가 나중에 깨져도(도메인 해제, SSO 비활성화·삭제) **이미 발급된 토큰은 계속 동작**하고, **새 토큰 발급만 거부**한다. 대신 관리자에게 경고한다(`scim.token` Alert Provider 또는 앱 내 안내, 방식은 2.6).
- 조직 관리자가 `OrgPermissionSubjects.Scim` 권한으로 조직별 SCIM Bearer 토큰을 생성·조회·폐기할 수 있다. 거부는 `permission.assert(...)`로 던진다.
- 토큰 형식: `scim_ce_<64자리 소문자 hex>` (crypto.randomBytes(32)).
- 보안 저장:
  - DB(`ce_scim_tokens`)에는 토큰의 **SHA-256 해시(`tokenHash`)**와 화면 식별용 앞 14자(`tokenPrefix`, 예: `scim_ce_a1b2c3`)만 저장한다.
  - 평문 토큰은 **생성 응답 시 1회만 반환**하며, 이후 목록 조회 API에서는 절대 반환하지 않는다.
- 만료(`ttlDays`): 선택값(1-3650일). 생략 또는 `null`이면 무기한 토큰으로 발급한다. 만료 판정은 인증 시 `expiresAt <= now()` 비교로 한다(크론 지터에 의존하지 않음).
- 마지막 사용 시각(`lastUsedAt`): 해당 토큰으로 SCIM 2.0 요청이 인증될 때마다 갱신한다.
- 폐기(`DELETE /tokens/:tokenId`): DB에서 즉시 삭제하며, 삭제 직후 해당 토큰으로 요청 시 `401 Unauthorized` SCIM 에러를 반환한다. 별도 토큰 캐시 없이 매 요청마다 DB 해시를 검증하므로 0초 지연으로 반영된다. 토큰이 삭제되면 해당 토큰의 `scim.token` 알림을 `alertService.deleteAlertsForDeletedResource`로 정리한다.
- 평문 토큰은 생성 즉시 `/api/v1/ce/scim/v2/*` 호출에 유효하다.

### 2.2 SCIM 2.0 프로토콜 공통 규격 (`/api/v1/ce/scim/v2/...`)
- **인증**: `Authorization: Bearer <token>` 헤더 필수. 누락·불일치·만료 시 `401`과 SCIM 표준 에러 본문을 반환한다.
- **요청 한도**: SCIM 라우트는 공개 SSO 라우트의 로그인 전용 한도와 분리된 **SCIM 전용 한도**를 쓴다. IdP 대량 동기화를 고려해 더 높게 잡으며 기본값은 토큰(없으면 IP)당 `CE_SCIM_RATE_LIMIT_PER_MINUTE = 600`회/분이다(조정 가능한 설정 상수). 한도 초과는 `429`와 SCIM 에러 본문을 반환한다.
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
  미지원 복합 SCIM 필터(`and`, `or`, `co`, `sw`, `pr` 등)는 `{ status: "400", scimType: "invalidFilter", detail: "..." }`를 반환한다.
- **Discovery 엔드포인트**:
  - `GET /ServiceProviderConfig`: `patch.supported: true`, `filter.supported: true`, `bulk.supported: false`, `etag.supported: false`, `authenticationSchemes: [{ type: "oauthbearertoken", ... }]` 반환.
  - `GET /ResourceTypes`: `User`, `Group` 리소스 타입 정의 반환.
  - `GET /Schemas`: `urn:ietf:params:scim:schemas:core:2.0:User`, `urn:ietf:params:scim:schemas:core:2.0:Group` 스키마 정의 반환.

### 2.3 SCIM 2.0 Users (`/api/v1/ce/scim/v2/Users`)

#### 사용자 식별 규칙 (03 문서 2.3 공통 규칙과 동일)
- 사용자 `externalId`는 **`user_aliases`** 규칙을 따른다. SSO 로그인이 `externalId`를 `user_aliases`에 저장하므로, SCIM `userName` 매칭은 사용자의 **모든 alias**에 대해 사용자별 `EXISTS`로 수행한다(최신 alias만 비교하면 사용자가 목록에서 사라져 IdP가 재프로비저닝함). 부정 필터(`ne`, `not`)가 올바르도록 사용자별 `EXISTS`를 쓰고, 목록은 `startIndex` 페이징을 위해 전순서를 유지한다.
- 식별자로 사용자를 해석하는 모든 경로는 이메일(`users.username`) 정확 조회가 **실패한 뒤에만** alias로 해석하고, `orgId`와 조직 범위 alias 유형으로 스코프하며, `externalId`는 대소문자 구분 정확 일치, 모호하면 오류(추측 금지), 결과는 `id`로 중복 제거한다.
- **이메일 변경**: 이메일이 바뀌는 업데이트는 조직이 SSO를 강제하고 소유 도메인에서 소유 도메인으로 바꾸는 경우에만 허용하며(기존 계정 개명), 새 주소가 다른 계정에 점유되어 있으면 `409`(`scimType: "uniqueness"`). 다음 SSO 로그인에서 덮어써질 셀프서비스 이메일 변경은 거부한다. (SSO 로그인 쪽 프로필 동기화는 점유된 주소에 이름만 동기화하고 **로그인을 절대 실패시키지 않는다**.)

#### 리소스 표현 (RFC 7643 §4.1)
  - `schemas`: `["urn:ietf:params:scim:schemas:core:2.0:User"]`
  - `id`: 사용자 UUID (`users.id`)
  - `externalId`: IdP 외부 식별자 (선택). 사용자의 경우 `user_aliases`에 저장한다(Group의 `externalId` 저장소는 8장 미결 사항).
  - `userName`: 정규화된 소문자 이메일 (`users.email`)
  - `name`: `{ givenName, familyName, formatted }`
  - `displayName`: `firstName + lastName` 또는 `email`
  - `emails`: `[{ value: email, type: "work", primary: true }]`
  - `active`: 조직 멤버십 활성 여부 (`memberships.isActive`)
  - `meta`: `{ resourceType: "User", created, lastModified, location }`

#### 지원 연산
  1. `GET /Users`:
     - 쿼리: `startIndex` (1-based, 기본 1), `count` (기본 100, 최대 200), `filter` (선택).
     - 지원 필터: `userName eq "..."`, `emails.value eq "..."`, `externalId eq "..."` (대소문자 무시, 큰따옴표 값 파싱; `userName` 매칭은 위 alias `EXISTS` 규칙).
     - 응답: `urn:ietf:params:scim:api:messages:2.0:ListResponse` (`totalResults`, `startIndex`, `itemsPerPage`, `Resources`).
  2. `GET /Users/:id`: 조직 소속 사용자 단건 조회. 미소속/미존재 시 `404`.
  3. `POST /Users`:
     - 이메일 추출: `userName` (이메일 형식) 또는 `emails` 중 `primary: true` 또는 첫 번째 값. 유효한 이메일이 아니면 `400` (`invalidValue`).
     - 이미 해당 조직 멤버로 존재하면 `409 Conflict` (`scimType: "uniqueness"`).
     - 신규 사용자면 `users` 레코드(placeholder)를 생성하고, 기존 사용자면 재사용한다. SCIM이 만든 계정은 수락·이메일 인증 상태(`isAccepted: true`, `isEmailVerified: true`)이므로 **placeholder 채택이 아니라 SCIM이 저장한 alias로 로그인 시 매칭**된다. placeholder 채택(09 R8, 03 문서 2.3-3)은 *초대되었으나 아직 수락하지 않은* placeholder에만 적용되며 SCIM 계정은 채택 대상이 아니다. 
     - 조직 `memberships` (`status: "accepted"`, `isActive: body.active ?? true`) 및 `membership_roles` (`organizations.defaultMembershipRole || "member"`) 생성. **그룹 → 조직 역할 매핑은 사용자의 최초 프로비저닝 시에만 적용**하고 이미 프로비저닝된 사용자의 역할은 덮어쓰지 않는다(매뉴얼).
     - `externalId`가 있으면 사용자 alias(`user_aliases`)로 저장.
     - 응답: `201 Created` + SCIM User 리소스.
  4. `PUT /Users/:id`:
     - `name.givenName`, `name.familyName`, `active`, `externalId` 전체 갱신. 이메일 변경은 위 이메일 변경 규칙.
     - `active: false` → `memberships.isActive = false` (조직 접근 즉시 비활성화), `active: true` → 재활성화.
     - 응답: `200 OK` + 갱신된 SCIM User 리소스.
  5. `PATCH /Users/:id`:
     - `schemas`에 `urn:ietf:params:scim:api:messages:2.0:PatchOp` 포함, `Operations` 배열 순차 적용.
     - Okta / Entra ID 호환 연산 모두 지원:
       - `path: "active"`, `value: false | true | "false" | "true"`
       - `path` 생략 + `value: { active: false, name: { givenName, familyName }, externalId }`
       - `path: "name.givenName"`, `path: "name.familyName"`, `path: "externalId"`, `path: "userName"` (이메일 변경 규칙 적용)
     - 응답: `200 OK` + 갱신된 SCIM User 리소스.
  6. `DELETE /Users/:id`:
     - 해당 조직의 `user_group_membership`에서 제거 후 `memberships` 삭제(`membership_roles` cascade) 및 SCIM이 만든 externalId 연결 정리(alias 행 처리는 8장 미결 사항).
     - 응답: `204 No Content`.

#### 비활성화 시 세션 무효화
- `PATCH`/`PUT`으로 `active: false`가 전달되면 멤버십 비활성화와 **같은 트랜잭션에서** `ce.scim.user.deactivated.v1` 이벤트를 아웃박스로 발행한다(`eventEmitterService.within(tx).emit`). 소비자가 사용자의 활성 JWT/Refresh 세션을 무효화하며 멱등이다(전달은 적어도 한 번, 순서 비보장). 응답은 이벤트 전달을 기다리지 않는다. 소비자 이름은 `ce-` 접두 규칙을 따르며 한번 정하면 바꾸지 않는다.
- 이 비활성화는 중요 보안 이벤트이므로 Recorder 기록과 함께 `logger.info`를 최소 보장선으로 남긴다(자체 호스팅에서 감사 보존이 없으면 이벤트가 드롭됨).

### 2.4 SCIM 2.0 Groups (`/api/v1/ce/scim/v2/Groups`)
- 리소스 표현 (RFC 7643 §4.2):
  - `schemas`: `["urn:ietf:params:scim:schemas:core:2.0:Group"]`
  - `id`: 그룹 UUID (`groups.id`)
  - `externalId`: IdP 외부 그룹 ID (선택, 저장소는 8장 미결 사항)
  - `displayName`: 그룹명 (`groups.name`)
  - `members`: `[{ value: userId, display: email, $ref: ".../Users/<userId>" }]`
  - `meta`: `{ resourceType: "Group", created, lastModified, location }`
- **소속 동기화와 역할 매핑 분리**: 그룹 소속 동기화(`members` 변경)는 CE 그룹(`groups`, `user_group_membership`)에 반영한다. 그룹 → 조직 역할 매핑은 2.3의 최초 프로비저닝 규칙(이미 프로비저닝된 사용자의 역할은 덮어쓰지 않음)을 따른다. CE 그룹은 독자 구현을 유지하되 소속 변경은 Access Control 서비스의 `within(tx)` 합류를 따르고 제거 이벤트(`access-control.membership.removed.v1` / `organization.membership.removed.v1`)를 중복 발행하지 않는다(`emitRemovalEvent:false`). 그룹 변경에 따른 프로젝트 접근 권한 변화는 별도 캐시 무효화 호출 없이 다음 요청부터 반영된다(0초 지연, 09 R7).
- 지원 연산:
  1. `GET /Groups`: `startIndex`, `count`, `filter` (`displayName eq "..."`, `externalId eq "..."`) 지원, `ListResponse` 반환.
  2. `GET /Groups/:id`: 조직 소속 그룹 단건 + 멤버 목록 조회. 미존재 시 `404`.
  3. `POST /Groups`:
     - `displayName` 필수. `slug`는 `displayName`을 kebab-case로 정규화하여 생성.
     - 동일 조직 내 이름 또는 슬러그 충돌 시 `409 Conflict` (`scimType: "uniqueness"`).
     - `groups` 테이블에 생성 후 `members` 배열이 주어지면 조직 소속 `userId`만 `user_group_membership`에 연결.
     - 응답: `201 Created` + SCIM Group 리소스.
  4. `PUT /Groups/:id`: `displayName`, `externalId`, `members` 전체 교체 (기존 멤버 중 새 목록에 없는 멤버 제거, 새 멤버 추가). 응답: `200 OK`.
  5. `PATCH /Groups/:id`: `Operations` 배열 순차 적용:
     - `op: "replace"` + `path: "displayName"` (또는 path 없이 `value: { displayName }`): 그룹명 변경.
     - `op: "add"` + `path: "members"` + `value: [{ value: userId }]` (또는 `{ value: userId }`): 멤버 추가(중복 무시).
     - `op: "replace"` + `path: "members"` + `value: [{ value: userId }]`: 멤버 전체 교체.
     - `op: "remove"` + `path: "members[value eq \"<userId>\"]"`: 특정 멤버 제거.
     - `op: "remove"` + `path: "members"` + `value: [{ value: userId }]`: 지정된 멤버들 제거 (value 미지정 시 전체 멤버 제거).
     - 응답: `200 OK` + 갱신된 SCIM Group 리소스.
  6. `DELETE /Groups/:id`: 조직 소속 `groups` 행 삭제(`user_group_membership` cascade) 및 externalId 연결 정리. 응답: `204 No Content`.

### 2.5 SCIM 프로비저닝 이벤트 로그와 감사 로그
- **이벤트 로그 (`ce_scim_events`)**: 프로비저닝 이력 *조회용*이다. 모든 SCIM 2.0 변경 요청(`POST`, `PUT`, `PATCH`, `DELETE` on `/Users`, `/Groups`) 실행 후 결과를 기록한다. 기록 항목: `orgId`, `tokenId` (nullable, 토큰 삭제 후에도 로그 유지), `method`, `path`, `resourceType` (`User` | `Group`), `resourceId`, `statusCode`, `summary`, `createdAt`. 관리 API `GET /api/v1/ce/scim/events` (및 `/api/v4/ce/scim/events`)에서 최신순 최대 100건 조회 가능.
- **감사 로그**: 감사 용도는 `auditLogRecorderService.record(actor, { event })`로 별도 기록하며 `ce_scim_events`와 목적별로 *병행*한다. 이벤트는 카탈로그에 SCIM 토큰·사용자·그룹 단위로 추가(업스트림 카탈로그에 없으면 `CE_*` 규칙, 이름은 구현 시 확정). **트랜잭션 커밋 후** 기록하고, 기록 실패는 SCIM 응답을 실패시키지 않는다. 레거시 `auditLogService`는 쓰지 않는다.

### 2.6 백그라운드 작업과 알림
- **토큰 만료 알림 (`scim.token` Alert Provider)**: `services/alert/providers/`에 `scim.token` `IResourceAlertProvider`를 구현하고 `alertProviderRegistry.register(...)`로 등록한다(트리거: Scheduled, `findScheduledTargets`가 만료 14일·3일 전 토큰을 반환). 채널, 수신자 해석, 중복 억제, 이력은 알림 모듈이 담당하며 자체 경고 메일 발송은 두지 않는다. CE Provider에는 플랜 검사를 넣지 않는다. 토큰 폐기·삭제 시 알림을 정리한다(2.1).
- **전제 훼손 경고**: 활성화 전제가 깨진 조직에는 기존 토큰이 살아 있음을 관리자에게 경고한다. 경고 수단(알림 Provider 또는 앱 내 안내)은 구현 시 정한다.
- **만료 토큰 정리**: 만료된 `ce_scim_tokens`는 `expiresAt <= now()` 기준으로 정리(또는 만료 표시)하는 하우스키핑만 남는다. 인증의 정합성은 요청 시점 판정이 보장하므로 이 작업이 늦어도 만료 토큰은 거부된다. 삭제 시 알림을 정리한다.
- **`ce-scim-events-retention-sweep`** (Cron: 매일 04:00 UTC): `ce_scim_events`에서 보존 기간(기본 90일)을 초과한 레코드를 배치 삭제한다. Cron Manager가 *정확히 한 번* 실행을 보장하므로 핸들러 내부에 락을 두지 않는다.
- 크론 이름은 `CronJobName` 레지스트리에만 두고 문자열 리터럴을 쓰지 않으며, 크론 틱은 빠르게 끝낸다.

---

## 3. 데이터 모델 (DB 마이그레이션)

구현된 마이그레이션: `backend/src/db/migrations/20261208180000_ce-scim-tables.ts`. 재설계로 사용자 `externalId` 저장소가 `ce_scim_external_ids`에서 `user_aliases`로 이동하므로 **신규 마이그레이션 `..._ce-scim-aliases.ts`**(09 §3)가 필요하며, 테이블/컬럼 변경이므로 `upgrade-impact/changes/<name>.yaml`(`database`) 조각을 함께 추가한다.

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
2. **`ce_scim_external_ids`** (재설계 후): 사용자 `externalId`는 `user_aliases`로 옮기고, Group `externalId`를 이 테이블에 남길지는 8장 미결 사항. 현재 구조:
   - `id` (`uuid` PK), `orgId` (`uuid` NOT NULL, FK → `organizations.id` ON DELETE CASCADE)
   - `resourceType` (`string(16)` NOT NULL — `'User'` | `'Group'`), `resourceId` (`uuid` NOT NULL), `externalId` (`string(512)` NOT NULL), `createdAt`, `updatedAt`
   - UNIQUE `(orgId, resourceType, resourceId)`, INDEX `(orgId, resourceType, externalId)`
3. **`ce_scim_events`**:
   - `id` (`uuid` PK)
   - `orgId` (`uuid` NOT NULL, FK → `organizations.id` ON DELETE CASCADE)
   - `tokenId` (`uuid` NULL, FK → `ce_scim_tokens.id` ON DELETE SET NULL)
   - `method` (`string(16)` NOT NULL), `path` (`string(512)` NOT NULL)
   - `resourceType` (`string(16)` NOT NULL), `resourceId` (`string(128)` NULL)
   - `statusCode` (`integer` NOT NULL), `summary` (`string(512)` NOT NULL)
   - `createdAt` (`timestamp` NOT NULL, default `now()`)
   - INDEX `(orgId, createdAt)`

---

## 4. API 명세

### 4.1 관리 API (인증 필요 — v1 및 v4 미러링)
- `GET /api/v1/ce/scim/tokens` & `GET /api/v4/ce/scim/tokens` (`OrgPermissionActions.Read` on `Scim`)
- `POST /api/v1/ce/scim/tokens` & `POST /api/v4/ce/scim/tokens` (`OrgPermissionActions.Create` on `Scim`)
  - 본문: `{ description: string, ttlDays?: number | null }`
  - 응답: `{ token: TCeScimTokenPublic, scimToken: string }` (평문 1회 반환)
  - 2.1의 활성화 전제를 만족하지 못하면 `400`과 부족한 전제를 명시한 메시지를 반환한다.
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
- `backend/src/services/scim-ce/scim-ce-dal.ts`: `ce_scim_tokens`, `ce_scim_events`, 사용자 alias(`user_aliases`) 조회 및 조직 Users/Groups 트랜잭션 DAL.
- `backend/src/services/scim-ce/scim-ce-service.ts`: 토큰 관리(권한 체크, 활성화 전제 검증), Bearer 토큰 인증, Users/Groups 전체 CRUD + PatchOp, 이벤트 로그 기록, 비활성화 이벤트 발행, Recorder 기록.
- `scim.token` Alert Provider(`services/alert/providers/`)와 `ce.scim.user.deactivated.v1` 소비자는 구현 시 위치를 정한다.
- `backend/src/server/routes/ce/scim-ce-router.ts`: v1/v4 관리 라우터 + `/api/v1/ce/scim/v2` 프로비저닝 라우터(`application/scim+json` content-type parser 및 SCIM 에러 핸들러 포함).
- `backend/src/server/routes/index.ts`, `v1/index.ts`, `v4/index.ts`, `fastify.d.ts`: DI 배선, 소비자·알림 Provider 등록.

---

## 6. 프론트엔드 설계 (v3 & v4 패리티)

### 6.1 API 훅 및 v4 어댑터
- `frontend/src/hooks/api/scimCe/index.ts`: `useListCeScimTokens()`, `useCreateCeScimToken()`, `useDeleteCeScimToken()`, `useListCeScimEvents(limit?)`
- `frontend/src/pages/v4/data/sso/`: `contract.ts`, `live.ts`, `demo.ts`에 `ceScim` 메서드 확장 (`useCeScimTokens`, `useCreateCeScimToken`, `useDeleteCeScimToken`, `useCeScimEvents`).
- `frontend/src/pages/v4/data/contract.ts`: `V4QueryResult<TData>`에 옵셔널 `refetch?: () => unknown;`를 둔다(live React Query 반환값과 호환, demo 어댑터는 no-op 또는 생략 허용).

### 6.2 Provisioning 탭 UI (v3 & v4)
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgProvisioningTab/CeScimSection.tsx` → `OrgProvisioningTab.tsx`에 마운트.
- **v4**: `frontend/src/pages/v4/organization/SsoPage/provisioning/ce-scim-section.tsx` → `ProvisioningTab.tsx`에 마운트 (`@infisical/cipher/ui/*` + `useV4Adapter("sso")` 전용).
- UI 구성 요소 (양쪽 동일 기능):
  - **SCIM 2.0 Base URL** (`${window.location.origin}/api/v1/ce/scim/v2`) 읽기 전용 표시 및 복사 버튼.
  - **활성화 전제 안내**: 이메일 도메인 인증과 SAML/OIDC 설정이 충족되지 않으면 토큰 발급 폼을 비활성화하고 부족한 조건을 안내한다.
  - **토큰 발급 폼**: Description 입력, TTL(일수, 선택) 입력, **Generate SCIM Token** 버튼 (`OrgPermissionActions.Create` 게이팅).
  - **1회용 토큰 표시 배너** (`data-testid="ce-scim-new-token-banner"`): 생성 직후 평문 토큰 표시 + 복사 버튼 + 닫기 버튼.
  - **발급된 토큰 테이블** (`data-testid="ce-scim-tokens-list"`): Description, Prefix, Expires At, Last Used, Revoke 버튼 (`OrgPermissionActions.Delete` 게이팅).
  - **SCIM 이벤트 로그 테이블** (`data-testid="ce-scim-events-list"`): Time, Method, Resource, Status, Summary + **Refresh 버튼**(`data-testid="ce-scim-events-refresh-btn"`, 키 `ce.common.refresh`; v4는 `SettingsCard` 헤더 `actions` 슬롯에서 `refetchEvents?.()` 호출).

### 6.3 i18n (`en`/`ko`)
- v3 `CeScimSection.tsx` 및 v4 `ce-scim-section.tsx` 전체 문구(Base URL 복사, 활성화 전제 안내, 토큰 생성/폐기, 이벤트 테이블, Refresh 버튼 포함)에 `ce.scim.*` 및 `ce.common.refresh` `en`/`ko` 키를 적용하고 `ko` 로케일에서 검증한다.

---

## 7. 테스트 및 검증 계획

### 7.1 백엔드 단위 테스트 (Vitest)
- `scim-ce-fns.test.ts`: 토큰 생성/해시, `parseScimFilter`, `parseScimMemberRemovalPath`, `extractScimEmail`, `slugifyGroupName`, SCIM 리소스/에러 포맷터.
- `scim-ce-service.test.ts`:
  - 토큰 생성/조회/폐기/권한 거부, 만료/유효 Bearer 인증(`expiresAt <= now()`), 활성화 전제 미충족 시 생성 거부(도메인 미인증, 활성 SAML/OIDC 없음, LDAP만 설정, 비활성 설정, 순수 OAuth2(`protocolMode: "oauth2"`)는 400이며 사유 메시지에 부족 항목 명시), 전제가 깨진 뒤에도 기존 토큰은 동작하고 새 토큰만 거부
  - Users CRUD + 중복 409 + PatchOp(`active: false`, pathless object), Groups CRUD + 중복 409 + PatchOp(`add`/`replace`/`remove` with filter path)
  - 다중 alias 사용자의 `GET /Users?filter=userName eq ...` 가시성(최신 alias가 아니어도 조회), 부정 필터 정확성, 모호 alias 오류, `startIndex` 페이징 순서 안정
  - 이메일 변경: SSO 미강제 조직 거부, 소유 도메인 → 소유 도메인만 허용, 점유 주소 `409`
  - 역할 매핑: 최초 프로비저닝에만 적용, 기존 사용자 역할 비덮어쓰기
  - 비활성화: 멤버십 비활성화와 같은 트랜잭션에서 이벤트 발행(롤백 시 미발행), 소비자 멱등 세션 무효화, 응답이 전달을 기다리지 않음
  - 이벤트 로그 기록 + Recorder 기록(커밋 후, 병행)
  - `scim.token` Provider: 만료 14일/3일 전 대상 반환, 토큰 삭제 시 알림 정리
- `scim-ce-router.test.ts`: v1/v4 관리 라우트 및 v1 SCIM 2.0 프로비저닝 라우트 전체 등록, SCIM 전용 요청 한도(`CE_SCIM_RATE_LIMIT_PER_MINUTE`) 적용 및 초과 시 429 검증.

### 7.2 실제 브라우저 E2E 테스트 (Playwright)
- 테스트 파일: `e2e/tests/ce-scim.spec.ts`
- 검증 시나리오 및 전체 스크린샷 (`e2e/screenshots/scim/`):
  1. `01-org-ce-scim-token-created.png`: 전제 충족 조직의 Provisioning 탭에서 SCIM 토큰 생성 후 1회용 평문 토큰 배너와 SCIM Base URL 확인(전제 미충족 조직에서는 발급 폼이 비활성화되고 사유가 표시됨).
  2. `02-scim-provisioned-group-members.png`: 발급된 Bearer 토큰으로 실제 HTTP SCIM 2.0 호출(`GET /ServiceProviderConfig`, `POST /Users`, `GET /Users?filter=userName eq "..."`, `POST /Groups`, `PATCH /Groups/:id` 멤버 추가, `PATCH /Users/:id` 비활성화/재활성화) 수행 후 조직 CE Groups 화면에 SCIM 그룹 및 멤버가 반영된 모습 확인.
  3. `03-scim-events-log.png`: Provisioning 탭의 CE SCIM Events 테이블에 User/Group 프로비저닝 이력이 기록된 화면 확인. v4에서는 `ce-scim-events-refresh-btn` 클릭으로 최신 이벤트 행이 즉시 갱신됨을 확인.
  4. `04-scim-token-revoked.png`: SCIM 토큰 폐기 후 목록에서 제거되고, 폐기된 토큰으로 `GET /api/v1/ce/scim/v2/Users` 호출 시 `401` SCIM 표준 에러 반환 검증.
  5. 비활성화한 사용자의 기존 세션이 무효화되어 다음 API 호출이 차단됨(이벤트 소비 후) 확인.

---

## 8. 결정 사항 (2026-12-11 사용자 결정, 이전 미결 사항)
- **alias 유형·키**: SCIM이 저장하는 사용자 alias는 `aliasType: "saml"`(조직 범위 유형)이고 `externalId`는 IdP가 보내는 SCIM `externalId` 값이다. `userName`(이메일)은 `users.username` 정확 조회로 먼저 해석하며 alias 키로 쓰지 않는다.
- **Group `externalId` 저장소**: `ce_scim_external_ids`를 **그룹 전용**으로 유지하고 사용자 행만 `user_aliases`로 이관한다.
- **알림 규칙**: `scim.token` 알림은 관리자가 공용 알림 화면에서 만들고, 토큰 삭제 시 해당 규칙을 정리한다(자동 생성 없음).
- **감사 actor**: SCIM Bearer 토큰으로 인증된 요청은 PLATFORM actor로 기록하고 메타데이터에 `tokenId`와 토큰 접두를 남긴다.
- **구현 기본값**: SCIM 사용자 삭제 시 alias 행은 **유지**한다(SSO alias와 구분할 수 없어 비파괴 기본값, 변경하려면 사용자 확인 필요). 같은 externalId는 중복 저장하지 않고, 값을 비우는 요청은 alias를 지우지 않는다.
- **아직 미결**: 만료 토큰 정리 크론의 이름·통합(현재 코드의 `ce-scim-retention-sweep`을 유지할지)은 구현 단계에서 사용자 확인이 필요하다.

---

## 9. v3 변경 이력 (09 문서 R1·R2·R3·R4·R8 반영)
- 사용자 식별: `ce_scim_external_ids` → `user_aliases` 규칙, 필터는 모든 alias `EXISTS` (09 R8).
- 이메일 변경: SSO 강제 조직에서만 허용, 점유 시 `409` (09 R8).
- 그룹 → 조직 역할 매핑은 최초 프로비저닝에만 적용, 소속 동기화와 역할 매핑 분리 (09 R8).
- 비활성화 → 세션 무효화를 아웃박스 이벤트로 교체 (09 R2).
- 토큰 만료 경고를 자체 메일에서 `scim.token` Alert Provider로 교체, 삭제 시 알림 정리 (09 R4).
- 감사 로그: `ce_scim_events`(조회용)와 Recorder(감사)를 목적별로 병행 (09 R1).
- 스케줄러 "분산 락 적용" 문구 삭제 (09 R3).
- 활성화 전제(OQ-011) 신설(활성 SAML/OIDC + 인증 도메인, 토큰 생성 시 400, 전제 훼손 시 기존 토큰 유지 + 경고), SCIM 계정은 alias 매칭(placeholder 채택 제외), SCIM 전용 요청 한도.
- 이전 v1.2~v1.3 보완 절(Refresh 버튼, 교차 감사 프로토콜, 스케줄러, 런타임 반응 계약)을 본문 병합.

---

## 10. 구현 변경 대상 체크리스트 (구현 미착수)
경로는 `backend/src/` 기준이며 모두 `ee/` 밖입니다. "존재 확인"은 `ls`로 확인한 것입니다.

**코드**
- [ ] `services/scim-ce/scim-ce-service.ts`, `scim-ce-dal.ts`, `scim-ce-fns.ts`, `scim-ce-types.ts` (존재 확인): 사용자 externalId를 `user_aliases`로 이전, 필터 alias `EXISTS`와 전순서 유지, 이메일 변경 규칙과 `409`, 역할 매핑 최초 1회, 활성화 전제 검증, 비활성화 이벤트 발행(같은 트랜잭션), Recorder 병행 기록, 토큰 삭제 시 `deleteAlertsForDeletedResource`, 레거시 `auditLogService`(`CE_SCIM_*`) 호출 제거 — **부분 완료(2026-12-11): 사용자 externalId를 `user_aliases`(saml)로 이전, `userName` 필터는 정확 이메일 조회 실패 후 alias 해석, `externalId` 필터는 alias 대소문자 구분 일치, 목록 전순서(`createdAt`, `id`) 적용. 이메일 변경 규칙과 `409`, 역할 매핑 최초 1회, 활성화 전제 검증(인증된 이메일 도메인 + 활성 SAML 또는 `protocolMode: "oidc"` OIDC가 없으면 토큰 발급을 400으로 거절, `findScimPrerequisiteState`)은 2026-12-11 완료. 이메일 변경 규칙(SSO 강제 + 소유 도메인 간 변경만 허용, 점유 주소 `409`, 동일 주소는 무변경 처리, `evaluateScimEmailChange`)도 2026-12-11 완료. 역할 매핑 최초 1회는 코드 확인 결과 충족(2026-12-11): CE SCIM에는 그룹 → 조직 역할 매핑이 없고 `membership_roles`는 신규 멤버십 생성(`createOrLinkOrgUser`, `defaultMembershipRole` 사용)에서만 기록되며 갱신·그룹 경로는 역할을 건드리지 않는다. 이미 멤버인 사용자는 `409`. 그룹 역할 매핑 기능을 추가할 때 이 규칙을 지킨다. `scim.token` Alert Provider는 2026-12-11 완료(`services/alert/providers/scim-token-alert-*`, `alertBefore` 1~90일, 조직 전체 범위 알림만 허용하고 토큰 단위 바인딩은 거부하므로 토큰 삭제 시 정리할 알림 행이 없음, 알림은 관리자가 생성, 권한은 SCIM read/create/delete). SCIM 프로비저닝 감사는 2026-12-11 완료(사용자·그룹 생성/수정/삭제를 `CE_SCIM_USER_*`/`CE_SCIM_GROUP_*`로 Recorder에 기록, PLATFORM actor(`actorContextService.system`), 메타데이터에 `tokenId`·`resourceId`·요약. PLATFORM actor 메타데이터는 비어 있어 토큰 정보는 이벤트 메타데이터에 두며 접두사는 토큰 ID로 토큰 목록에서 조회, 기록 실패는 프로비저닝을 막지 않음). 요청 한도는 미완료**
- [ ] 참고: `services/org/org-dal.ts`(존재 확인)에 업스트림의 `$buildScimMembershipQuery`가 있다. CE `scim-ce-dal.ts`가 재사용 가능한지 구현 시 확인(미확인).
- [x] `server/routes/ce/scim-ce-router.ts` (존재 확인): SCIM·관리 라우트 요청 한도 — 완료(2026-12-11): SCIM v2 프로토콜 라우트에 토큰(없으면 IP) 키 `scimLimit`(`CE_SCIM_RATE_LIMIT_PER_MINUTE=600`) 적용, 초과 시 429 SCIM 에러 본문. 관리 라우트는 기존 read/write 한도 유지
- [ ] `lib/cron/cron-job.ts` (존재 확인): 현재 `CeScimRetentionSweep`(`ce-scim-retention-sweep`)만 있음. `ce-scim-token-expiry-sweep`과 `ce-scim-events-retention-sweep` 이름은 코드에 **없음**(8장 미결). 핸들러 내부 락·자체 경고 메일 코드가 있다면 삭제
- [x] 아웃박스 이벤트(구현명 `com.infisical.scim.user.deactivated.v1`, 프레임워크가 `com.infisical.` 접두를 붙이며 `ce.` 접두는 소비자 이름 `ce-scim-user-deactivated`에만 둔다)와 소비자 신규(`domains/platform/events/` 규칙, 디렉터리 존재 확인), `server/routes/index.ts` 등록
- [x] `services/alert/providers/`에 `scim.token` Provider 신규(디렉터리 존재 확인) + 레지스트리 등록 — 완료(2026-12-11, `scim-token-alert-*`, `server/routes/index.ts` 등록)
- [x] `domains/platform/audit-log/ce/models/catalog/` (존재 확인): SCIM 이벤트 페이로드 스냅샷 타입 — 완료(2026-12-11, `CE_SCIM_USER_*`/`CE_SCIM_GROUP_*`)
- [ ] 프론트엔드: `frontend/src/hooks/api/scimCe/`, v3 `OrgProvisioningTab/CeScimSection.tsx`, v4 `SsoPage/provisioning/ce-scim-section.tsx`, `pages/v4/data/sso/{contract,live,demo}.ts` (모두 존재 확인): 활성화 전제 안내와 비활성화 폼 상태 추가(v3·v4 양쪽) — **부분 완료(2026-12-11)**: `GET /api/v1/ce/scim/prerequisites`(v1·v4, SCIM read 권한, `ready`/`hasVerifiedEmailDomain`/`hasActiveSamlOrOidc`/`missing`)를 추가하고, v3 `CeScimSection`·v4 `ce-scim-section`(어댑터 `useCeScimPrerequisites` contract/live/demo)이 부족한 조건을 경고로 안내하며 입력·발급 버튼을 비활성화한다. i18n은 `defaultValue` 방식. e2e 시나리오는 미완료

**마이그레이션**
- [x] 신규 `20261211140000_ce-scim-user-external-ids-to-aliases.ts`: 사용자 externalId를 `user_aliases`로 이관, 그룹 행은 `ce_scim_external_ids`에 유지(전체 마이그레이션 체인 704건과 시드 데이터로 up/down/up 검증). `down`은 SCIM alias를 SSO alias와 구분할 수 없어 no-op
- [x] `upgrade-impact/changes/ce-scim-user-external-ids-to-aliases.yaml` (`database`) 추가

**테스트**
- [ ] `services/scim-ce/*.test.ts`, `server/routes/ce/scim-ce-router.test.ts` (존재 확인): 7.1 케이스 추가, 레거시 감사·자체 경고 메일 테스트 삭제
- [ ] `e2e/tests/ce-scim.spec.ts` (존재 확인): 7.2의 전제 미충족 UI·비활성화 후 세션 차단 시나리오 추가. 인접 스펙 `e2e/tests/scim-deactivation.spec.ts`, `scim-saml-auth.spec.ts`는 업스트림 하네스이므로 수정 대상 여부는 미확인

**삭제**
- [ ] 자체 토큰 만료 경고 발송 코드, 핸들러 내부 분산 락, 레거시 감사 호출, `ce_scim_external_ids`의 사용자 행 사용 코드
