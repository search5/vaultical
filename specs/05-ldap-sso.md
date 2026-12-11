# 05. LDAP SSO (CE Clean-Room 명세서)

- **버전**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영)
- **작성일**: 2026-12-08 (v3.0 개정 2026-12-11)
- **상태**: 설계 확정, **재설계 구현은 아직 시작하지 않았습니다.** 이전 구현(v1.3)의 "구현 및 정밀 감사 완료"는 이전 코드 기준이며, 이 문서와 차이가 나는 부분은 10장 체크리스트가 구현 변경 대상입니다.
- **범위**: Infisical CE(Community Edition) 환경에서 외부 LDAP / Active Directory 서버를 이용한 조직 단위 LDAP SSO 인증, 서비스 바인드 기반 사용자·그룹 검색, 연결 테스트, JIT(Just-In-Time) 사용자 프로비저닝, 허용 이메일 도메인 정책, CE 그룹 동기화(로그인 시 및 주기) 및 v3/v4 관리·네이티브 로그인 UI.
- **클린룸 원칙**: 저장소 내 `ee/` 디렉터리는 열람·참조·복사하지 않으며, RFC 4511 (LDAPv3), RFC 4515 (LDAP String Representation of Search Filters), RFC 4514 (DN Escaping) 표준 및 기존 CE 인증/조직/그룹 인프라(`sso-ce-session-service`)에 근거해 독자 설계한다.
- **관련 문서**: [03-oauth2-sso.md](./03-oauth2-sso.md) (공통 사용자 식별 규칙 2.3~2.5), [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1·R2·R3·R4·R8)
- **호환 범위**: LDAP 설정 API는 공식 SDK와 terraform에 계약이 없으므로 **공식 클라이언트 호환 대상이 아닙니다**(09 §7.5).

---

## 1. 목적 및 배경

1. 조직 관리자가 OpenLDAP, Active Directory, FreeIPA 등 사내 LDAPv3 디렉터리 서버를 Infisical CE 조직에 연결하여 구성원이 사내 LDAP 계정(사용자명 + 비밀번호)으로 로그인할 수 있게 한다.
2. OAuth 2.0 / OIDC([03](./03-oauth2-sso.md))와 SAML 2.0([04](./04-saml-sso.md))이 쓰는 공통 CE SSO 세션 파이프라인(`ssoCeSessionService`)을 그대로 재사용하여, JIT 사용자 프로비저닝, `organizations.defaultMembershipRole` 적용, CE 그룹 동기화, JWT/Refresh(`jid`) 쿠키 발급을 일관되게 처리한다.
3. 별도 로그인 박스를 두지 않고 Infisical 네이티브 로그인 흐름(**View SSO options → LDAP (`/login/ldap`)**)에 통합한다.

---

## 2. 핵심 요구사항 (Functional Requirements)

### 2.1 LDAP 연결 설정 관리 (조직 단위)
- 조직(`orgId`)당 1개의 CE LDAP SSO 설정(`ce_ldap_configs`)을 저장·조회·수정·삭제할 수 있다.
- 설정 항목:
  - `isActive` (`boolean`, 기본 `false`): 활성화 여부.
  - `url` (`string`, 필수): LDAP 서버 URL (`ldap://host:389` 또는 `ldaps://host:636`). `ldap://` / `ldaps://` 스킴만 허용.
  - `bindDN` (`string`, 필수): 디렉터리 검색용 서비스 계정 DN (예: `cn=readonly,dc=example,dc=com`).
  - `bindPass` (`string`, 최초 생성 시 필수, 수정 시 선택): 서비스 계정 비밀번호. 저장 시 조직 KMS 키(`KmsDataKey.Organization`)로 AES-256-GCM 암호화하여 `encryptedBindPass` 컬럼에 보관하며, API 조회 응답에는 평문을 절대 반환하지 않고 `hasBindPass: boolean`만 반환한다.
  - `searchBase` (`string`, 필수): 사용자 검색 기준 DN (예: `ou=users,dc=example,dc=com`).
  - `searchFilter` (`string`, 기본 `"(uid={{username}})"`): 사용자 검색 필터 템플릿. 반드시 `{{username}}` 플레이스홀더를 포함해야 하며, 치환 시 RFC 4515 필터 이스케이프를 반드시 적용하여 LDAP Injection을 차단한다.
  - `uniqueUserAttribute` (`string`, 기본 `"uid"`): 사용자 고유 식별자 속성명 (예: `uid`, `sAMAccountName`, `entryUUID`, `objectGUID`).
  - `emailAttribute` (`string`, 기본 `"mail"`): 사용자 이메일 속성명.
  - `firstNameAttribute` (`string`, 기본 `"givenName"`): 사용자 이름 속성명.
  - `lastNameAttribute` (`string`, 기본 `"sn"`): 사용자 성 속성명.
  - `groupSearchBase` (`string | null`, 선택): 그룹 검색 기준 DN (예: `ou=groups,dc=example,dc=com`). 비어 있으면 그룹 동기화를 생략한다.
  - `groupSearchFilter` (`string`, 기본 `"(|(member={{dn}})(memberUid={{username}}))"`): 그룹 검색 필터 템플릿. `{{dn}}` 및 `{{username}}` 플레이스홀더를 지원하며, 치환 시 RFC 4515 이스케이프를 적용한다.
  - `groupNameAttribute` (`string`, 기본 `"cn"`): 그룹 이름 속성명.
  - `caCert` (`string | null`, 선택): LDAPS / StartTLS 검증용 X.509 PEM CA 인증서. 입력 시 유효한 PEM 인증서 형식인지 검증한다.
  - `tlsRejectUnauthorized` (`boolean`, 기본 `true`): TLS 인증서 검증 여부(자체 서명 개발 환경에서 명시적으로 비활성화 가능).
  - `useStartTls` (`boolean`, 기본 `false`): StartTLS 사용 여부.
  - `allowedEmailDomains` (`string[]`, 기본 `[]`): 허용할 이메일 도메인 화이트리스트(소문자 정규화). 비어 있으면 모든 도메인 허용.
  - `autoProvisionUsers` (`boolean`, 기본 `true`): 최초 로그인 시 신규 사용자 및 조직 멤버십 자동 생성 여부.
  - `manageGroupMemberships` (`boolean`, 기본 `false`): 로그인 시 LDAP 검색 결과의 그룹명 목록을 조직의 CE 그룹(`groups` / `user_group_membership`)과 동기화할지 여부.
  - `pruneRemovedGroupMemberships` (`boolean`, 기본 `true`): 디렉터리에서 제거된 그룹 멤버십을 회수(Full Sync).
  - `resolveNestedGroups` (`boolean`, 기본 `false`): Active Directory 중첩 그룹 해석(`1.2.840.113556.1.4.1941` `LDAP_MATCHING_RULE_IN_CHAIN` 필터).
  - `enforceSso` (`boolean`, 기본 `false`): 조직 SSO 강제. 판정은 인증 플러그인이 하며(2.4), 관리자 Break-Glass(`/login/admin`)로 복구한다.
  - `periodicSyncEnabled` (`boolean`, 기본 `false`), `syncIntervalMinutes` (`int`, 기본 `60`, 범위 15-1440): 2.5의 주기 그룹 동기화.

### 2.2 LDAP 연결 테스트 (`POST /config/test-connection`)
- 관리자가 저장 전 또는 저장 후 현재 설정(또는 입력한 임시 설정)으로 LDAP 서버 연결 및 서비스 계정 바인드(`bindDN` + `bindPass`)가 정상 동작하는지 테스트할 수 있다.
- 요청 본문에 `bindPass`가 생략되고 이미 저장된 설정이 있으면 저장된 암호화 비밀번호를 복호화해 사용한다.
- `searchBase`에 대한 기본 1건 검색(`sizeLimit: 1`)까지 수행하여 검색 권한을 검증하고, 성공 시 `{ ok: true, latencyMs, sampleEntryCount }`, 실패 시 원인이 명확한 400 에러 메시지(`LDAP bind failed: ...`, `LDAP connection timed out` 등)를 반환한다.

### 2.3 LDAP 로그인 인증 흐름 (`POST /api/v1/ce/sso/ldap/login`)
1. 입력: `{ organizationSlug, username, password }` (모두 비어있지 않은 문자열, `username` 최대 256자, `password` 최대 512자).
2. 조직 조회: `organizationSlug`로 조직을 조회하고, 해당 조직의 활성화된(`isActive: true`) CE LDAP 설정을 로드한다. 설정이 없거나 비활성이면 `404 NotFoundError`를 반환한다.
3. 서비스 바인드: 설정된 `url`, `caCert`, `tlsRejectUnauthorized`, `useStartTls`로 LDAP 클라이언트를 연결(연결 타임아웃 5초, 요청 타임아웃 10초)하고 `bindDN` + 복호화된 `bindPass`로 바인드한다.
4. 사용자 DN 검색:
   - `searchFilter`의 `{{username}}`을 **RFC 4515 필터 이스케이프** 처리한 값으로 치환하여 `searchBase` 하위(`scope: "sub"`)를 검색한다.
   - 검색 결과가 0건이면 `401 UnauthorizedError("Invalid LDAP credentials")`를 반환한다.
   - 검색 결과가 2건 이상이면 모호한 계정 매칭을 방지하기 위해 `401 UnauthorizedError("Multiple LDAP entries matched the username")`를 반환한다.
   - 단일 엔트리에서 `dn`, `email`(`emailAttribute`), `firstName`(`firstNameAttribute`), `lastName`(`lastNameAttribute`)를 추출한다.
   - 이메일이 없거나 유효한 이메일 형식이 아니면 `400 BadRequestError("LDAP user entry is missing a valid email address")`를 반환한다.
5. 사용자 자격 증명 검증 (User Bind):
   - 별도 바인드 또는 동일 연결에서 검색된 사용자 `dn`과 사용자가 입력한 `password`로 LDAP Bind를 수행한다.
   - 빈 비밀번호는 사전 차단하며(LDAP 익명/비인증 바인드 방지), 바인드 실패 시 `401 UnauthorizedError("Invalid LDAP credentials")`를 반환한다.
6. 허용 이메일 도메인 검증:
   - `allowedEmailDomains`가 비어 있지 않으면 사용자 이메일 도메인이 목록에 포함되는지 검사한다. 불일치 시 `403 ForbiddenError("Email domain for '<email>' is not allowed by this organization's LDAP policy.")`를 반환한다.
7. 그룹 검색 (`manageGroupMemberships: true`이고 `groupSearchBase`가 설정된 경우):
   - 서비스 계정으로 다시 바인드(또는 별도 서비스 연결 재사용)한 뒤, `groupSearchFilter`의 `{{dn}}`과 `{{username}}`을 RFC 4515 이스케이프 치환하여 `groupSearchBase` 하위(`scope: "sub"`)를 검색한다. `resolveNestedGroups: true`이면 AD 중첩 그룹 필터를 사용한다.
   - 각 그룹 엔트리에서 `groupNameAttribute`(기본 `cn`) 값을 추출해 중복 제거된 문자열 배열 `groups`를 구성한다.
8. 공통 CE SSO 세션 발급 (`ssoCeSessionService.completeSsoLogin`):
   - `email`, `firstName`, `lastName`, `groups`, `orgId`, `autoProvisionUsers`, `manageGroupMemberships`, `authMethod: AuthMethod.LDAP`을 전달한다.
   - 사용자 식별·프로필 동기화는 2.4의 공통 규칙을 따르고, JIT 사용자/멤버십 프로비저닝, CE 그룹 동기화, `jid` Refresh 쿠키 및 Access Token을 발급한다.
9. 감사 로그: `EventType.USER_LOGIN` (메타데이터 `{ organizationId, authProvider: AuthMethod.LDAP }`)을 Recorder로 기록한다(2.4).
10. 응답: `Set-Cookie: jid=...` (HttpOnly, SameSite=Lax, Path=/api) 설정 후 `{ nextUrl, token, user: { id, email, firstName, lastName }, organizationId }` JSON을 반환한다. (프론트엔드는 `nextUrl`로 즉시 이동한다.)

### 2.4 사용자 식별 · 프로필 동기화 · 감사 · 요청 한도 (공통 규칙, [03 문서 2.3~2.5](./03-oauth2-sso.md))
- 이메일(`users.username`) 정확 조회가 **실패한 뒤에만** `user_aliases`로 해석한다(`orgId`와 조직 범위 alias 유형으로 스코프, `externalId`는 대소문자 구분 정확 일치, 모호하면 오류, `id`로 중복 제거).
- **LDAP은 프로비저닝된 placeholder 채택 대상이 아니다**(OIDC 전용).
- 프로필 동기화는 조직이 SSO를 강제하고 도메인을 소유한 경우에만 하며(소유 도메인 → 소유 도메인으로만 이메일 변경), 새 주소가 점유되어 있으면 이름만 동기화하고 건너뛴 사유를 감사 기록한다. **프로필 동기화는 로그인을 절대 실패시키지 않는다.**
- 그룹 소속 변경은 Access Control 서비스의 `within(tx)` 합류를 따르고 제거 이벤트를 중복 발행하지 않는다(`emitRemovalEvent:false`). 권한은 별도 캐시 무효화 호출 없이 다음 요청부터 반영된다.
- 조직 SSO 강제 판정은 인증 플러그인이 요청당 한 번 수행하며 LDAP 서비스에서 중복 판정하지 않는다.
- 모든 감사 기록은 `auditLogRecorderService.record(actor, { event })`로 **트랜잭션 커밋 후** 한다. 설정 생성/수정/삭제와 동기화 이벤트는 LDAP 전용 이벤트(카탈로그에 없으면 `CE_*` 추가), 로그인 성공은 `EventType.USER_LOGIN`을 쓴다. 레거시 `auditLogService`는 쓰지 않으며, 권한 거부는 `permission.assert(...)`로 던진다.
- 공개 `/resolve`와 `/login` 라우트는 로그인 전용 요청 한도를 쓴다.

### 2.5 그룹 동기화 작업 (주기 동기화 · Sync Now)
- **`ce-ldap-group-sync-sweep`** (Cron 매 1시간 `0 * * * *`): `periodicSyncEnabled: true`이고 `syncIntervalMinutes` 경과 기준을 만족하는 **대상 조직만 골라 조직별 동기화를 이벤트로 발행**한다. 틱이 모든 디렉터리를 직접 순회하지 않으며, Cron Manager가 *정확히 한 번* 실행을 보장하므로 핸들러 안에 락을 두지 않는다. 이벤트는 트랜잭셔널 아웃박스(`eventEmitterService.within(tx).emit`)로 발행하고 소비자(이름은 `ce-` 접두, 한번 정하면 변경 금지)가 해당 조직 디렉터리에 바인드해 그룹 멤버십 변경과 디렉터리에서 제거/비활성화된 사용자를 반영한다(`pruneRemovedGroupMemberships: true`면 제거된 멤버십 회수). 소비자는 멱등이며 `Delivered`/`Retry`/`Failed`를 이벤트 단위로 반환하고, 조직(키) 단위 병렬 처리로 한 디렉터리의 지연이 배치를 막지 않게 한다.
- **감사**: 동기화에서 회수된 멤버십은 회수 건별이 아니라 *동기화 실행 단위* 요약 이벤트와 건별 `logger.info`로 남긴다.
- **`Sync Now`** (`POST .../config/sync-now`): 같은 이벤트를 즉시 발행한다. 설정 변경(`periodicSyncEnabled`, `syncIntervalMinutes`)은 다음 틱부터 새 주기를 반영한다.
- **연결 상태 점검과 알림 (`ce-ldap-health-check`, Cron 매 6시간, 선택)**: 활성 LDAP 서버의 Bind 및 TLS 인증서 유효성을 점검한다. 틱은 조직 순회만 하고 조직별 점검은 이벤트로 분산한다. 실패 시 자체 상태 필드를 갱신하고 **`ldap.connection-health` Alert Provider(Event 트리거)** 로 알린다. 이벤트 트리거는 중복 억제를 하지 않으므로 상태가 정상 → 실패로 바뀔 때에만 이벤트를 발행한다(구현 규칙). 설정을 삭제하거나 비활성화하면 `alertService.deleteAlertsForDeletedResource`로 알림을 정리한다. 알림 Provider에는 플랜 검사를 넣지 않는다.
- 크론 이름은 `CronJobName` 레지스트리에만 두고 문자열 리터럴을 쓰지 않는다.

### 2.6 보안 요구사항
- **LDAP Injection 방지 (RFC 4515)**: `searchFilter` 및 `groupSearchFilter`에 대입되는 모든 사용자 입력(`username`)과 검색된 `dn` 값은 반드시 RFC 4515 규칙(`\`, `*`, `(`, `)`, `\0`)에 따라 16진수 이스케이프(`\5c`, `\2a`, `\28`, `\29`, `\00`)한다.
- **익명 바인드 차단**: 사용자 `password`가 빈 문자열이면 LDAP 서버로 바인드 요청을 보내지 않고 즉시 400/401 거부한다.
- **비밀번호 암호화**: `bindPass`는 조직 KMS 키로 암호화해 DB에 저장하고 로그/API 응답에 절대 노출하지 않는다.
- **연결 정리 보장**: 인증 성공/실패/예외 여부와 무관하게 `finally` 블록에서 LDAP 소켓을 반드시 `unbind()`/`destroy()`하여 커넥션 누수를 방지한다.
- **권한 검사**: 관리 API(조회/저장/삭제/연결 테스트/Sync Now)는 `OrgPermissionSubjects.Sso`에 대해 `Read` / `Edit` / `Delete` 권한을 `orgPermissionService`로 검증한다.

### 2.7 저장·변경·삭제 후 런타임 반응
- `bindPass`가 빈 문자열이거나 생략된 `PUT`은 기존 KMS 암호화 비밀번호를 보존한다. `caCert`, `useStartTls`, `tlsRejectUnauthorized` 변경은 다음 LDAP 바인드/테스트 연결부터 즉시 적용된다.
- **조직 잠김(Lockout) 방지**: `enforceSso: true` 저장은 `isActive === true`이고 `url`, `searchBase`가 유효한 경우에만 허용한다(미완성 시 `400 BadRequestError`). `isActive: false` 또는 설정 삭제 시 `enforceSso`를 자동 해제하고 주기 동기화 대상에서 즉시 제외하며, LDAP 로그인 리졸버가 즉시 비활성 응답을 반환한다.

---

## 3. 데이터 모델 (DB 마이그레이션)

테이블: `ce_ldap_configs` (마이그레이션: `backend/src/db/migrations/20261208170000_ce-ldap-configs.ts`, 정책·동기화 컬럼은 `20261210070000_ce-sso-scim-enhancements.ts`에서 추가. 재설계로 인한 스키마 변경 없음)

| 컬럼명 | 타입 | 제약조건 | 설명 |
|---|---|---|---|
| `id` | `uuid` | PK, default `gen_random_uuid()` | 설정 ID |
| `orgId` | `uuid` | NOT NULL, UNIQUE, FK → `organizations.id` ON DELETE CASCADE | 조직 ID |
| `isActive` | `boolean` | NOT NULL, default `false` | 활성화 여부 |
| `url` | `string` (1024) | NOT NULL | `ldap://` 또는 `ldaps://` 서버 URL |
| `bindDN` | `string` (1024) | NOT NULL | 서비스 바인드 DN |
| `encryptedBindPass` | `binary` (`bytea`) | NOT NULL | 조직 KMS로 암호화된 바인드 비밀번호 |
| `searchBase` | `string` (1024) | NOT NULL | 사용자 검색 기준 DN |
| `searchFilter` | `string` (512) | NOT NULL, default `'(uid={{username}})'` | 사용자 검색 필터 |
| `uniqueUserAttribute` | `string` (128) | NOT NULL, default `'uid'` | 고유 사용자 속성 |
| `emailAttribute` | `string` (128) | NOT NULL, default `'mail'` | 이메일 속성 |
| `firstNameAttribute` | `string` (128) | NOT NULL, default `'givenName'` | 이름 속성 |
| `lastNameAttribute` | `string` (128) | NOT NULL, default `'sn'` | 성 속성 |
| `groupSearchBase` | `string` (1024) | NULL | 그룹 검색 기준 DN |
| `groupSearchFilter` | `string` (512) | NOT NULL, default `'(|(member={{dn}})(memberUid={{username}}))'` | 그룹 검색 필터 |
| `groupNameAttribute` | `string` (128) | NOT NULL, default `'cn'` | 그룹명 속성 |
| `caCert` | `text` | NULL | LDAPS/StartTLS CA PEM 인증서 |
| `tlsRejectUnauthorized` | `boolean` | NOT NULL, default `true` | TLS 인증서 검증 여부 |
| `useStartTls` | `boolean` | NOT NULL, default `false` | StartTLS 사용 여부 |
| `allowedEmailDomains` | `jsonb` | NOT NULL, default `'[]'` | 허용 이메일 도메인 목록 |
| `autoProvisionUsers` | `boolean` | NOT NULL, default `true` | JIT 자동 프로비저닝 여부 |
| `manageGroupMemberships` | `boolean` | NOT NULL, default `false` | CE 그룹 동기화 여부 |
| `pruneRemovedGroupMemberships` | `boolean` | NOT NULL, default `true` | 제거된 그룹 멤버십 회수 |
| `resolveNestedGroups` | `boolean` | NOT NULL, default `false` | AD 중첩 그룹 해석 |
| `enforceSso` | `boolean` | NOT NULL, default `false` | 조직 SSO 강제 |
| `periodicSyncEnabled` | `boolean` | NOT NULL, default `false` | 주기 그룹 동기화 |
| `syncIntervalMinutes` | `integer` | NOT NULL, default `60` (15-1440) | 주기 동기화 간격 |
| `createdAt` | `timestamp` | NOT NULL, default `now()` | 생성 시각 |
| `updatedAt` | `timestamp` | NOT NULL, default `now()` | 수정 시각 |

- `ldap-sso-ce-dal.ts`에서 `TCeLdapConfigRow` 타입과 JSONB `allowedEmailDomains` 정규화를 명시적으로 관리한다. 2.5의 연결 상태 필드는 현재 마이그레이션에 컬럼이 없으며(확인함) 저장 위치는 8장 미결 사항이다.

---

## 4. API 명세

### 4.1 관리 API (인증 필요 — v1 및 v4 미러링)
- `GET /api/v1/ce/sso/ldap/config` & `GET /api/v4/ce/sso/ldap/config`
  - 권한: `OrgPermissionActions.Read` on `OrgPermissionSubjects.Sso`
  - 응답: `{ config: TCeLdapConfigPublic | null }` (`encryptedBindPass` 제외, `hasBindPass: true` 포함)
- `PUT /api/v1/ce/sso/ldap/config` & `PUT /api/v4/ce/sso/ldap/config`
  - 권한: `OrgPermissionActions.Edit` on `OrgPermissionSubjects.Sso`
  - 본문: 설정 필드 일체 (최초 생성 시 `bindPass` 필수, 수정 시 `bindPass` 생략하면 기존 암호화 값 유지)
  - 응답: `{ config: TCeLdapConfigPublic }`
- `DELETE /api/v1/ce/sso/ldap/config` & `DELETE /api/v4/ce/sso/ldap/config`
  - 권한: `OrgPermissionActions.Delete` on `OrgPermissionSubjects.Sso`
  - 응답: `{ deleted: boolean }`
- `POST /api/v1/ce/sso/ldap/config/test-connection` & `POST /api/v4/ce/sso/ldap/config/test-connection`
  - 권한: `OrgPermissionActions.Edit` on `OrgPermissionSubjects.Sso`
  - 본문: 테스트할 LDAP 설정 (`url`, `bindDN`, `bindPass?`, `searchBase`, `caCert?`, `tlsRejectUnauthorized?`, `useStartTls?`)
  - 응답: `{ ok: true, latencyMs: number, sampleEntryCount: number }` (실패 시 400 + 사유)
- `POST /api/v1/ce/sso/ldap/config/sync-now` & `POST /api/v4/ce/sso/ldap/config/sync-now`
  - 권한: `OrgPermissionActions.Edit` on `OrgPermissionSubjects.Sso`
  - 동작: 2.5의 조직별 동기화 이벤트를 즉시 발행. 응답은 이벤트 처리 완료를 기다리지 않는다.

### 4.2 공개 API (비인증 — 로그인 흐름)
- `GET /api/v1/ce/sso/ldap/resolve?orgSlug=<slug>`
  - 해당 `orgSlug`에 활성화된 CE LDAP 설정이 있는지 조회.
  - 응답: `{ enabled: boolean, organizationSlug: string }` (민감한 서버 URL/DN 등은 노출하지 않음).
- `POST /api/v1/ce/sso/ldap/login`
  - 본문: `{ organizationSlug: string, username: string, password: string }`
  - 성공 시 `Set-Cookie: jid=...` 설정 후 `{ nextUrl: string, token: string, organizationId: string }` 반환.
  - 실패 시 명확한 400/401/403/404 JSON 에러 반환 (`{ statusCode, message, error }`).

---

## 5. 백엔드 모듈 구조

- `backend/src/services/ldap-sso-ce/ldap-sso-ce-types.ts`: DTO, 공개 설정 타입, LDAP 클라이언트 어댑터 인터페이스(`TLdapClientAdapter`).
- `backend/src/services/ldap-sso-ce/ldap-sso-ce-fns.ts`: 순수 함수
  - `escapeLdapFilterValue(value: string): string` (RFC 4515 이스케이프)
  - `buildUserSearchFilter(template: string, username: string): string`
  - `buildGroupSearchFilter(template: string, dn: string, username: string): string`
  - `validateLdapUrl(url: string): void` (`ldap://` / `ldaps://` 검증)
  - `validateCaCertPem(caCert: string): void` (X.509 PEM 검증)
  - `normalizeAllowedEmailDomains(domains: string[]): string[]`
  - `isEmailDomainAllowed(email: string, allowedDomains: string[]): boolean`
  - `extractLdapAttribute(entry, attrName): string | undefined`
- `backend/src/services/ldap-sso-ce/ldap-sso-ce-client.ts`: `@infisical/ldapjs` 기반 실제 LDAPv3 클라이언트 어댑터 (서비스 바인드, 검색, 사용자 바인드, 타임아웃, 안전한 연결 해제).
- `backend/src/services/ldap-sso-ce/ldap-sso-ce-dal.ts`: `ce_ldap_configs` CRUD DAL.
- `backend/src/services/ldap-sso-ce/ldap-sso-ce-service.ts`: 설정 CRUD(KMS 암호화), 연결 테스트, LDAP 로그인(서비스 바인드 → 사용자 검색 → 사용자 바인드 → 도메인 검증 → 그룹 검색 → `ssoCeSessionService.completeSsoLogin`), 조직별 동기화, Recorder 기록.
- 조직별 그룹 동기화 이벤트 소비자와 `ldap.connection-health` Provider(`services/alert/providers/`)는 구현 시 위치를 정한다.
- `backend/src/server/routes/ce/ldap-sso-ce-router.ts`: v1/v4 관리 라우트 + v1 공개 라우트 등록.
- `backend/src/server/routes/index.ts`: DI 배선, 소비자·알림 Provider 등록.

---

## 6. 프론트엔드 설계 (v3 & v4 패리티)

### 6.1 API 훅 및 v4 어댑터
- `frontend/src/hooks/api/ldapSsoCe/index.ts`:
  - `useGetCeLdapConfig(orgId)`
  - `useUpsertCeLdapConfig()`
  - `useDeleteCeLdapConfig()`
  - `useTestCeLdapConnection()`
  - `useSyncNowCeLdap()` (Sync Now)
  - `resolveCeLdapSso(orgSlug)`
  - `loginWithCeLdap({ organizationSlug, username, password })`
- `frontend/src/pages/v4/data/sso/`: `contract.ts`, `live.ts`, `demo.ts`에 `ceLdap` 메서드 확장 (`useCeLdapConfig`, `useUpsertCeLdapConfig`, `useDeleteCeLdapConfig`, `useTestCeLdapConnection` + 데모 픽스처).

### 6.2 조직 SSO 설정 UI (v3 & v4)
- **v3**: `frontend/src/pages/organization/SettingsPage/components/OrgSsoTab/CeLdapSsoSection.tsx` → `OrgSsoTab.tsx`의 `General` 탭(OAuth 2.0, SAML 2.0 섹션 아래)에 마운트.
- **v4**: `frontend/src/pages/v4/organization/SsoPage/sso/ce-ldap-section.tsx` → `SsoTab.tsx`에 마운트 (`@infisical/cipher/ui/*` + `useV4Adapter("sso")` 전용).
- UI 구성 요소 (양쪽 동일 기능):
  - 활성화 상태 배지(`Active` / `Inactive` / `Not configured`) 및 활성화 토글.
  - 서버 URL (`ldap://` / `ldaps://`), Bind DN, Bind Password (저장됨 안내 + 수정 시 비워두면 유지).
  - 사용자 검색: Search Base, Search Filter (`(uid={{username}})`), Unique User / Email / First Name / Last Name Attribute.
  - 그룹 동기화: Manage Group Memberships 토글, Group Search Base, Group Search Filter, Group Name Attribute, Prune Removed Group Memberships, Resolve Nested Groups(AD), Periodic Sync 토글과 Sync Interval, **Sync Now** 버튼.
  - 보안/정책: Allowed Email Domains(쉼표 구분 입력), Auto-Provision Users 토글, StartTLS 토글, TLS Reject Unauthorized 토글, CA Certificate (PEM textarea), Enforce SSO 토글.
  - 액션 버튼: **Test Connection** (연결 테스트 결과 인라인 배너/토스트 표시), **Save LDAP Configuration**, **Delete Configuration**.
  - 권한 게이팅: `OrgPermissionSubjects.Sso`의 `Edit` / `Delete` 권한에 따라 입력 및 버튼 비활성화.

### 6.3 네이티브 로그인 통합 (v3 & v4)
- **v3**: `frontend/src/pages/auth/LoginLdapPage/LoginLDAPPage.tsx`
- **v4**: `frontend/src/pages/v4/auth/LdapLoginPage/LdapLoginPage.tsx`
- 동작 흐름:
  1. 사용자가 `/login` → **View SSO options** → **Continue with LDAP** (`/login/ldap`)으로 이동.
  2. `organizationSlug`, `username`, `password` 입력 후 제출.
  3. 먼저 `resolveCeLdapSso(organizationSlug)` 호출.
  4. `enabled: true`이면 `loginWithCeLdap({ organizationSlug, username, password })`를 호출:
     - 성공 시 `saveLastLogin({ method: LoginMethod.LDAP, organizationSlug })` 저장 후 `window.location.assign(nextUrl)`로 현재 탭에서 바로 이동.
     - 실패 시 서버가 반환한 구체적 오류 메시지(예: 잘못된 자격 증명, 허용되지 않은 이메일 도메인 등)를 폼 상단 인라인 에러 배너(`data-testid="ce-ldap-error-banner"`) 및 토스트로 표시.
  5. `enabled: false`이면 기존 `loginLDAPRedirect` 흐름으로 폴백.

### 6.4 i18n (`en`/`ko`)
- 번역 리소스: `frontend/public/locales/{en,ko}/translations.json`.
- 로그인 폼(`ce.auth.*`):
  - `ce.auth.ldapPageTitle` (`"LDAP Login"` / `"LDAP 로그인"`)
  - `ce.auth.ldapHeading` (`"Log in with LDAP"` / `"LDAP로 로그인"`)
  - `ce.auth.orgSlugLabel` (`"Organization slug"` / `"조직 슬러그"`)
  - `ce.auth.orgSlugPlaceholder` (`"Enter your organization slug..."` / `"조직 슬러그를 입력하세요..."`)
  - `ce.auth.ldapUsernameLabel` (`"Username"` / `"사용자명"`)
  - `ce.auth.ldapUsernamePlaceholder` (`"Enter your LDAP username..."` / `"LDAP 사용자명을 입력하세요..."`)
  - `ce.auth.ldapPasswordLabel` (`"Password"` / `"비밀번호"`)
  - `ce.auth.ldapPasswordPlaceholder` (`"Enter your LDAP password..."` / `"LDAP 비밀번호를 입력하세요..."`)
  - `ce.auth.continueWithLdap` (`"Continue with LDAP"` / `"LDAP로 계속하기"`)
  - `ce.auth.ldapLoginGenericError` (`"LDAP authentication failed. Please check your credentials."` / `"LDAP 인증에 실패했습니다. 입력 정보를 확인해 주세요."`)
- 설정 화면: v3 `CeLdapSsoSection.tsx`와 v4 `ce-ldap-section.tsx`의 전체 입력 필드(StartTLS, Enforce SSO, AD 중첩 그룹, 주기 동기화, Sync Now 포함)에 `ce.ldapSso.*` `en`/`ko` 키를 적용한다.
- 검증: `ko` 로케일에서 v3/v4 LDAP 로그인 화면 진입 및 인증 실패 시 모든 UI 텍스트·에러 배너·토스트가 한국어로 표시됨을 확인한다.

---

## 7. 테스트 및 검증 계획

### 7.1 백엔드 단위 테스트 (Vitest)
- `ldap-sso-ce-fns.test.ts`:
  - RFC 4515 특수문자(`\`, `*`, `(`, `)`, `\0`) 이스케이프 및 LDAP Injection 문자열 무력화 검증.
  - 사용자/그룹 필터 치환, URL 스킴 검증, CA PEM 검증, 허용 도메인 매칭 검증.
- `ldap-sso-ce-service.test.ts` (Mock `TLdapClientAdapter` + Mock KMS/DAL/`ssoCeSessionService`):
  - 설정 생성/수정(비밀번호 유지 vs 변경)/삭제/조회(`hasBindPass`, 평문 미노출).
  - 연결 테스트 성공/실패.
  - 정상 LDAP 로그인 + JIT 프로비저닝 + 그룹 동기화 + Recorder 기록(커밋 후, 롤백 시 미기록).
  - 잘못된 비밀번호 / 존재하지 않는 사용자 / 다중 엔트리 매칭 / 빈 비밀번호 거부.
  - 허용되지 않은 이메일 도메인 403 거부.
  - 사용자 식별: 이메일 조회 실패 후에만 alias 해석, 모호 alias 오류, LDAP에서 placeholder 채택 안 함. 프로필 동기화 예외가 로그인을 실패시키지 않음.
  - 주기 동기화: 틱이 대상 조직만 골라 이벤트 발행(디렉터리 직접 순회 없음), 소비자 멱등·재시도, 회수 요약 이벤트, `Sync Now` 즉시 발행.
  - `ldap.connection-health`: 정상 → 실패 전이 시에만 알림 발행, 설정 삭제 시 알림 정리.
- `ldap-sso-ce-router.test.ts`:
  - 관리 라우트 v1/v4 등록 및 권한 검증, 공개 `/resolve` 및 `/login` 라우트 쿠키 발급·에러 응답·로그인 전용 요청 한도 검증.

### 7.2 실제 브라우저 E2E 테스트 (Playwright + 로컬 Mock LDAPv3 서버)
- 테스트 파일: `e2e/tests/ce-ldap-sso.spec.ts`
- 테스트 실행 시 `@infisical/ldapjs`로 로컬 Mock LDAPv3 서버(TCP, `0.0.0.0:<randomPort>`)를 기동하여 Podman 컨테이너에서 `ldap://host.containers.internal:<port>`로 실제 LDAPv3 프로토콜 통신 수행.
- 검증 시나리오 및 전체 스크린샷 (`e2e/screenshots/ldap-sso/`):
  1. `01-org-ce-ldap-settings.png`: 조직 SSO 설정 화면에서 CE LDAP 설정 입력·저장 및 **Test Connection** 성공 배너 확인.
  2. `02-login-ldap-form.png`: 로그아웃 후 `/login` → **View SSO options** → **LDAP** (`/login/ldap`) 로그인 폼 화면.
  3. `03-ldap-sso-logged-in.png`: 유효한 LDAP 계정(`ldap-dev` / `SecretPass123!`)으로 로그인 성공 후 조직 대시보드 진입.
  4. `03b-ldap-synced-group-members.png`: 관리자로 재로그인 후 CE Groups 화면에서 LDAP 그룹(`ldap-engineers`)에 신규 JIT 사용자가 자동 동기화된 모습 확인.
  5. `04-ldap-invalid-password-rejected.png`: 잘못된 비밀번호로 LDAP 로그인 시도 시 `/login/ldap` 화면 상단 에러 배너(`Invalid LDAP credentials`) 표시 확인.
  6. `05-ldap-disallowed-domain-rejected.png`: 허용 도메인(`allowed-ldap.example`) 외부 이메일 사용자(`blocked@evil-ldap.org`) 로그인 시 에러 배너 표시 및 차단 확인.
  7. `06-org-ce-ldap-deleted.png`: CE LDAP 설정 삭제 후 `Not configured` 상태 복귀 확인.
  8. (추가) **Sync Now**로 디렉터리에서 제거된 멤버가 CE 그룹에서 회수됨 확인.

---

## 8. 미결 사항 (결정 필요, 이 문서에서 임의로 정하지 않음)
- **동기화 이벤트·소비자 이름**: 09 R2는 `ce-` 접두 고정 규칙만 정한다. 조직별 LDAP 동기화 이벤트 이름과 헬스 체크 이벤트 이름은 구현 시 확정. — **결정(2026-12-11): 이벤트 `com.infisical.ldap.group-sync.requested.v1`(data: `organizationId`), 소비자 `ce-ldap-group-sync`, 감사 `CE_LDAP_GROUP_SYNC`(실행 단위 요약).**
- **`ldap.connection-health` 알림 규칙 생성 방식**: 관리자가 직접 만드는지, 설정 저장 시 자동 생성하는지 09에 없다. — **결정(2026-12-11): 관리자가 직접 만든다(SCIM 토큰 알림과 동일). 리소스 유형 `ldap.connection`, 이벤트 키 `ldap.connection.health-failed`, 조직 전체 범위 전용.**
- **헬스 체크 크론의 존속**: 09는 "자체 상태 필드 갱신은 유지"라고만 하며, 점검 실행 주체(`ce-ldap-health-check`)를 크론으로 둘지 이벤트로 흡수할지는 정하지 않았다(위 2.5는 크론 틱 + 조직별 이벤트로 기술). — **결정(2026-12-11): 크론 `ce-ldap-health-check`(15분 주기)가 활성 설정을 병렬로 점검하고 정상→실패(또는 최초 실패) 전이에서만 알림 이벤트를 발행한다. 조직별 이벤트 분산은 하지 않았다(Bind만 점검하므로 비용이 낮다).**
- **연결 상태 필드 저장 위치**: "자체 상태 필드 갱신 유지"(09)의 필드가 현재 스키마에 없다. `ce_ldap_configs` 컬럼 추가인지 다른 저장소인지 결정 필요(컬럼 추가 시 마이그레이션 필요).
- **alias 유형·키**: 어떤 `UserAliasType.LDAP`(존재 확인) 식별자를 `externalId`로 저장하는지(`uniqueUserAttribute` 값 사용 여부). — **구현 결정(2026-12-11): `uniqueUserAttribute` 값을 `UserAliasType.LDAP` alias의 `externalId`로 저장한다**(설정 기본값 `uid`, 디렉터리가 불변 키를 제공하면 `entryUUID` 등으로 바꿀 수 있음).
- **감사 이벤트 이름**: LDAP 설정/동기화 이벤트의 카탈로그 이름과 공개 로그인 라우트의 Recorder actor 형태.

---

## 9. v3 변경 이력 (09 문서 R1·R2·R3·R4·R8 반영)
- 감사 로그를 Recorder + 전용 이벤트로 교체, 주기 동기화 회수는 실행 단위 요약 이벤트 + 건별 `logger.info` (09 R1).
- 그룹 동기화 스케줄러: "분산 락 적용" 삭제, 틱은 대상 조직만 골라 조직별 동기화를 아웃박스 이벤트로 분산 (09 R2·R3).
- 헬스체크: `ldap.connection-health` Alert Provider(Event 트리거)로 알림 (09 R4).
- 사용자 식별·프로필 동기화·placeholder 비채택·SSO 강제 판정 중복 제거·로그인 전용 요청 한도를 03 문서 2.3~2.5와 정렬 (09 R8).
- 이전 v1.2~v1.3 보완 절(i18n, StartTLS/Enforce SSO/AD 중첩 그룹, 스케줄러, 런타임 반응 계약)을 본문 병합.

---

## 10. 구현 변경 대상 체크리스트 (구현 미착수)
경로는 `backend/src/` 기준이며 모두 `ee/` 밖입니다. "존재 확인"은 `ls`로 확인한 것입니다.

**코드**
- [ ] `services/ldap-sso-ce/ldap-sso-ce-service.ts` (존재 확인): 레거시 감사 호출 → 커밋 후 Recorder(회수는 실행 단위 요약), 권한 거부 `permission.assert`, 조직별 동기화 이벤트 발행/소비 분리, `sync-now` 이벤트 발행, 설정 삭제·비활성화 시 알림 정리 — **부분 완료(2026-12-11): `syncGroups`(디렉터리 그룹 → CE 그룹, 디렉터리에서 사라진 사용자는 그룹만 회수하고 조직 멤버십은 유지, `pruneRemovedGroupMemberships` 준수), `requestSyncNow`(권한 확인 후 이벤트 발행) 완료. `probeConnection`(헬스 점검) 완료. 미완료: 권한 거부 `permission.assert`, 설정 삭제·비활성화 시 알림 정리** — **부분 완료 추가(2026-12-11): 권한 거부를 `permission.assert`로 전환 완료**
- [ ] `services/sso-ce/sso-ce-session-service.ts` (존재 확인): 03 문서 체크리스트와 공통 — **부분 완료(2026-12-11): alias 해석·저장·프로필 동기화 공통 구현 완료, LDAP은 `uniqueUserAttribute` 값을 alias 키로 전달. LDAP placeholder 채택 없음. 미완료 항목은 03 문서 참고**
- [ ] `server/routes/ce/ldap-sso-ce-router.ts` (존재 확인): 공개 라우트 로그인 전용 요청 한도, `sync-now` 라우트 확인 — **부분 완료(2026-12-11): 공개 `resolve`/`login`은 `authRateLimit` 적용, `sync-now` 라우트 확인은 미완료** — **완료 확인: `POST /config/sync-now` v1/v4 추가(2026-12-11)**
- [x] `lib/cron/cron-job.ts` (존재 확인, `CeLdapGroupSyncSweep`): 틱을 "대상 조직 선별 + 이벤트 발행"으로 축소, 핸들러 내부 락 삭제. `ce-ldap-health-check`는 현재 `CronJobName`에 항목이 **없음**(확인함, 신규 구현 필요) — **부분 완료(2026-12-11): 틱이 `requestDueSyncs`로 대상 조직만 골라 이벤트 발행(`lastGroupSyncAt` 열 추가), 락 없음. `CeLdapHealthCheck`(`ce-ldap-health-check`, 15분) 추가 완료 → 이 항목 완료**
- [ ] 아웃박스 이벤트 정의와 소비자 신규(`domains/platform/events/` 규칙, 디렉터리 존재 확인), `server/routes/index.ts` 등록 — **부분 완료(2026-12-11): `com.infisical.ldap.group-sync.requested.v1`과 소비자 `ce-ldap-group-sync`(조직 키 병렬, 이벤트 단위 Delivered/Retry) 등록 완료. 헬스 알림 이벤트는 알림 모듈의 `ldap.connection.health-failed`로 발행(별도 소비자 불필요, 알림 소비자가 처리)**
- [ ] `services/alert/providers/`에 `ldap.connection-health` Provider 신규(디렉터리 존재 확인) + 레지스트리 등록
- [ ] `domains/platform/audit-log/ce/models/catalog/` (존재 확인): LDAP 이벤트 페이로드 스냅샷 타입 — **부분 완료: 설정 이벤트는 공용 `CE_SSO_CONFIG_*`(protocol=ldap)로 충족, 동기화·헬스 이벤트는 미완료**
- [ ] 프론트엔드: `frontend/src/hooks/api/ldapSsoCe/`, v3 `CeLdapSsoSection.tsx`, v4 `sso/ce-ldap-section.tsx`, `pages/v4/data/sso/*.ts`, 로그인 페이지 2종 (모두 존재 확인): Sync Now 훅·버튼 존재 여부 점검

**마이그레이션**
- 재설계로 인한 신규 마이그레이션 없음(`ce_ldap_configs` 유지).

**테스트**
- [ ] `services/ldap-sso-ce/*.test.ts`, `server/routes/ce/ldap-sso-ce-router.test.ts` (존재 확인): 7.1의 alias, 이벤트 분산, 헬스 알림, Recorder, 요청 한도 케이스 추가, 레거시 감사 어서션 삭제
- [ ] `e2e/tests/ce-ldap-sso.spec.ts` (존재 확인): 7.2-8 추가

**삭제**
- [ ] 크론 틱 안의 디렉터리 직접 순회 로직, 핸들러 내부 분산 락 코드, 레거시 `auditLogService` 호출
