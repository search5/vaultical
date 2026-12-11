# 02. Access Controls 명세서 (CE Clean-Room)

- **상태**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영, 2026-12-11). **재설계의 구현은 시작되지 않았습니다.** 본문은 재설계 후 목표 상태이며, 이전 문서의 "완료" 표기는 재설계 이전 구현(자체 `ce_approval_*`, `ce_access_grants` 등)을 가리킵니다. 승인 필드 대조(09 §7.6) 반영.
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright)
- **관련 문서**: [README.md](./README.md), [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1, R2, R3, R5, R7, §7.6), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (OQ-010, OQ-014, OQ-021, OQ-022)
- **클린룸 원칙**: `ee/` 하위 코드와 문서는 열람하지 않고, 매뉴얼의 공개 동작 설명과 `ee/` 밖 소스만 근거로 삼는다.

---

## 1. 목적 및 배경

조직 및 프로젝트 단위에서 세밀한 역할 기반 접근 제어(RBAC), 그룹 관리, 영구/임시 추가 권한(Additional Privileges), 권한 평가(Evaluation), 그리고 시크릿 접근 요청·변경 승인 워크플로를 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다. 역할·멤버십·추가 권한은 Access Control 도메인 서비스를, 승인은 공용 승인 모듈(`services/approval-policy`)을 **재사용**하며 CE 전용 승인 테이블을 만들지 않는다.

### 현재 커뮤니티 영역의 기존 기반
- `backend/src/domains/platform/access-control/ce/module.ts`:
  - `roleService` (`roles` 테이블 기반 커스텀 역할 CRUD 및 `{{identity.*}}` 템플릿 검증, 사용 중 역할 삭제 방지)
  - `privilegeService` (`additional_privileges` 테이블 기반 *프로젝트* 범위 사용자/머신 아이덴티티 추가 권한 CRUD 및 임시 접근 기간 검증)
  - `membershipService` (`memberships`, `membership_roles` 관리, 마지막 관리자 보호 락, 조직 접근 재조정 락)
  - `groupService`, `actorGrantsService` (그룹 확장 포함 권한 조회 및 지문 기반 캐시 `ActorGrantsCache`)
- 공용 승인 모듈 `backend/src/services/approval-policy/` (`secret-access/` 리소스 팩토리 포함, `ee/` 의존 없음), 변경 요청 커밋 저장소 `secret_approval_requests_secrets_v2`
- DB 테이블: `roles`, `groups`, `user_group_membership`, `identity_group_membership`, `additional_privileges`, `memberships`, `membership_roles` (이미 스키마 존재)
- CE 전용 테이블은 `ce_org_additional_privileges` 하나뿐이다(업스트림 `privilegeService`가 프로젝트 범위만 다루므로 유지).

### 이번 명세의 구현 대상
1. **커스텀 역할 (Custom Roles) CE API & 서비스** — 프로젝트/조직 단위 커스텀 역할 생성·목록·상세·수정·삭제·할당
2. **그룹 관리 (Groups & Group Members) CE API & 서비스** — 조직 그룹 CRUD, 사용자/머신 아이덴티티 멤버 추가·제거·조회 (CE 독자 구현 유지)
3. **추가 권한 (Additional Privileges) CE API & 서비스** — 프로젝트·조직 내 사용자/머신 아이덴티티의 영구·임시 추가 권한 CRUD
4. **권한 평가 (Permission Evaluation) CE API** — 특정 `(action, subject, fields)`에 대한 허용 여부 즉시 평가
5. **시크릿 접근 요청 · 시크릿 변경 승인 워크플로** — 공용 승인 모듈 위에 `secret-access` 재사용, 기존 `secret-change` 유형에 CE 리소스 등록
6. **프론트엔드 UI (v3 / v4)** — 프로젝트/조직 Access Control, 승인 화면
7. **TDD 단위/서비스/라우터 테스트 + Podman Compose & Playwright 브라우저 E2E 테스트 + 스크린샷**

### 호환 범위
승인 정책 경로(`/api/v1/access-approvals/policies`, `/api/v1/secret-approvals`)의 terraform provider 호환 계층은 보류(OQ-021)이며 지금 만들지 않는다. 정책 필드 이름은 나중에 그 계층을 얹기 쉽도록 공식 이름으로 맞춘다.

---

## 2. 도메인 규칙 및 불변식 (Invariants)

1. **기본 역할 슬러그 보호**:
   - 커스텀 역할의 `slug`는 내장 역할 슬러그(`admin`, `member`, `viewer`, `no-access`, `custom`)와 충돌할 수 없다. 충돌 시 `BadRequestError` (400).
   - `slug`는 소문자 영숫자와 하이픈(`^[a-z0-9-]+$`, 1-64자)만 허용한다.
2. **규칙 구조 및 템플릿 안전성 검증 (Permission Rules)**:
   - 커스텀 역할 및 추가 권한의 `permissions` 배열은 최소 1개, 최대 200개 규칙을 가진다.
   - 각 규칙은 `{ action: string | string[], subject: string | string[], conditions?: Record<string, unknown>, inverted?: boolean }` 형태여야 하며 빈 `action`/`subject`는 `BadRequestError` (400).
   - `inverted: true`는 거부(`cannot`) 규칙으로 동작하며, `RuleSet.merge` 우선순위 규칙에 따라 허용보다 우선한다.
   - 규칙 내 Handlebars 템플릿은 `{{identity.*}}` (escaped, `stripPrefix`/`trimSuffix` 헬퍼)만 허용하며, 임의 표현식이나 unescaped(`{{{...}}}`) 템플릿은 `BadRequestError` (400)로 거부한다. 이 검증은 `roleService`/`privilegeService`가 이미 수행하므로 CE에서 재구현하지 않는다.
3. **권한 경계(Privilege Escalation 방지)**:
   - 요청자는 자신이 보유한 권한을 초과하는 커스텀 역할이나 추가 권한을 생성·수정할 수 없다.
   - 프로젝트 스코프: `ProjectPermissionActions.Create/Edit/Delete/Read` on `ProjectPermissionSub.Role` (역할), `ProjectPermissionSub.Member` / `ProjectPermissionSub.Identity` (추가 권한).
   - 조직 스코프: `OrgPermissionActions.Create/Edit/Delete/Read` on `OrgPermissionSubjects.Role` (역할), `OrgPermissionSubjects.Groups` (그룹).
   - 요청자 자신의 권한을 초과하는 규칙 부여 시도 시 403.
   - 권한 거부는 항상 `permission.assert(...)`로 던져 permission-denied 감사 이벤트가 자동 기록되게 한다(`ForbiddenRequestError` 직접 throw 금지).
4. **사용 중인 역할 삭제 방지**:
   - 하나 이상의 멤버십에 할당된 커스텀 역할은 삭제할 수 없다(`BadRequestError`, 400). `roleService`의 규칙을 따른다.
5. **그룹 불변식**:
   - 그룹 `slug` 및 `name`은 조직 내 유일해야 하며(`slug`: `^[a-z0-9-]+$`, 1-64자), 중복 시 `BadRequestError` (400).
   - 그룹에 존재하지 않거나 다른 조직에 속한 사용자/아이덴티티를 추가할 수 없다(`NotFoundError`, 404).
   - 이미 그룹에 속한 멤버를 중복 추가할 경우 `BadRequestError` (400)를 반환해 명확히 알린다.
   - 멤버 제거 시 `access-control.membership.removed.v1`/`organization.membership.removed.v1` 이벤트가 **중복 발행되지 않아야** 한다(`emitRemovalEvent:false` 규칙). 멤버십 변경은 도메인 서비스의 `within(tx)` 합류를 따른다.
6. **임시 추가 권한 (Temporary Access) 검증**:
   - `isTemporary: true`인 경우 `temporaryAccessStartTime` (ISO 날짜)과 `temporaryRange` (예: `"1h"`, `"7d"`, `"30m"`)가 필수이며, 만료 시각이 시작 시각보다 이후여야 한다.
   - `isTemporary: false`인 경우 `temporaryAccessStartTime`과 `temporaryRange`는 `null`로 정규화한다.
   - 추가 권한 `name`은 `(projectId, actorType, actorId)` 범위에서 유일해야 한다.
   - 추가 권한 부여 대상 `actorId`는 해당 조직에 속한 유효한 사용자 또는 머신 아이덴티티여야 하며, 미존재 시 `NotFoundError` (404)를 반환한다.
   - 추가 권한 목록 조회 시 `actorType`을 생략하면 요청자가 `Member:Read` / `Identity:Read` 중 보유한 대상 타입만 반환하며, 둘 다 없으면 403을 반환한다. `actorId`만 지정된 경우에도 사용자·아이덴티티 양쪽에서 해당 ID로 필터링한다.
7. **테넌트 격리**:
   - 다른 조직·프로젝트의 리소스 ID로 조회/수정/삭제 시 `NotFoundError` (404)를 반환한다.
8. **쓰기 경로 단일화**:
   - 역할·멤버십·추가 권한은 `roleService`, `membershipService`, `privilegeService`를 통해서만 쓴다. 마지막 관리자 보호 락, 조직 접근 재조정 락, 규칙 템플릿 검증, 사용 중 역할 삭제 방지를 이 서비스들이 이미 가지고 있다. 코어 테이블(`memberships`, `membership_roles`, `roles`, `groups`, 그룹 멤버십, `additional_privileges`)을 CE DAL로 직접 읽고 쓰는 경로는 도메인 서비스 호출로 옮긴다.
   - 그룹은 매뉴얼상 EE 영역이므로 CE 독자 구현(`groupService` 계열)을 유지하되 위 5번 규칙을 따른다. 조직 추가 권한(`ce_org_additional_privileges`)도 CE 전용으로 유지한다.
9. **권한 변경 반영과 임시 접근 만료의 정합성**:
   - 별도 캐시 무효화 코드를 두지 않는다. `ActorGrantsCache`는 멤버십, 역할 할당, 커스텀 역할, 프로젝트 추가 권한, 속성의 지문이 바뀌면 자동으로 새로 읽으므로, 변경은 **다음 API 요청부터 0초 지연**으로 적용된다(재로그인·토큰 재발급 불필요).
   - 임시 접근 만료는 읽기 시점에 `ActorGrants.active(now)`가 만료된 임시 역할/권한을 매 읽기마다 제외하는 것으로 보장한다. 스케줄러가 늦어도 권한은 만료된다.

---

## 3. API 명세 (별도 CE 경로)

### 3.1. 대시보드 및 관리용 CE API (`/api/v1/ce/access-control/...`)
- 인증: `AuthMode.JWT`, `AuthMode.OAUTH`

#### 프로젝트 커스텀 역할
| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v1/ce/access-control/projects/:projectId/roles` | 프로젝트 커스텀 역할 목록 조회 |
| `POST` | `/api/v1/ce/access-control/projects/:projectId/roles` | 프로젝트 커스텀 역할 생성 |
| `PATCH` | `/api/v1/ce/access-control/projects/:projectId/roles/:roleId` | 프로젝트 커스텀 역할 수정 |
| `DELETE` | `/api/v1/ce/access-control/projects/:projectId/roles/:roleId` | 프로젝트 커스텀 역할 삭제 |
| `GET` | `/api/v1/ce/access-control/projects/:projectId/roles/:roleId/assignments` | 프로젝트 커스텀 역할이 할당된 멤버 목록 조회 |
| `POST` | `/api/v1/ce/access-control/projects/:projectId/roles/:roleId/assign` | 프로젝트 멤버(`user`/`identity`/`group`)에게 커스텀 역할 할당 (영구/임시) |
| `DELETE` | `/api/v1/ce/access-control/projects/:projectId/roles/:roleId/assign/:actorType/:actorId` | 프로젝트 멤버에서 커스텀 역할 할당 해제 |

#### 조직 커스텀 역할
| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v1/ce/access-control/org/roles` | 현재 조직의 커스텀 역할 목록 조회 |
| `POST` | `/api/v1/ce/access-control/org/roles` | 조직 커스텀 역할 생성 |
| `PATCH` | `/api/v1/ce/access-control/org/roles/:roleId` | 조직 커스텀 역할 수정 |
| `DELETE` | `/api/v1/ce/access-control/org/roles/:roleId` | 조직 커스텀 역할 삭제 |
| `GET` | `/api/v1/ce/access-control/org/roles/:roleId/assignments` | 조직 커스텀 역할이 할당된 멤버 목록 조회 |
| `POST` | `/api/v1/ce/access-control/org/roles/:roleId/assign` | 조직 멤버(`user`/`identity`/`group`)에게 커스텀 역할 할당 (영구/임시) |
| `DELETE` | `/api/v1/ce/access-control/org/roles/:roleId/assign/:actorType/:actorId` | 조직 멤버에서 커스텀 역할 할당 해제 |

#### 조직 그룹 및 멤버 관리
| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v1/ce/access-control/groups` | 현재 조직의 그룹 목록 조회 |
| `POST` | `/api/v1/ce/access-control/groups` | 그룹 생성 (`{ name, slug, role? }`) |
| `PATCH` | `/api/v1/ce/access-control/groups/:groupId` | 그룹 이름/슬러그 수정 |
| `DELETE` | `/api/v1/ce/access-control/groups/:groupId` | 그룹 삭제 |
| `GET` | `/api/v1/ce/access-control/groups/:groupId/members` | 그룹 멤버(사용자/아이덴티티) 목록 조회 |
| `POST` | `/api/v1/ce/access-control/groups/:groupId/members` | 그룹에 사용자 또는 아이덴티티 추가 |
| `DELETE` | `/api/v1/ce/access-control/groups/:groupId/members/:memberType/:memberId` | 그룹에서 멤버 제거 |

#### 프로젝트 추가 권한 (Additional Privileges)
| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v1/ce/access-control/projects/:projectId/privileges` | 프로젝트 내 추가 권한 목록 (`?actorType=user|identity&actorId=...`) |
| `POST` | `/api/v1/ce/access-control/projects/:projectId/privileges` | 추가 권한 생성 (영구/임시) |
| `PATCH` | `/api/v1/ce/access-control/projects/:projectId/privileges/:privilegeId` | 추가 권한 수정 |
| `DELETE` | `/api/v1/ce/access-control/projects/:projectId/privileges/:privilegeId` | 추가 권한 삭제 |

#### 조직 추가 권한 (Org Additional Privileges)
| Method | Path | 설명 |
| --- | --- | --- |
| `GET/POST` | `/api/v1|v4/ce/organizations/:orgId/additional-privileges` | 조직 추가 권한 목록/생성 |
| `PATCH/DELETE` | `/api/v1|v4/ce/organizations/:orgId/additional-privileges/:privilegeId` | 조직 추가 권한 수정/삭제 |

저장소는 `ce_org_additional_privileges` (`id`, `orgId`, `actorType`, `actorId`, `slug`, `permissions` jsonb, `isTemporary`, `temporaryRange`, `temporaryAccessEndTime`, `timestamps`).

#### 권한 평가 (Permission Evaluation)
| Method | Path | 설명 |
| --- | --- | --- |
| `POST` | `/api/v1/ce/access-control/projects/:projectId/evaluate` | 현재 액터의 `(action, subject, fields)` 권한 허용 여부 평가 |

### 3.2. 머신 아이덴티티 / SDK 공개 CE API (`/api/v4/ce/access-control/...`)
- 인증: `AuthMode.JWT`, `AuthMode.IDENTITY_ACCESS_TOKEN`, `AuthMode.OAUTH`
- 위 3.1의 모든 엔드포인트를 동일한 스키마로 `/api/v4/ce/access-control/...` 경로에서도 제공한다.

### 3.3. 감사 로그 (Audit Log)
- 모든 CE 서비스는 `auditLogRecorderService.record(actor, { event, projectId? })`만 호출한다. 트랜잭션 **커밋 이후** `run` 바깥에서 기록하며, 기록 실패가 요청을 실패시키지 않는다. 의미가 같은 기존 `EventType`(역할/그룹/추가 권한 계열, 승인 계열 `APPROVAL_*`, `SECRET_APPROVAL_*` 등)을 재사용하고 업스트림에 없는 이벤트만 `CE_*`로 추가한다. 페이로드는 카탈로그(`backend/src/domains/platform/audit-log/ce/models/catalog/`)의 스냅샷 타입이 소유한다.
- 프로젝트 역할 생성/수정/삭제: 프로젝트 스코프 (대상 역할의 `id`, `name`, `slug` 포함)
- 조직 역할 생성/수정/삭제: 조직 스코프 (대상 역할의 `id`, `name`, `slug` 포함)
- 그룹 생성/수정/삭제 및 멤버 변경: 조직 스코프(`CREATE_GROUP`/`UPDATE_GROUP`/`DELETE_GROUP`, `groupId`, `name`, `slug` 포함)
- 추가 권한 생성/수정/삭제: 프로젝트(및 조직) 스코프 (대상 권한의 `id`, `name` 포함)
- 임시 접근 만료: 만료 하우스키핑이 기록하는 만료 이벤트(6.5)
- 승인 정책/요청/그랜트: 6.1.5 참조

---

## 4. 프론트엔드 UI 명세

### 4.1. v3
- 프로젝트 Access Control 화면(`frontend/src/pages/project/AccessControlPage/`):
  - **"CE Custom Roles"** 패널: 커스텀 역할 목록·생성(이름, 슬러그, 환경, Allow/Deny `inverted` 선택)·인라인 이름 수정(`PATCH`)·멤버 할당/조회/해제·삭제 (권한 게이팅 및 에러 알림 적용)
  - **"CE Additional Privileges"** 패널: 영구/임시 추가 권한 조회·생성(대상 `user`/`identity` 및 UUID 선택 가능, 기본값 현재 사용자)·인라인 이름 수정(`PATCH`)·삭제 (권한 게이팅 및 에러 알림 적용)
  - **"Permission Evaluator"** 위젯: action/subject/environment 입력 후 즉시 `Allowed` / `Denied` 결과 확인
- 조직 Access Control 화면(`frontend/src/pages/organization/AccessManagementPage/`):
  - `Groups` 탭 — **"CE Organization Groups"** 패널: 그룹 생성·목록·인라인 이름 수정(`PATCH`)·삭제 및 멤버 조회·임의 `user`/`identity` 멤버 ID 추가·제거 (권한 게이팅 및 에러 알림 적용)
  - `Roles` 탭 — **"CE Organization Custom Roles"** 패널: 조직 커스텀 역할 목록·생성(이름, 슬러그, subject/action, Allow/Deny)·인라인 이름 수정(`PATCH`)·삭제 (권한 게이팅 및 에러 알림 적용)
  - 조직 추가 권한(`ce_org_additional_privileges`) 관리 UI

### 4.2. v4 (`frontend/src/pages/v4/`)
- `frontend/src/pages/v4/data/access/` (`contract.ts`, `live.ts`, `demo.ts`)에 CE Access Control 훅(역할 할당 `useCeProjectRoleAssignments`, `useAssignCeProjectRole`, `useUnassignCeProjectRole` 포함)을 모두 등록한다.
- v4 컴포넌트(`ce-access-controls-section.tsx`, `ce-groups-section.tsx`, `ce-org-roles-section.tsx`)는 오직 `useV4Adapter("access")`만 통해 데이터를 읽고 쓰며, v3와 동일한 탭 배치(`Groups` 탭 / `Roles` 탭 분리)와 기능 패리티(역할 할당·해제, 에러 알림, 권한 게이팅)를 제공한다.

### 4.3. 커스텀 역할 임시 할당·다중 규칙 편집 및 네이티브 안내 일원화
1. **프로젝트·조직 커스텀 역할 임시 할당 UI**:
   - v3(`CeAccessControlsSection.tsx`, `OrgCeGroupsSection.tsx`) 및 v4(`ce-access-controls-section.tsx`, `ce-groups-section.tsx`)의 역할 할당 폼에 `Permanent` / `Temporary` 토글과 `temporaryRange` (`1h`, `8h`, `24h`, `7d`, 직접 입력) 및 만료 예정 시각 배지를 추가한다.
2. **다중 권한 규칙 빌더 및 `PATCH` 편집 모달**:
   - 커스텀 역할 및 추가 권한 생성/수정 폼에서 복수 규칙(`+ Add Rule` / 행 삭제)을 구성할 수 있게 한다. 각 규칙은 `subject` 선택(`secrets`, `folders`, `roles`, `members`, `settings`, `audit-logs` 등), `action` 다중 체크박스(`read`, `create`, `edit`, `delete`, `describeSecret`, `readValue`), `conditions`(`environment`, `secretPath`, `secretName`)를 지원한다.
   - v4 `ce-access-controls-section.tsx`의 추가 권한은 고정값(`secrets: readValue/describeSecret`) 없이 v3와 동일한 동적 규칙 빌더를 쓰고, `PATCH`는 이름 변경만이 아니라 **규칙·조건·임시 기간 전체 수정 모달**로 제공한다.
3. **네이티브 탭 페이월 일원화**:
   - `ProjectRoleList.tsx`, `GroupsSection.tsx`, `OrgMembersTable.tsx`에서 구독 미보유 시 업그레이드 모달 대신 CE 커스텀 역할/그룹 섹션으로 스크롤·포커스되는 안내 배너를 제공한다.

### 4.4. 승인 UI
- **v3**: `SecretApprovalsPage`의 `AccessApprovalRequest`, `ApprovalPolicyList`, `SecretApprovalRequest`에서 CE 모드일 때 `subscription.secretApproval` 게이트를 우회하고 `CeApprovalPoliciesSection`, `CeAccessRequestsSection`, `CeChangeRequestsSection`(현행 `CeApprovalWorkflowsSection.tsx`)을 마운트한다.
- **v4**: `v4/data/access-approvals/{contract,live,demo}.ts` 및 `v4/secret-manager/SecretApprovalsPage/`에 동일한 CE 정책/접근 요청/변경 요청 리뷰·병합 UI를 Cipher 컴포넌트로 통합한다.
- 정책 폼은 매뉴얼 옵션명(`Require Justification`, `Max Time Period`, `Request Expiration`, `Secret Path`(glob), `Environments`(다중), 다단계(순차) 승인 체인, `Bypassers`, `Allowed Self Approvals`)을 쓴다. 정책 비활성화 토글은 없고 삭제만 있다. 요청 상태 배지는 공용 모듈 상태(`pending/approved/rejected/expired/cancelled/open/close`)를 제품 상태로 매핑하며, 병합 완료는 `approved` + 병합 기록으로 표시한다.
- 그랜트 철회, 승인/거부 UI는 공용 `/api/v1/approval-policies/<type>/...` 엔드포인트를 호출한다.

### 4.5. 전체 `ko` i18n 키 계약 (`ce.accessControls.*`, `ce.approvals.*`)
- 프로젝트/조직 커스텀 역할 임시 할당, 다중 규칙 빌더, Org 추가 권한, Approval 정책/요청/리뷰/Merge UI의 모든 라벨·버튼·상태 배지·오류 메시지를 `en`/`ko` 동시 제공하고 `ko` 로케일 E2E에서 검증한다.

---

## 5. TDD 테스트 계획

### 5.1. 순수 도메인 단위 테스트 (`access-control-ce-fns.test.ts`)
1. `validateCustomRoleInput`:
   - 정상 slug·규칙 통과
   - 내장 역할 slug(`admin`, `member`, `viewer`, `no-access`, `custom`) 거부 (`BadRequestError`)
   - 잘못된 slug 형식(대문자/공백/특수문자) 거부 (`BadRequestError`)
   - 빈 규칙 배열 또는 빈 action/subject 거부 (`BadRequestError`)
2. `validateTemporaryPrivilegeInput`:
   - `isTemporary: false` → 기간 필드 `null` 정규화
   - `isTemporary: true` + 유효한 `temporaryRange` (`"1h"`, `"7d"`, `"30m"`) → 정확한 `temporaryAccessEndTime` 계산
   - `isTemporary: true`인데 시작 시각 또는 기간 누락 시 `BadRequestError`
   - 잘못된 기간 형식(`"0h"`, `"abc"`) 시 `BadRequestError`
3. `validateGroupSlug`:
   - 정상 slug 정규화 및 잘못된 형식 거부

### 5.2. 서비스 계층 테스트 (`access-control-ce-service.test.ts`)
1. 프로젝트 커스텀 역할 CRUD: 권한 체크(`Role:Read/Create/Edit/Delete`), 내장 슬러그 거부, 사용 중인 역할 삭제 거부, 쓰기가 `roleService`/`membershipService`/`privilegeService`를 경유함
2. 그룹 CRUD 및 멤버 추가/제거: 조직 권한 체크(`Groups:Read/Create/Edit/Delete`), 중복 슬러그 거부, 타 조직 멤버 추가 거부, 멤버 제거 이벤트 단일 발행
3. 추가 권한 CRUD: 권한 체크, 임시 권한 만료 시각 계산 및 저장
4. 권한 평가(`evaluateProjectPermission`): 허용/거부 결과 반환 검증
5. 권한 변경 반영: 별도 무효화 호출 없이 다음 요청부터 변경된 권한 적용, 임시 역할이 스케줄러 없이도 만료 시각 이후 즉시 거부됨(읽기 시점 필터)

### 5.3. 라우터 테스트 (`access-control-ce-router.test.ts`)
- v1/v4 CE 라우터 엔드포인트 등록, Zod 입력 검증, Recorder 감사 로그 호출 검증(커밋 후 기록, 권한 거부는 `permission.assert`)

### 5.4. 승인 워크플로 테스트 (`access-approval-ce.test.ts` 개편)
- `secret-access` 리소스가 CE에서 `approvalResources`에 등록되어 정책·요청·승인·그랜트가 동작한다.
- `secret-change` 리소스(CE 등록): 정책 조건(`environments[]`, `secretPath` 최구체 우선) 매칭, 커밋이 `secret_approval_requests_secrets_v2`에 저장됨, 자가 승인 차단(`allowedSelfApprovals: false`), 다단계 승인 임계치, 병합 원자성(요청자가 병합).
- `postApprovalRoutine` 예외 비전파: 그랜트 생성 실패 시 승인은 유지되고 감사 로그와 `notifyApprovedActionFailed` 호출.
- 만료/취소 시 클로저 이벤트, `ce-approval-request-expiry-sweep`가 `expireOverdueRequests`를 호출하며 `approval_requests`를 직접 UPDATE하지 않음.
- 임시 그랜트 만료·철회, 정책 삭제 후 열린 요청 소진, `hard` 정책 시크릿 직접 변경 403 및 `bypassers`/`bypassForMachineIdentities` 우회.

### 5.5. 브라우저 E2E 테스트 (Playwright + Podman Compose)
파일: `e2e/tests/ce-access-controls.spec.ts`
스크린샷 디렉터리: `e2e/screenshots/access-controls/`
1. 조직 Access Control 화면에서 CE Group 생성 및 멤버 추가 확인 (스크린샷)
2. 프로젝트 Access Control 화면에서 CE Custom Role 생성(예: `secret-reader-dev`, `dev` 환경 `secrets` 읽기 허용 + `prod` 거부) 확인 (스크린샷)
3. Permission Evaluator로 `secrets:read` 평가 결과(`Allowed` / `Denied`) 확인 (스크린샷)
4. 프로젝트 추가 권한(임시 1시간) 생성·노출·삭제 및 v4 공개 API 검증 (스크린샷)
5. 다중 규칙 커스텀 역할 생성 → 임시 1시간 할당 → 규칙 `PATCH` 수정 확인 + 스크린샷(`05-temp-role-and-multi-rule-edit.png`).
6. 승인 정책 생성(`secret-access`와 `secret-change`, 1단계 `requiredApprovals: 1`) → 요청 생성 → 승인 → 그랜트 활성화 및 변경 요청 병합 반영 확인 + 스크린샷(`06-ce-approval-workflows.png`).

---

## 6. 승인 워크플로 및 임시 접근 (공용 승인 모듈 기반)

### 6.1 Access Requests & Approval Workflows (`README.md:114`)

#### 6.1.1 목적 및 기능 범위
- **Access Requests (시크릿 접근 승인)**: 특정 환경·경로의 시크릿에 대한 임시 접근 권한을 요청하고, 지정된 승인자(사용자/CE 그룹)의 승인을 거쳐 임시 권한(그랜트)을 자동 부여·만료/철회한다.
- **Approval Workflows (시크릿 변경 승인)**: 보호된 환경·경로(예: `prod` `/`)의 시크릿 생성·수정·삭제를 즉시 반영하지 않고 변경 요청으로 큐잉하며, 단계별 필요 승인 수를 채운 뒤 **요청자가 병합(Merge)** 한다. 승인된 변경 요청은 자동 병합하지 않는다.
- 승인자 Slack DM, 자동 승인 규칙(Jira/Linear/incident.io, AI 조건, 디바이스 포스처), 브레이크 글래스 자체 구현은 CE 범위에서 제외한다(공용 모듈이 제공하는 것만 사용하며, 자동 승인 규칙을 노출할지는 `*_AUTO_APPROVAL_AVAILABILITY` 상수에 명시적으로 나열한 것만 허용하는 규칙을 따른다).

#### 6.1.2 데이터 모델과 정책 필드
CE 전용 승인 테이블(`ce_approval_policies`, `ce_approval_requests`, `ce_approval_reviews`, `ce_access_grants`)은 **만들지 않고** 공용 승인 테이블(`approval_policies`, `approval_requests`, `approval_request_grants`)을 쓴다. 기존 `ce_approval_*` 데이터는 삭제해도 되므로 이관 스크립트는 필요 없다(OQ-010).

**유형**
- 시크릿 접근: 기존 `secret-access` 유형 재사용(`secret-access` 리소스 팩토리는 `ee/` 의존 없음). 이 리소스는 `approvalResources`에 등록되어 있지 않으므로 CE가 `approvalResources[ApprovalPolicyType.SecretAccess]`를 등록하고, 정책 생성·요청 생성·승인 오케스트레이션을 `approval-policy-service`의 일반 메서드 위에 **자체 서비스로 구현**한다(OQ-014). `access-control/ce/data-access/privilege-store.ts`가 이미 `type = SecretAccess`인 승인 요청을 임시 권한의 원천으로 읽는다.
- 시크릿 변경: 새 유형을 만들지 않고 기존 `ApprovalPolicyType.SecretChange = "secret-change"`를 쓴다(공식/terraform 경로와 이름 일치). `ee/` 밖에 리소스 구현이 없고 `approvalResources`에도 항목이 없으므로(`secret-access`와 동일) CE가 `TApprovalResource`를 직접 구현해 이 값으로 등록한다. 같은 enum 값을 쓰는 비활성(라이선스 게이트) 기존 서비스가 이 행을 읽지 않는지 구현 시 확인한다. 변경 요청 커밋은 기존 `secret_approval_requests_secrets_v2`(와 태그 테이블)를 재사용하며 CE 전용 `encryptedCommits`는 두지 않는다(OQ-022).

**정책 필드** (공식 이름으로 맞춤, 09 §7.6)
| 필드 | 설명 |
| --- | --- |
| `environments[]` | 정책 하나가 여러 환경을 가질 수 있다(`secret-change` 리소스의 `conditions`). 단일 `envSlug`는 없다 |
| `secretPath` | glob. `secret-change` 조건에 포함. `secret-access`는 정책 조건이 비어 있으므로 경로 매칭 규칙의 위치는 구현 시 확인(OQ-014 후속) |
| `steps[]` | 순차 승인 단계. 각 단계는 `approvers[{type: user\|group, id}]`와 `requiredApprovals`(1~100). 단일 단계는 길이 1 |
| `constraints.allowedSelfApprovals` | 자가 승인 허용 여부(이전 이름 `allowSelfApproval`) |
| `constraints.maxTimePeriod` | 임시 접근 최대 기간. `maxRequestTtl`과 구분됨 |
| `constraints.requestExpirationTime` | 요청 만료(정책 단위) |
| `constraints.requireJustification` | 사유(`justification`) 필수 여부 |
| `enforcementLevel` | `hard`(기본) / `soft` |
| `bypassers[{type: user\|group, id}]` | 최대 100. `soft` 정책에서 break-glass를 쓸 수 있는 주체 |
| `bypassForMachineIdentities` | 머신 아이덴티티 요청자는 변경 요청을 우회 |
- 정책 활성/비활성(`isActive`)은 없다. 정책을 끄려면 삭제한다(열린 요청은 소진, 6.6).
- 요청: 임시 접근은 `requestData.isTemporary`와 `temporaryRange`(문자열, 예: `"1h"`)로 표현한다(정수 `ttlMinutes` 없음). 요청자/그랜트 수령자는 사용자와 머신 아이덴티티 모두를 지원해야 한다(공용 모듈의 주체 유형 지원 여부는 구현 시 확인).
- 승인 기록(리뷰)은 공용 모듈의 단계별 `approvals`가 보유하며 CE 리뷰 테이블은 없다. 그랜트는 `approval_request_grants`가 보유한다.

#### 6.1.3 API 명세 (v1 & v4 미러링)
- 정책 CRUD, 요청 생성, 승인(approve)/거부(reject), 그랜트 철회는 공용 `/api/v1/approval-policies/<type>/...` 엔드포인트를 쓴다(`secret-access`, `secret-change`). 요청별 `review` 엔드포인트를 CE가 따로 만들지 않는다.
- 기존 `/api/v1|v4/ce/projects/:projectId/...` 경로는 **제품 어휘용 얇은 파사드**(요청·그랜트 읽기 모델, 병합)로만 남기며 "허용 여부" 규칙은 리소스 구현에 둔다(그렇지 않으면 제품 API와 공용 API가 서로 다른 답을 낸다).
  - `GET /api/v1|v4/ce/projects/:projectId/approval-requests` (필터: `status`, `requestType`), `GET .../access-grants`
  - `POST /api/v1|v4/ce/projects/:projectId/approval-requests/:requestId/merge` — 승인된 `secret-change` 요청을 트랜잭션 내에서 시크릿으로 원자적으로 반영하고 병합 기록을 남긴다. 병합은 요청자가 한다.
- 승인 완료 시 `secret-access`는 `postApprovalRoutine`이 임시 그랜트(추가 권한)를 만들고, `secret-change`는 요청이 `approved` 상태가 된다.

#### 6.1.4 시크릿 변경 API 인터셉트·권한·에러 코드
- `v3`/`v4` 시크릿 생성·수정·삭제 라우트에서 정책을 매칭한다(`environments[]`에 대상 환경 포함 + `secretPath` 가장 구체적인 경로 우선). `bypassForMachineIdentities: true`이고 요청자가 머신 아이덴티티면 우회한다. `enforcementLevel === "hard"`이면 직접 변경을 `403`으로 차단하고 변경 요청 생성 경로를 안내한다. `soft`이면 `bypassers`에 속한 주체만 사유와 함께 직접 변경(break-glass)할 수 있고, 그 외에는 변경 요청을 만든다.
- Approval API 권한: 정책 CRUD는 `ProjectPermissionSub.SecretApproval` `Create/Edit/Delete`, 요청 생성·조회는 프로젝트 멤버, 승인/거부는 정책 단계에 지정된 승인자(사용자 또는 그룹 소속), 병합은 요청자.
- 표준 에러 의미(공용 모듈의 실제 코드와의 일치는 구현 시 확인): 비승인자 승인/거부 `403`, 자가 승인 위반 `403`, 중복 승인 `409`, 미승인 상태 병합 `400`, 만료된 요청 승인/병합 `400`.
- `postApprovalRoutine`은 절대 던지지 않는다(승인이 이미 커밋된 뒤 실행되므로 던져도 취소 불가). 그랜트 생성 실패는 감사 로그에 기록하고 `approvalPolicyService.notifyApprovedActionFailed`로 요청자와 승인자에게 알린다.
- 요청을 취소/만료로 확정하는 경로는 같은 트랜잭션에서 `$emitClosures`를 호출하는 서비스 메서드(`cancelRequest`, `reapScope`, `reapSubject`, `expireOverdueRequests`)만 사용하며 `approval_requests`를 직접 UPDATE하지 않는다.

#### 6.1.5 감사 로그
- 기존 승인 계열 이벤트(`APPROVAL_POLICY_*`, `APPROVAL_REQUEST_*`, `APPROVAL_REQUEST_GRANT_*`, `SECRET_APPROVAL_*`)를 재사용한다. CE 전용 이벤트(`CE_APPROVAL_*`, `CE_ACCESS_GRANT_*`)는 새로 만들지 않는다.

### 6.2 (보류) terraform 호환 계층
`/api/v1/access-approvals/policies`, `/api/v1/secret-approvals` 호환은 OQ-021로 보류했으므로 만들지 않는다.

### 6.3 보완 검증 계획
5.4(승인), 5.5(E2E 5~6)를 따른다.

### 6.4 조직 단위 추가 권한 및 머신 아이덴티티
1. **머신 아이덴티티 승인·임시 그랜트 지원**: 접근 요청·변경 요청·임시 그랜트 수령에서 사용자와 머신 아이덴티티 모두를 지원한다(6.1.2의 확인 항목 참조).
2. **조직 단위 추가 권한 (Org Additional Privileges)**: `ce_org_additional_privileges`와 `GET/POST/PATCH/DELETE /api/v1|v4/ce/organizations/:orgId/additional-privileges`(3.1), v3/v4 조직 Access Control UI.

### 6.5 백그라운드 스케줄러 명세
Cron Manager가 파드 간 정확히 한 번 실행을 보장하므로 핸들러 내부에 분산 락을 두지 않는다. 크론 이름은 `CronJobName` 레지스트리 값만 쓰고 바꾸지 않으며, 판정은 `<= now()` 비교로 구현해 발화 지터에 둔감하게 한다. 틱은 빠르게 끝낸다.
- **`ce-access-temp-expiry-sweep`** (`CeAccessTempExpirySweep`, 매 5분 `*/5 * * * *`): 정합성 장치가 아니라 **하우스키핑**이다(정합성은 2-9의 읽기 시점 필터가 보장하므로 이 크론이 늦어도 권한은 만료된다). `temporaryAccessEndTime <= now()`인 프로젝트·조직 임시 커스텀 역할 할당, 프로젝트(`additional_privileges`)·조직(`ce_org_additional_privileges`) 임시 추가 권한 행을 정리하고 만료 감사 이벤트를 Recorder로 기록한다.
- **`ce-approval-request-expiry-sweep`** (`CeApprovalRequestExpirySweep`, 매 10분 `*/10 * * * *`): `expireOverdueRequests`를 호출하는 것으로 축소한다(요청을 직접 UPDATE하지 않음).

### 6.6 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **역할(`PATCH`/`DELETE`) · 그룹 멤버 변경 · 추가 권한(프로젝트/조직) · 임시 그랜트 철회 직후**:
  - 별도 무효화 호출 없이 2-9의 지문 기반 캐시로 **다음 API 요청부터 0초 지연**으로 변경된 권한이 적용된다.
  - 사용 중인 커스텀 역할 삭제 시 `400 BadRequestError`로 거부해 권한 공백을 방지한다(`roleService` 규칙).
- **승인 정책 저장·수정·삭제 직후**:
  - `enforcementLevel`을 `soft` → `hard`로 변경하면 저장 직후 다음 `v3`/`v4` 시크릿 쓰기 요청부터 즉시 `403` 차단이 적용된다.
  - 정책 삭제 시, 이미 열려 있는 요청은 승인/거절 처리를 마칠 수 있도록 유지하되(소진) 신규 시크릿 변경에는 더 이상 해당 정책을 매칭하지 않는다. 열린 요청을 `cancelRequest`로 일괄 취소하지 않는다.
  - 단계의 `requiredApprovals` 변경 시 기존 열린 요청을 자동 병합하지 않고 다음 승인 이벤트 시점의 임계치로 재평가한다(공용 모듈이 요청 생성 시점에 단계를 고정하는지는 구현 시 확인).

---

## 7. v3 변경 이력 ([09 문서](./09-upstream-reuse-redesign.md))

- **R1 감사 로그**: Recorder 단일 경로, 커밋 후 기록, 기존 이벤트 재사용, 권한 거부는 `permission.assert` (3.3, 2-3).
- **R3 스케줄러**: "분산 락 적용" 삭제, 크론 판정 `<= now()` (6.5).
- **R5 승인**: `ce_approval_*`, `ce_access_grants` 폐기, 공용 승인 모듈 사용(`secret-access` 재사용·등록, `secret-change` 유형에 CE 리소스 등록), 요청자 병합, 자체 승인 엔진과 자체 리뷰 엔드포인트 폐기 (6.1).
- **R7 접근 제어**: 캐시 무효화 호출 삭제(결과 계약으로 재작성), 임시 접근 만료 크론은 하우스키핑, 쓰기 경로 단일화, 그룹 이벤트 중복 방지 (2-8, 2-9, 6.5, 6.6).
- **v3.1 (09 §7.6, OQ-022)**: `bypassers`, `maxTimePeriod`, `requestExpirationTime`(정책 단위), `environments[]`(다중), `allowedSelfApprovals`(이름 변경), `requireJustification` 추가. `ttlMinutes`(→ `temporaryRange` 문자열), `ce_approval_reviews`, `isActive`(→ 삭제로 대체), `encryptedCommits`(→ `secret_approval_requests_secrets_v2`) 폐기.
- **범위 밖 명시**: terraform 호환 계층 보류(OQ-021).

---

## 8. 구현 변경 대상 (체크리스트)

경로는 `ee/` 밖에서 존재를 확인한 것이며 `(미확인)`은 존재 여부를 확인하지 못한 것이다. 이 목록의 구현은 시작되지 않았다.

**삭제**
- [x] `backend/src/services/access-control-ce/access-approval-ce-dal.ts`, `access-approval-ce-fns.ts`, `access-approval-ce-service.ts` (자체 승인 엔진, 공용 모듈 위 얇은 파사드·`secret-access` 오케스트레이션·`secret-change` 리소스로 대체. 파일 분할은 구현 시 결정) — **확인(2026-12-11): 파일 삭제 완료(커밋 d0bebc5c59), 승인은 공용 모듈 `secret-access`/`ce-secret-change`로 이동**
- [x] `ce_approval_policies`, `ce_approval_requests`, `ce_approval_reviews`, `ce_access_grants` 테이블 (새 마이그레이션 `..._ce-approvals-to-shared-module.ts`, `down` 포함, 이관 없이 삭제. `backend/src/db/migrations/20261210060000_ce-approval-workflows.ts`는 새 마이그레이션으로 되돌림. `upgrade-impact/changes/<name>.yaml` `database` 조각 추가) — **확인(2026-12-11): `20261211110000_drop-ce-approval-workflow-tables.ts`와 업그레이드 조각 `ce-approval-workflow-tables-removed.yaml` 존재**
- [ ] 권한 캐시 즉시 무효화 호출(`access-control-ce-service.ts` 등에서 발견되는 모든 호출), `access-control-ce` DAL의 코어 테이블 직접 쓰기(`access-control-ce-dal.ts`) 중 도메인 서비스로 대체되는 부분
- [x] `ce-access-temp-expiry-sweep`에서 `ce_access_grants` 처리와 `auditLogService` 호출, 두 크론 핸들러의 분산 락 코드 — **확인(2026-12-11): 핸들러는 `orgAdditionalPrivilegeCeService.runExpirySweep()`만 호출, 그랜트·락 코드 없음**

**수정**
- [ ] `backend/src/services/access-control-ce/access-control-ce-service.ts`, `access-control-ce-fns.ts`: 쓰기를 `roleService`/`membershipService`/`privilegeService` 경유로, 그룹 멤버 제거 이벤트 중복 방지, 감사 로그를 Recorder로 — **확인(2026-12-11): 그룹 멤버 쓰기는 도메인 `TGroupManagementService`가 EE 구현이라 CE에서 내용을 볼 수 없어 자체 DAL 쓰기를 유지(미확인). 감사는 Recorder 사용 확인**
- [x] `backend/src/server/routes/ce/access-control-ce-router.ts`: 레거시 `createAuditLog` → Recorder, 승인 경로를 얇은 파사드로 축소(`review` 엔드포인트 제거, `access-grants`는 공용 그랜트 읽기 모델) — **확인(2026-12-11): 라우터는 Recorder 사용, 승인·review 라우트 없음**
- [ ] `backend/src/services/approval-policy/approval-policy-enums.ts`: 변경 없음(기존 `SecretChange = "secret-change"` 재사용)
- [~] `backend/src/server/routes/index.ts`: `approvalResources`에 `SecretAccess`, `SecretChange` 등록, 소비자/서비스 배선 (SecretAccess 등록 완료, SecretChange 남음)
- [x] `backend/src/lib/cron/cron-job.ts`: `CeAccessTempExpirySweep`, `CeApprovalRequestExpirySweep` 핸들러 축소 — **확인(2026-12-11): 축소 완료(`CeApprovalRequestExpirySweep`는 존재하지 않음)**
- [ ] `backend/src/domains/platform/audit-log/ce/models/catalog/approvals.ts` 및 신규 CE 전용 이벤트 스냅샷(역할/그룹/조직 추가 권한 만료 등)
- [ ] 프론트엔드: `frontend/src/hooks/api/accessApprovalCe/index.ts`, `frontend/src/hooks/api/accessControlCe/index.ts`, `frontend/src/pages/secret-manager/SecretApprovalsPage/components/CeApprovalWorkflowsSection.tsx`, `frontend/src/pages/project/AccessControlPage/components/CeAccessControlsSection/CeAccessControlsSection.tsx`, `frontend/src/pages/organization/AccessManagementPage/components/OrgCeGroupsSection/OrgCeGroupsSection.tsx`
- [ ] v4: `frontend/src/pages/v4/data/access-approvals/{contract,live,demo}.ts`, `frontend/src/pages/v4/data/access/{contract,live,demo}.ts`, `frontend/src/pages/v4/access/project/ce-access-controls-section.tsx`, `frontend/src/pages/v4/access/org/ce-groups-section.tsx`, `frontend/src/pages/v4/secret-manager/SecretApprovalsPage/` (정책 폼의 `isActive` 토글 제거, `environments[]`·`bypassers`·`maxTimePeriod`·`requestExpirationTime`·`requireJustification`·`allowedSelfApprovals` 반영, 상태 배지 매핑), `ce-org-roles-section.tsx`(경로 미확인)
- [ ] i18n `ko`/`en` 키(`ce.accessControls.*`, `ce.approvals.*`, 위치 미확인): 정책 필드명 변경 반영

**신규**
- [x] `secret-access` 리소스 등록 및 정책/요청 생성 서비스, `secret-change` `TApprovalResource` (위치 `backend/src/services/approval-policy/` 하위 또는 CE 서비스 디렉터리, 미결) (구현: `services/approval-policy/secret-access/secret-access-ce-{resource,service}.ts`, 라우트 `/api/v1|v4/ce/secret-access/...`, 승인/거부/그랜트는 공용 `/api/v1/approval-policies/secret-access/...`; 정책의 환경·경로 바인딩은 `approval_policy_secret_environments`. 요청자는 사용자만 지원)
- [ ] 시크릿 쓰기 라우트의 변경 요청 인터셉트(환경 다중·경로 최구체 매칭, `bypassers`, 머신 아이덴티티 우회)

**테스트·E2E**
- [ ] `backend/src/services/access-control-ce/access-control-ce-fns.test.ts`, `access-control-ce-service.test.ts`, `access-approval-ce.test.ts`(개편), `backend/src/server/routes/ce/access-control-ce-router.test.ts` (5장 반영, 테스트 이름도 새 설계에 맞게 변경)
- [ ] `e2e/tests/ce-access-controls.spec.ts` 갱신(5.5), 승인 화면 스크린샷 재촬영(`e2e/screenshots/access-controls/`)

**미결 (구현 전 결정 필요)**
- [ ] `secret-change` enum 값을 공유하는 비활성 라이선스 게이트 서비스가 CE 등록 리소스의 행을 읽지 않는지 확인
- [ ] `secret-access` 정책의 경로(`secretPath`) 매칭 규칙 위치, 머신 아이덴티티 요청자 지원 여부, 공용 모듈 오류 코드와 6.1.4 표준 에러 의미의 일치
- [ ] 얇은 파사드가 유지할 엔드포인트의 최종 집합


## 부록. ee 전용 계약의 CE 자체 구현 (2026-12-11, 사용자 지시)

사용자 지시: "ee에 있어서 없는 구현은 알아서 잘 설계해서 명세로 만들고 구현한다." ee 내용은 열지 않고, 비-ee 소비자가 요구하는 계약(타입·테스트 대역)만 근거로 CE 구현을 새로 설계한다.

- **`TGroupManagementService`** (`createGroup`, `updateGroup`, `findOrgGroup`, `listOrgGroups`): 기존에는 `domains.ts`가 ee 모듈에서 받았다. CE 구현 `ce/services/group-management/service.ts`를 새로 만들고 `AccessControlModule.groupManagementService`로 노출, `domains.ts`는 이를 주입한다. (`accessControlEe` 모듈 자체는 다른 소비자를 위해 남겨 두며 내용은 보지 않았다.)
  - 저장소 규칙을 따른다: 서비스는 `data-access`를 임포트하지 않고, 신규 `TGroupStore`(`data-access/group-store.ts`, 테스트 대역 `testing/in-memory-group-store.ts`)를 `TAccessControlStores.groupStore`로 트랜잭션 러너에서 받는다.
  - 규칙: 같은 조직에서 이름 또는 슬러그가 겹치면 `RuleViolationError`(대역과 같은 문구), 그룹 생성은 그룹 행과 조직 멤버십을 한 트랜잭션으로 쓰고, 수정은 행을 `FOR UPDATE`로 잠근 뒤 이름·슬러그 변경과 역할 교체를 한 트랜잭션에서 처리한다. 다른 조직 소유 그룹은 수정 불가(404). 조회는 조직 멤버십 기준이라 루트 조직 그룹이 하위 조직에 연결된 경우도 찾는다.
  - 테스트: Postgres 통합 테스트 5건(`service.integration-test.ts`).
  - 미확인: 하위 조직으로 그룹을 연결하는 쓰기 경로는 이 서비스에 없다(ee 쪽 기능으로 추정, 필요가 확인되면 같은 방식으로 설계).
