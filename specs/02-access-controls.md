# 02. Access Controls 명세서 (CE Clean-Room)

- **상태**: Draft v1.4 (조직 커스텀 역할 할당 CE API/UI, 전체 프론트엔드 변이 에러 알림 보완 반영)
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright)
- **관련 문서**: [README.md](./README.md), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md)

---

## 1. 목적 및 배경

조직 및 프로젝트 단위에서 세밀한 역할 기반 접근 제어(RBAC), 그룹 관리, 영구/임시 추가 권한(Additional Privileges), 그리고 권한 평가(Evaluation) 기능을 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

### 현재 커뮤니티 영역의 기존 기반
- `backend/src/domains/platform/access-control/ce/module.ts`:
  - `roleService` (`roles` 테이블 기반 커스텀 역할 CRUD 및 `{{identity.*}}` 템플릿 검증)
  - `privilegeService` (`additional_privileges` 테이블 기반 사용자/머신 아이덴티티 추가 권한 CRUD 및 임시 접근 기간 검증)
  - `membershipService` (`memberships`, `membership_roles` 관리)
  - `groupService`, `actorGrantsService` (그룹 확장 포함 권한 조회 및 캐싱)
- DB 테이블: `roles`, `groups`, `user_group_membership`, `identity_group_membership`, `additional_privileges`, `memberships`, `membership_roles` (이미 스키마 존재)

### 이번 명세의 구현 대상
1. **커스텀 역할 (Custom Roles) CE API & 서비스** — 프로젝트/조직 단위 커스텀 역할 생성·목록·상세·수정·삭제
2. **그룹 관리 (Groups & Group Members) CE API & 서비스** — 조직 그룹 CRUD, 사용자/머신 아이덴티티 멤버 추가·제거·조회
3. **추가 권한 (Additional Privileges) CE API & 서비스** — 프로젝트 내 사용자/머신 아이덴티티의 영구·임시 추가 권한 CRUD
4. **권한 평가 (Permission Evaluation) CE API** — 특정 `(action, subject, fields)`에 대한 허용 여부 즉시 평가
5. **프론트엔드 UI (v3 / v4)** — 프로젝트 Access Control 화면에 CE Custom Roles, Additional Privileges, Permission Evaluator 연동 및 조직 Access Control 화면에 CE Groups 관리 연동
6. **TDD 단위/서비스/라우터 테스트 + Podman Compose & Playwright 브라우저 E2E 테스트 + 스크린샷**

---

## 2. 도메인 규칙 및 불변식 (Invariants)

1. **기본 역할 슬러그 보호**:
   - 커스텀 역할의 `slug`는 내장 역할 슬러그(`admin`, `member`, `viewer`, `no-access`, `custom`)와 충돌할 수 없다. 충돌 시 `BadRequestError` (400).
   - `slug`는 소문자 영숫자와 하이픈(`^[a-z0-9-]+$`, 1-64자)만 허용한다.
2. **규칙 구조 및 템플릿 안전성 검증 (Permission Rules)**:
   - 커스텀 역할 및 추가 권한의 `permissions` 배열은 최소 1개, 최대 200개 규칙을 가진다.
   - 각 규칙은 `{ action: string | string[], subject: string | string[], conditions?: Record<string, unknown>, inverted?: boolean }` 형태여야 하며 빈 `action`/`subject`는 `BadRequestError` (400).
   - `inverted: true`는 거부(`cannot`) 규칙으로 동작하며, `RuleSet.merge` 우선순위 규칙에 따라 허용보다 우선한다.
   - 규칙 내 Handlebars 템플릿은 `{{identity.*}}` (escaped, `stripPrefix`/`trimSuffix` 헬퍼)만 허용하며, 임의 표현식이나 unescaped(`{{{...}}}`) 템플릿은 `BadRequestError` (400)로 거부한다.
3. **권한 경계(Privilege Escalation 방지)**:
   - 요청자는 자신이 보유한 권한을 초과하는 커스텀 역할이나 추가 권한을 생성·수정할 수 없다.
   - 프로젝트 스코프: `ProjectPermissionActions.Create/Edit/Delete/Read` on `ProjectPermissionSub.Role` (역할), `ProjectPermissionSub.Member` / `ProjectPermissionSub.Identity` (추가 권한).
   - 조직 스코프: `OrgPermissionActions.Create/Edit/Delete/Read` on `OrgPermissionSubjects.Role` (역할), `OrgPermissionSubjects.Groups` (그룹).
   - 요청자 자신의 권한을 초과하는 규칙 부여 시도 시 `ForbiddenRequestError` (403).
4. **사용 중인 역할 삭제 방지**:
   - 하나 이상의 멤버십에 할당된 커스텀 역할은 삭제할 수 없다(`BadRequestError`, 400).
5. **그룹 불변식**:
   - 그룹 `slug` 및 `name`은 조직 내 유일해야 하며(`slug`: `^[a-z0-9-]+$`, 1-64자), 중복 시 `BadRequestError` (400).
   - 그룹에 존재하지 않거나 다른 조직에 속한 사용자/아이덴티티를 추가할 수 없다(`NotFoundError`, 404).
   - 이미 그룹에 속한 멤버를 중복 추가할 경우 멱등하게 처리하거나 `BadRequestError` (400) — 본 명세에서는 `BadRequestError` (400) 반환으로 명확히 알린다.
6. **임시 추가 권한 (Temporary Access) 검증**:
   - `isTemporary: true`인 경우 `temporaryAccessStartTime` (ISO 날짜)과 `temporaryRange` (예: `"1h"`, `"7d"`, `"30m"`)가 필수이며, 만료 시각이 시작 시각보다 이후여야 한다.
   - `isTemporary: false`인 경우 `temporaryAccessStartTime`과 `temporaryRange`는 `null`로 정규화한다.
   - 추가 권한 `name`은 `(projectId, actorType, actorId)` 범위에서 유일해야 한다.
   - 추가 권한 부여 대상 `actorId`는 해당 조직에 속한 유효한 사용자 또는 머신 아이덴티티여야 하며, 미존재 시 `NotFoundError` (404)를 반환한다.
   - 추가 권한 목록 조회 시 `actorType`을 생략하면 요청자가 `Member:Read` / `Identity:Read` 중 보유한 대상 타입만 반환하며, 둘 다 없으면 `ForbiddenRequestError` (403)를 반환한다. `actorId`만 지정된 경우에도 사용자·아이덴티티 양쪽에서 해당 ID로 필터링한다.
7. **테넌트 격리**:
   - 다른 조직·프로젝트의 리소스 ID로 조회/수정/삭제 시 `NotFoundError` (404)를 반환한다.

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

#### 권한 평가 (Permission Evaluation)
| Method | Path | 설명 |
| --- | --- | --- |
| `POST` | `/api/v1/ce/access-control/projects/:projectId/evaluate` | 현재 액터의 `(action, subject, fields)` 권한 허용 여부 평가 |

### 3.2. 머신 아이덴티티 / SDK 공개 CE API (`/api/v4/ce/access-control/...`)
- 인증: `AuthMode.JWT`, `AuthMode.IDENTITY_ACCESS_TOKEN`, `AuthMode.OAUTH`
- 위 3.1의 모든 엔드포인트를 동일한 스키마로 `/api/v4/ce/access-control/...` 경로에서도 제공한다.

### 3.3. 감사 로그 (Audit Log)
- 프로젝트 역할 생성/수정/삭제: 프로젝트 스코프 감사 로그 기록 (대상 역할의 `id`, `name`, `slug` 포함)
- 조직 역할 생성/수정/삭제: 조직 스코프 감사 로그 기록 (대상 역할의 `id`, `name`, `slug` 포함)
- 그룹 생성/수정/삭제 및 멤버 변경: 조직 스코프 감사 로그(`CREATE_GROUP`/`UPDATE_GROUP`/`DELETE_GROUP`, `groupId`, `name`, `slug` 포함) 기록
- 추가 권한 생성/수정/삭제: 프로젝트 스코프 감사 로그 기록 (대상 권한의 `id`, `name` 포함)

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

### 4.2. v4 (`frontend/src/pages/v4/`)
- `frontend/src/pages/v4/data/access/` (`contract.ts`, `live.ts`, `demo.ts`)에 CE Access Control 훅(역할 할당 `useCeProjectRoleAssignments`, `useAssignCeProjectRole`, `useUnassignCeProjectRole` 포함)을 모두 등록한다.
- v4 컴포넌트(`ce-access-controls-section.tsx`, `ce-groups-section.tsx`, `ce-org-roles-section.tsx`)는 오직 `useV4Adapter("access")`만 통해 데이터를 읽고 쓰며, v3와 동일한 탭 배치(`Groups` 탭 / `Roles` 탭 분리)와 기능 패리티(역할 할당·해제, 에러 알림, 권한 게이팅)를 제공한다.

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
1. 프로젝트 커스텀 역할 CRUD: 권한 체크(`Role:Read/Create/Edit/Delete`), 내장 슬러그 거부, 사용 중인 역할 삭제 거부
2. 그룹 CRUD 및 멤버 추가/제거: 조직 권한 체크(`Groups:Read/Create/Edit/Delete`), 중복 슬러그 거부, 타 조직 멤버 추가 거부
3. 추가 권한 CRUD: 권한 체크, 임시 권한 만료 시각 계산 및 저장
4. 권한 평가(`evaluateProjectPermission`): 허용/거부 결과 반환 검증

### 5.3. 라우터 테스트 (`access-control-ce-router.test.ts`)
- v1/v4 CE 라우터 엔드포인트 등록, Zod 입력 검증, 감사 로그 호출 검증

### 5.4. 브라우저 E2E 테스트 (Playwright + Podman Compose)
파일: `e2e/tests/ce-access-controls.spec.ts`
스크린샷 디렉터리: `e2e/screenshots/access-controls/`
1. 조직 Access Control 화면에서 CE Group 생성 및 멤버 추가 확인 (스크린샷)
2. 프로젝트 Access Control 화면에서 CE Custom Role 생성(예: `secret-reader-dev`, `dev` 환경 `secrets` 읽기 허용 + `prod` 거부) 확인 (스크린샷)
3. Permission Evaluator로 `secrets:read` 평가 결과(`Allowed` / `Denied`) 확인 (스크린샷)
4. 프로젝트 추가 권한(임시 1시간) 생성·노출·삭제 및 v4 공개 API 검증 (스크린샷)


---

## 6. 프론트엔드 및 README.md 정밀 감사 Full-Feature 보완 명세 (v2.0)

> 2026-12-09 `README.md` 및 v3/v4 프론트엔드 전수 감사 결과를 반영한 Full-Feature 확장 명세입니다.

### 6.1 Access Requests & Approval Workflows CE 클린룸 설계 (`README.md:114`)

#### 6.1.1 목적 및 기능 범위
- **Access Requests (시크릿 접근 승인)**: 특정 환경·경로의 시크릿에 대한 임시 접근 권한을 요청하고, 지정된 승인자(사용자/CE 그룹)의 승인을 거쳐 TTL 기반 임시 권한(`ce_access_grants`)을 자동 부여·만료/철회한다.
- **Approval Workflows (시크릿 변경 승인)**: 보호된 환경·경로(예: `prod` `/`)의 시크릿 생성·수정·삭제를 즉시 반영하지 않고 변경 요청(PR 스타일)으로 큐잉하며, `approvalsRequired` 수만큼 승인(자가 승인 금지 옵션 지원)을 받은 뒤 원자적으로 병합(Merge)한다.

#### 6.1.2 데이터 모델 (신규 마이그레이션: `ce_approval_workflows`)
- **`ce_approval_policies`**:
  - `id` (uuid PK), `projectId` (uuid FK), `name` (text), `policyType` (`'secret_access' | 'secret_change'`), `envSlug` (text), `secretPath` (text, glob 지원), `approverUserIds` (jsonb `string[]`), `approverGroupIds` (jsonb `string[]`), `approvalsRequired` (int, >= 1), `allowSelfApproval` (boolean, 기본 `false`), `enforcementLevel` (`'hard' | 'soft'`), `bypassForMachineIdentities` (boolean), `isActive` (boolean), `timestamps`
- **`ce_approval_requests`**:
  - `id` (uuid PK), `projectId` (uuid FK), `policyId` (uuid FK), `requestType` (`'secret_access' | 'secret_change'`), `requesterUserId` (uuid), `status` (`'open' | 'approved' | 'rejected' | 'merged' | 'expired'`), `justification` (text), `isTemporary` (boolean), `ttlMinutes` (int nullable), `expiresAt` (timestamptz nullable), `encryptedCommits` (bytea nullable, 변경 요청 시 시크릿 키·작업·암호화 값·코멘트), `mergedAt` (timestamptz nullable), `mergedByUserId` (uuid nullable), `timestamps`
- **`ce_approval_reviews`**:
  - `id` (uuid PK), `requestId` (uuid FK), `reviewerUserId` (uuid), `decision` (`'approved' | 'rejected'`), `comment` (text nullable), `createdAt` (timestamptz), UNIQUE `(requestId, reviewerUserId)`
- **`ce_access_grants`**:
  - `id` (uuid PK), `projectId` (uuid FK), `requestId` (uuid FK), `granteeUserId` (uuid), `envSlug` (text), `secretPath` (text), `actions` (jsonb `string[]`), `expiresAt` (timestamptz), `revokedAt` (timestamptz nullable), `createdAt` (timestamptz)

#### 6.1.3 API 명세 (v1 & v4 미러링)
- `GET/POST /api/v1|v4/ce/projects/:projectId/approval-policies`, `PATCH/DELETE .../approval-policies/:policyId`
- `GET/POST /api/v1|v4/ce/projects/:projectId/approval-requests` (필터: `status`, `requestType`)
- `POST /api/v1|v4/ce/projects/:projectId/approval-requests/:requestId/review` (`{ decision: "approved"|"rejected", comment?: string }`) — 승인자 자격 및 `allowSelfApproval` 검증, `approvalsRequired` 달성 시 `secret_access`는 즉시 `ce_access_grants` 생성, `secret_change`는 `approved` 상태로 전환.
- `POST /api/v1|v4/ce/projects/:projectId/approval-requests/:requestId/merge` — `approved` 상태의 `secret_change` 요청을 트랜잭션 내에서 실제 시크릿으로 원자적 반영하고 `merged` 처리.
- `GET /api/v1|v4/ce/projects/:projectId/access-grants`, `DELETE .../access-grants/:grantId` (즉시 철회).

#### 6.1.4 프론트엔드 v3/v4 UI 및 어댑터
- **v3**: `SecretApprovalsPage`의 `AccessApprovalRequest`, `ApprovalPolicyList`, `SecretApprovalRequest`에서 CE 모드일 때 `subscription.secretApproval` 게이트를 우회하고 `CeApprovalPoliciesSection`, `CeAccessRequestsSection`, `CeChangeRequestsSection`을 마운트한다.
- **v4**: `v4/data/access-approvals/{contract,live,demo}.ts` 및 `v4/secret-manager/SecretApprovalsPage/`에 동일한 CE 정책/접근 요청/변경 요청 리뷰·병합 UI를 Cipher 컴포넌트로 통합한다.

### 6.2 커스텀 역할 임시 할당·다중 규칙 편집 및 네이티브 안내 일원화
1. **프로젝트·조직 커스텀 역할 임시 할당 UI**:
   - v3(`CeAccessControlsSection.tsx`, `OrgCeGroupsSection.tsx`) 및 v4(`ce-access-controls-section.tsx`, `ce-groups-section.tsx`)의 역할 할당 폼에 `Permanent` / `Temporary` 토글과 `temporaryRange` (`1h`, `8h`, `24h`, `7d`, 직접 입력) 및 만료 예정 시각 배지를 추가한다.
2. **다중 권한 규칙 빌더 및 `PATCH` 편집 모달**:
   - 커스텀 역할 및 추가 권한 생성/수정 폼에서 복수 규칙(`+ Add Rule` / 행 삭제)을 구성할 수 있게 한다. 각 규칙은 `subject` 선택(`secrets`, `folders`, `roles`, `members`, `settings`, `audit-logs` 등), `action` 다중 체크박스(`read`, `create`, `edit`, `delete`, `describeSecret`, `readValue`), `conditions`(`environment`, `secretPath`, `secretName`)를 지원한다.
   - v4 `ce-access-controls-section.tsx`의 추가 권한 고정값(`secrets: readValue/describeSecret`)을 제거하고 v3와 동일한 동적 규칙 빌더로 통일하며, 기존 이름 변경(Rename)만 지원하던 `PATCH`를 **규칙·조건·임시 기간 전체 수정 모달**로 확장한다.
3. **네이티브 탭 페이월 일원화**:
   - `ProjectRoleList.tsx`, `GroupsSection.tsx`, `OrgMembersTable.tsx`에서 구독 미보유 시 업그레이드 모달 대신 CE 커스텀 역할/그룹 섹션으로 스크롤·포커스되는 안내 배너를 제공한다.

### 6.3 보완 검증 계획
- **단위 테스트**: `access-control-ce-approvals.test.ts` (자가 승인 차단 403, 다중 승인자 임계치, 임시 Grant 만료·철회, 변경 요청 Merge 원자성).
- **Playwright E2E (`e2e/tests/ce-access-controls.spec.ts` 확장)**:
  1. 다중 규칙 커스텀 역할 생성 → 임시 1시간 할당 → 규칙 `PATCH` 수정 확인 + 스크린샷(`05-temp-role-and-multi-rule-edit.png`).
  2. Approval Policy 생성(`approvalsRequired: 1`, `secret_access` & `secret_change`) → 요청 생성 → 리뷰 승인 → Grant 활성화 및 Change Merge 반영 확인 + 스크린샷(`06-ce-approval-workflows.png`).


### 6.4 교차 감사 추가 백엔드 계약·머신 아이덴티티·Org 추가 권한·i18n (v2.1)
1. **머신 아이덴티티 승인·임시 그랜트 지원 (`README.md:114`)**:
   - `ce_approval_requests`는 `requesterType` (`'user' | 'identity'`) + `requesterId` (uuid)로, `ce_access_grants`는 `granteeType` (`'user' | 'identity'`) + `granteeId` (uuid)로 일반화하여 사용자와 머신 아이덴티티 모두 접근 요청·변경 요청·임시 그랜트 수령을 지원한다.
2. **조직 단위 추가 권한 (Org Additional Privileges)**:
   - 신규 테이블 `ce_org_additional_privileges` (`id`, `orgId`, `actorType`, `actorId`, `slug`, `permissions` jsonb, `isTemporary`, `temporaryRange`, `temporaryAccessEndTime`, `timestamps`) 및 API `GET/POST/PATCH/DELETE /api/v1|v4/ce/organizations/:orgId/additional-privileges`, v3/v4 조직 Access Control UI를 추가한다.
3. **시크릿 변경 API 인터셉트·우선순위·권한·에러 코드·감사 로그**:
   - `v3`/`v4` 시크릿 생성·수정·삭제 라우트에서 활성 `secret_change` 정책(`envSlug` 일치 + `secretPath` 가장 구체적인 경로 우선)을 매칭한다. `bypassForMachineIdentities: true`이고 요청자가 머신 아이덴티티면 우회하며, `enforcementLevel === "hard"`이면 직접 변경을 `403`으로 차단하고 변경 요청 생성 경로를 안내한다(`"soft"`이면 경고 헤더와 함께 허용 또는 요청 생성 선택).
   - Approval API 권한: 정책 CRUD는 `ProjectPermissionSub.SecretApproval` `Create/Edit/Delete`, 요청 생성·조회는 프로젝트 멤버, 리뷰는 정책 지정 승인자(`approverUserIds` / `approverGroupIds` 소속), Merge는 요청자 또는 승인자.
   - 표준 에러 코드: 비승인자 리뷰 `403`, 자가 승인 위반 `403`, 중복 리뷰 `409`, 미승인 상태 Merge `400`, 만료된 요청 리뷰/Merge `400`.
   - DB 제약·스케줄러·감사 로그: 인덱스 `(projectId, status)`, `(granteeType, granteeId, expiresAt)`, `projectId` `ON DELETE CASCADE`, `encryptedCommits`는 조직 KMS 키(`orgId`) 암호화, 만료된 `ce_access_grants` 및 `ce_approval_requests` 정리 Cron(`ce-approval-expiry-sweep`), 감사 로그 `CE_APPROVAL_POLICY_*` / `CE_APPROVAL_REQUEST_*` / `CE_ACCESS_GRANT_*` 기록.
4. **전체 `ko` i18n 키 계약 (`ce.accessControls.*`, `ce.approvals.*`)**:
   - 프로젝트/조직 커스텀 역할 임시 할당, 다중 규칙 빌더, Org 추가 권한, Approval 정책/요청/리뷰/Merge UI의 모든 라벨·버튼·상태 배지·오류 메시지를 `en`/`ko` 동시 제공하고 `ko` 로케일 E2E에서 검증한다.


### 6.5 백그라운드 스케줄러 명세
- **`ce-access-temp-expiry-sweep`** (Cron: 매 5분 `*/5 * * * *`, 분산 락 적용):
  - `temporaryAccessEndTime <= now()`인 프로젝트·조직 임시 커스텀 역할 할당, 프로젝트·조직 임시 추가 권한(`ce_project_additional_privileges`, `ce_org_additional_privileges`), `expiresAt <= now()`인 `ce_access_grants`를 자동 만료/정리하고 `auditLogService`에 만료 이벤트를 기록한다.
- **`ce-approval-request-expiry-sweep`** (Cron: 매 10분 `*/10 * * * *`, 분산 락 적용):
  - `status = 'open'`이면서 `expiresAt <= now()`인 미처리 `ce_approval_requests`를 `expired`로 자동 전이한다.


### 6.6 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **역할(`PATCH`/`DELETE`) · 그룹 멤버 변경 · 추가 권한(프로젝트/조직) · 임시 Grant 철회 직후**:
  - 대상 사용자/머신 아이덴티티의 권한 캐시를 **즉시 무효화**하여, 재로그인이나 토큰 재발급 없이 **다음 API 요청부터 0초 지연으로** 변경된 권한이 적용된다.
  - 사용 중인 커스텀 역할 삭제 시 `400 BadRequestError`로 거부해 권한 공백을 방지한다.
- **승인 정책(`ce_approval_policies`) 저장·수정·비활성화·삭제 직후**:
  - `enforcementLevel`을 `soft` → `hard`로 변경하면 저장 직후 다음 `v3`/`v4` 시크릿 쓰기 요청부터 즉시 `403` 차단이 적용된다.
  - 정책 비활성화(`isActive: false`) 또는 삭제 시, 이미 열려 있는(`open`) `ce_approval_requests`는 승인/거절 처리를 마칠 수 있도록 유지하되 신규 시크릿 변경에는 더 이상 해당 정책을 매칭하지 않는다.
  - `approvalsRequired` 변경 시 기존 `open` 요청을 자동 병합하지 않고 다음 리뷰 이벤트 시점의 임계치로 재평가한다.
