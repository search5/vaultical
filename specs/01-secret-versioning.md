# 01. Secret Versioning 명세서 (CE Clean-Room)

- **상태**: v3.0 (업스트림 공용 모듈 재사용 재설계 반영, 2026-12-11). **재설계의 구현은 시작되지 않았습니다.** 아래 본문의 요구사항은 재설계 후 목표 상태이며, 이전 문서에 있던 "완료" 표기는 재설계 이전 구현(자체 `ce_pitr_*` 테이블, 인라인 처리 등)을 가리킵니다.
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright)
- **관련 문서**: [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) (R1 감사, R2 아웃박스, R3 스케줄러, R9 PITR), [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (`OQ-001`, `OQ-004`, `OQ-006`, `OQ-008`)
- **클린룸 원칙**: `ee/` 하위 코드와 문서는 열람하지 않고, 매뉴얼의 공개 동작 설명과 `ee/` 밖 소스만 근거로 삼는다.

---

## 1. 목적 및 배경

시크릿의 변경 이력을 안전하게 조회·비교·복원·마스킹(redact)하고, 프로젝트별로 버전 보관 정책을 사용자가 직접 설정할 수 있는 **Secret Versioning**과, 폴더/환경 단위로 과거 시점으로 되돌리는 **Point-in-Time Recovery(PITR)** 를 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다. PITR은 업스트림 커뮤니티 영역의 폴더 커밋 서비스(`folderCommitService`)를 **재사용**하며 자체 커밋 저장소를 만들지 않는다.

### 현재 커뮤니티 영역의 기존 기반
- DB 테이블: `secret_versions_v2`, `secret_version_v2_tag_junction` (`backend/src/services/secret-v2-bridge/secret-version-dal.ts`), 폴더 커밋 `folder_commits`, `folder_commit_changes`
- 기존 서비스 메서드:
  - `getSecretVersions` (권한: `Commits:Read`, 값 마스킹 판단: `Secrets:ReadValue`)
  - `getSecretVersionsByIds`
  - `redactSecretVersionValue` (`backend/src/services/secret-v2-bridge/secret-v2-bridge-service.ts`)
  - `assertRestoredValueWithinSizeLimit` (`backend/src/services/secret-v2-bridge/secret-size-limit-fns.ts`)
- 폴더 커밋: 커뮤니티 쓰기 경로(`secret-v2-bridge-fns`, `secret-folder-service`)가 시크릿/폴더가 바뀔 때마다 `folderCommitService.createCommit`으로 커밋을 이미 기록한다. 서비스는 조회(`getCommitsForFolder`, `getCommitById`, `getCommitChanges`, `getCommitAuthorsForFolder`, `getCommitsCount`), 비교(`compareFolderStates`, `deepCompareFolder`), 복원(`revertCommitChanges`, `applyFolderStateDifferences`, `deepRollbackFolder`)을 제공하며 `pitRecovery` 플랜 검사가 없다(`backend/src/services/folder-commit/`).

### 이번 명세의 구현 대상
1. **서버 측 원자적 버전 복원 (Rollback / Restore)** CE API (대시보드 + 머신 아이덴티티/SDK 공개 API)
2. **두 버전 간 변경 내역 비교 (Diff)** CE API 및 순수 도메인 비교 로직
3. **버전 목록·값 조회 및 영구 마스킹 (Redact)** CE API (머신 아이덴티티/SDK 공개 API 포함)
4. **사용자 설정 가능한 버전 보관 정책 (Retention Policy)** — 프로젝트별 `maxVersions` / `retentionDays` 설정 및 자동/수동 정리(pruning)
5. **PITR** — 폴더 커밋 서비스 위의 얇은 CE 라우터 계층(조회, 비교, 복원)
6. **프론트엔드 UI(v3 / v4)** — 버전 히스토리, 원자적 복원, 버전 Diff 비교, 보관 정책 설정, PITR 타임라인
7. **TDD 단위 테스트 + Podman Compose 기반 Playwright 브라우저 E2E 테스트**

### 호환 범위
PITR/커밋과 시크릿 버전 CE API는 공식 SDK와 terraform provider에 계약이 없으므로 **공식 클라이언트 호환 대상이 아니다**(09 §7.5).

---

## 2. 도메인 규칙 및 불변식 (Invariants)

1. **히스토리 불변성 (Append-Only)**:
   - 특정 버전으로 복원(rollback)하더라도 과거 버전 행은 삭제하거나 수정하지 않는다.
   - 복원 결과는 항상 현재 시크릿 상태를 갱신하고 `version = currentVersion + 1`인 **새 버전 행**을 생성한다.
2. **개인 시크릿 격리**:
   - `secret.type === SecretType.Personal`인 시크릿은 소유자(`secret.userId === actor.principal.id`)만 버전 조회·비교·복원·마스킹을 수행할 수 있다. 타인 접근은 403.
   - 개인 오버라이드는 PITR 커밋과 폴더 롤백에서 제외하며, 롤백이 삭제하는 폴더 안의 개인 오버라이드만 함께 삭제한다.
3. **테넌트/리소스 존재 은닉**:
   - 존재하지 않거나 다른 프로젝트에 속한 `secretId`는 `NotFoundError` (404) 반환.
4. **권한 검증** (거부는 항상 `permission.assert(...)`로 던져 permission-denied 감사 이벤트가 자동 기록되게 한다. `ForbiddenRequestError` 직접 throw 금지):
   - 버전 목록 조회 / Diff 조회: `ProjectPermissionCommitsActions.Read` on `ProjectPermissionSub.Commits`
   - 버전 값 열람 / Diff 내 원문 노출: `ProjectPermissionSecretActions.ReadValue` on 대상 시크릿(대상 버전 및 현재 시크릿 모두 허용). 권한이 없으면 값은 숨김 처리(`secretValueHidden: true`, Diff에서는 `valueChanged: boolean`만 제공하고 원문 값은 `null`).
   - 버전 복원 (Rollback): `ProjectPermissionCommitsActions.Read` + `ProjectPermissionSecretActions.Edit`
   - 버전 보관 정책 조회/수정: 프로젝트 설정 권한(`ProjectPermissionActions.Read` / `ProjectPermissionActions.Edit` on `ProjectPermissionSub.Settings`)
   - PITR 조회: `Commits:Read` (값 미리보기는 `Secrets:ReadValue` 추가). PITR 롤백: 대상 `envSlug`/`secretPath`에 대한 `Secrets:Create`, `Secrets:Edit`, `Secrets:Delete`
5. **시크릿 크기 제한 준수**:
   - 복원 대상 버전의 값이 현재 허용 크기 제한을 초과하면 `assertRestoredValueWithinSizeLimit`에 따라 `BadRequestError` (400).
6. **마스킹(Redact)된 버전 처리**:
   - Redact는 과거 버전의 유출된 민감 값을 DB에서 영구 삭제(`isRedacted: true`)하는 기능이다.
   - 이미 값이 삭제된 버전을 실수로 복원해 현재 정상 시크릿을 빈 값(`""`)으로 덮어쓰는 사고를 방지하기 위해:
     - 기본(`allowRedacted: false`): `BadRequestError` (400) 반환.
     - `allowRedacted: true` 명시 시: 빈 문자열(`""`)과 해당 버전의 코멘트·태그로 복원 허용.
   - Diff 비교 시 Redact된 쪽의 원문 값은 `null`로 반환하고 `isRedacted: true`를 함께 전달한다.
7. **동일 버전 복원 방지**:
   - 복원 대상 버전이 이미 현재 최신 버전(`targetVersion === currentSecret.version`)이면 `BadRequestError` (400).
8. **버전 보관 정책 (Retention Policy) 및 자동 정리**:
   - 프로젝트별로 사용자가 다음 두 값을 설정할 수 있다(둘 다 `null`이면 무제한 보관):
     - `maxVersions`: 시크릿당 유지할 최대 버전 개수 (`null` 또는 정수 `1 - 1000`)
     - `retentionDays`: 버전을 유지할 최대 일수 (`null` 또는 정수 `1 - 3650`)
   - **최신 버전 보호 불변식**: 보관 정책에 따라 오래된 버전을 정리(prune)할 때, **현재 최신 버전(가장 높은 `version` 번호)은 `retentionDays`를 초과하더라도 절대 삭제하지 않는다.**
   - `maxVersions`와 `retentionDays`가 모두 설정된 경우, 두 조건 중 하나라도 초과하는 오래된 버전(최신 버전 제외)을 정리 대상으로 선정한다.
   - **자동 실행 시점**:
     1. **시크릿 수정·롤백 직후 즉시 정리**: `updateSecret`, `updateManySecrets`, `rollbackSecretVersion`으로 새 버전이 생성된 직후 해당 시크릿에 프로젝트의 보관 정책을 자동 적용한다.
     2. **보관 정책 저장 시 소급 정리**: 7.6의 이벤트 소비자가 해당 프로젝트 내 기존 시크릿들의 초과 버전을 정리한다(요청 안에서 인라인으로 처리하지 않는다).
     3. **주기적 스케줄러(Cron)**: 7.5의 `CeSecretVersionRetentionCleanup`이 보관 정책이 설정된 프로젝트를 순회해 `retentionDays` 경과 및 `maxVersions` 초과 버전을 정리한다.
9. **PITR 커밋 저장소는 업스트림 것을 쓴다**:
   - CE는 커밋을 따로 기록하지 않는다. 기록은 커뮤니티 쓰기 경로의 `folderCommitService.createCommit`이 담당하며, CE 쓰기 경로에서 같은 변경을 다시 기록하면 안 된다(이중 기록 금지).
   - 벌크 변경(`createMany`/`updateMany`/`deleteMany`)은 업스트림 커밋 규칙에 따라 단일 커밋으로 기록된다.
   - 롤백 자체도 업스트림 복원 함수가 새 커밋으로 기록한다.

---

## 3. API 명세 (별도 CE 경로)

모든 신규 엔드포인트는 기존 `ee/` 경로와 충돌하지 않도록 CE 전용 prefix 아래에 등록한다.

### 3.1. 대시보드 및 관리용 CE API (`/api/v1/ce/...`)
- 인증: `AuthMode.JWT`, `AuthMode.OAUTH`

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v1/ce/secret-versions/:secretId` | 시크릿 버전 목록 조회 (offset, limit) |
| `GET` | `/api/v1/ce/secret-versions/:secretId/value/:version` | 특정 버전의 복호화된 값 단건 조회 |
| `GET` | `/api/v1/ce/secret-versions/:secretId/diff` | 두 버전 간 비교 (`?fromVersion=1&toVersion=2`) |
| `POST` | `/api/v1/ce/secret-versions/:secretId/rollback` | 특정 버전으로 원자적 복원 (`{ version, allowRedacted? }`) |
| `DELETE` | `/api/v1/ce/secret-versions/:versionId/redact-value` | 특정 버전 값 영구 마스킹 |
| `GET` | `/api/v1/ce/projects/:projectId/secret-version-retention` | 프로젝트 시크릿 버전 보관 정책 조회 |
| `PUT` | `/api/v1/ce/projects/:projectId/secret-version-retention` | 프로젝트 시크릿 버전 보관 정책 수정 (`{ maxVersions, retentionDays }`) |

### 3.2. 머신 아이덴티티 / SDK 공개 CE API (`/api/v4/ce/...`)
- 인증: `AuthMode.JWT`, `AuthMode.IDENTITY_ACCESS_TOKEN`, `AuthMode.OAUTH`

| Method | Path | 설명 |
| --- | --- | --- |
| `GET` | `/api/v4/ce/secrets/:secretId/versions` | 시크릿 버전 목록 조회 (`offset`, `limit`) |
| `GET` | `/api/v4/ce/secrets/:secretId/versions/:version/value` | 특정 버전 값 조회 |
| `GET` | `/api/v4/ce/secrets/:secretId/versions/diff` | 두 버전 간 비교 (`?fromVersion=1&toVersion=2`) |
| `POST` | `/api/v4/ce/secrets/:secretId/versions/:version/rollback` | 특정 버전으로 원자적 복원 (`{ allowRedacted? }`) |
| `DELETE` | `/api/v4/ce/secrets/versions/:versionId/redact-value` | 특정 버전 값 영구 마스킹 |
| `GET` | `/api/v4/ce/projects/:projectId/secret-version-retention` | 프로젝트 버전 보관 정책 조회 |
| `PUT` | `/api/v4/ce/projects/:projectId/secret-version-retention` | 프로젝트 버전 보관 정책 수정 |

### 3.3. 주요 요청/응답 스키마

#### Diff 응답 (`200 OK`)
```json
{
  "diff": {
    "secretId": "uuid",
    "fromVersion": 1,
    "toVersion": 2,
    "keyChanged": false,
    "valueChanged": true,
    "commentChanged": true,
    "skipMultilineEncodingChanged": false,
    "tagsChanged": true,
    "from": {
      "version": 1,
      "key": "DB_PASSWORD",
      "value": "old-secret-or-null",
      "comment": "initial",
      "skipMultilineEncoding": false,
      "tags": ["prod"],
      "isRedacted": false,
      "secretValueHidden": false,
      "createdAt": "2026-01-01T00:00:00.000Z"
    },
    "to": {
      "version": 2,
      "key": "DB_PASSWORD",
      "value": "new-secret-or-null",
      "comment": "rotated",
      "skipMultilineEncoding": false,
      "tags": ["prod", "rotated"],
      "isRedacted": false,
      "secretValueHidden": false,
      "createdAt": "2026-01-02T00:00:00.000Z"
    },
    "addedTags": ["rotated"],
    "removedTags": []
  }
}
```

#### Rollback 응답 (`200 OK`)
```json
{
  "secret": {
    "id": "uuid",
    "version": 3,
    "secretKey": "DB_PASSWORD",
    "secretComment": "initial",
    "skipMultilineEncoding": false
  },
  "restoredFromVersion": 1
}
```

#### Retention Policy 요청/응답 (`200 OK`)
```json
{
  "retentionPolicy": {
    "projectId": "project-id",
    "maxVersions": 20,
    "retentionDays": 90,
    "updatedAt": "2026-01-02T00:00:00.000Z"
  }
}
```

### 3.4. PITR API (v1 대시보드 & v4 공개/SDK 미러링)
CE 라우터는 권한 검사 후 `folderCommitService`의 조회·비교·복원 함수를 호출하는 **얇은 계층**이다. 플랜(`pitRecovery`) 검사는 하지 않는다.

- `GET /api/v1|v4/ce/projects/:projectId/pitr/commits`
  - Query: `envSlug` (필수), `secretPath` (기본 `"/"`), `limit` (1-100, 기본 25), `offset` (기본 0), `search` (커밋 메시지·시크릿 키·폴더명), `authorId` (작성자 필터), `sort`
  - 권한: `Commits:Read`
  - 응답: `{ commits: [...], totalCount: number }`. 커밋은 **커밋 해시**로 식별하며 폴더 변경(이름, 설명) 카테고리와 시크릿 변경(값, 코멘트, 태그, 메타데이터, 멀티라인)을 구분해 표시한다. (`getCommitsForFolder`, `getCommitsCount`, `getCommitAuthorsForFolder`)
- `GET /api/v1|v4/ce/projects/:projectId/pitr/commits/:commitId`
  - 권한: `Commits:Read` (값 미리보기 시 `Secrets:ReadValue` 추가 검증, 기본 마스킹)
  - 응답: `{ commit, changes: [...] }` (추가/수정/삭제 키 목록, 코멘트·태그 변경 내역, 기본 마스킹된 값). (`getCommitById`, `getCommitChanges`, `compareFolderStates`/`deepCompareFolder`)
- `POST /api/v1|v4/ce/projects/:projectId/pitr/commits/:commitId/rollback`
  - Body: `{ mode: "to_commit" | "revert_commit", scope?: "folder" | "environment_recursive", message?: string, skipRedacted?: boolean }`
  - `revert_commit`은 그 커밋의 변경만 되돌리고(`revertCommitChanges`), `to_commit`은 폴더 전체를 그 커밋 시점 상태로 복원한다(`applyFolderStateDifferences`, `deepRollbackFolder`).
  - 동작: 단일 트랜잭션 안에서 복원하며, 복원은 업스트림이 새 커밋으로 기록한다. 목표 스냅샷에 Redacted 버전 또는 크기 제한 초과 항목이 있으면 `400 BadRequestError`(단, `skipRedacted: true` 명시 시 해당 키만 건너뛰고 복원).

### 3.5. 감사 로그 (Audit Log)
- 모든 CE 서비스는 `auditLogRecorderService.record(actor, { event, projectId? })`만 호출한다(레거시 `createAuditLog` 어댑터는 신규·수정 코드에서 쓰지 않음). 트랜잭션 **커밋 이후** `run` 바깥에서 기록하며, 기록 실패가 요청을 실패시키지 않는다. 보존 기간·이벤트 클래스 스위치·프로젝트 이름은 액터 컨텍스트의 `audit` 키에서 오므로 이벤트와 `projectId`만 넘긴다.
- 이벤트는 이벤트 카탈로그(`backend/src/domains/platform/audit-log/ce/models/catalog/`)가 페이로드를 소유한다. 서비스 DTO를 import하지 않는 스냅샷 타입으로 추가하고 열거형은 문자열 리터럴 유니온으로 둔다.
- `GET .../value/:version` (v1/v4): 기존 `EventType.DASHBOARD_GET_SECRET_VERSION_VALUE` (`secretId`, `version`)
- `POST .../rollback` (v1/v4): 기존 `EventType.UPDATE_SECRET` (`environment`, `secretPath`, `secretId`, `secretKey`, `secretVersion`)
- `DELETE .../redact-value` (v1/v4): 기존 `EventType.UPDATE_SECRET` (같은 페이로드)
- `PUT .../secret-version-retention` (v1/v4): 보관 정책 **전용 이벤트**(`CE_*`, 변경 전후 `maxVersions`/`retentionDays`). `UPDATE_PROJECT`로 우회 기록하지 않는다.
- PITR 롤백: `CE_PITR_ROLLBACK` (`commitId`, `envSlug`, `secretPath`, `scope`, `restoredCount`). 업스트림에 없는 이벤트이므로 CE 전용으로 추가한다.
- 자체 호스팅에서 감사 보존이 없으면 이벤트가 드롭되므로, 중요 이벤트(PITR 롤백)는 `logger.info`를 최소 보장선으로 함께 남긴다.

---

## 4. 데이터베이스 스키마 (CE 전용 테이블)

- 테이블명: `ce_secret_version_retention_policies` (이 테이블이 CE 전용 유일한 테이블이다)
  - `projectId`: `varchar(36)` PK, FK → `projects.id` (`ON DELETE CASCADE`)
  - `maxVersions`: `integer` nullable (`1 - 1000`)
  - `retentionDays`: `integer` nullable (`1 - 3650`)
  - `createdAt`, `updatedAt`: `timestamp`
- PITR용 CE 테이블은 없다. 커밋은 업스트림 `folder_commits`/`folder_commit_changes`를 쓴다.
- PITR 커밋 보관(`maxPitrCommits`/`pitrRetentionDays`) 컬럼은 업스트림 커밋 정리 규칙을 확인한 뒤 결정하며, 확정 전에는 정책 테이블과 API에 두지 않는다(미결).

---

## 5. 프론트엔드 UI 명세

### 5.1. v3
- `SecretVersionHistory.tsx`:
  - 원자적 복원 API(`POST /api/v1/ce/secret-versions/:secretId/rollback`) 호출 훅 연결
  - 버전 간 Diff 비교 UI (`GET /api/v1/ce/secret-versions/:secretId/diff`) 추가: 변경 여부 배지와 코멘트·태그 비교는 즉시 표시하되, **실제 시크릿 값은 기본적으로 마스킹(`••••`) 처리하고 사용자가 별도 "Show Values" 버튼을 클릭했을 때만 원문 값을 노출**한다.
  - 마스킹(Redact) 시 CE 엔드포인트(`DELETE /api/v1/ce/secret-versions/:versionId/redact-value`) 연동
- 프로젝트 설정 화면:
  - "Secret Version Retention" 설정 카드 추가(`maxVersions`, `retentionDays` 입력 및 저장)
- PITR: `OverviewPage.tsx`의 PITR 버튼을 CE 모드에서도 활성화하고(플랜 게이트 우회), 타임라인 컴포넌트(`SecretVersionRetentionSection/CePitrTimelineSection.tsx`)에 다음을 제공한다: 커밋 해시 표시, 검색(메시지·시크릿 키·폴더명), 작성자 필터와 정렬, 폴더 변경 카테고리, "전체 상태 펼치기", 변경 건수 배지, 커밋별 Diff 뷰, 값 마스킹 토글, `Revert changes`(그 커밋 변경만)와 `Roll back to this commit`(폴더 전체) 확인 모달.

### 5.2. v4 (`frontend/src/pages/v4/`)
- `frontend/src/pages/v4/data/secrets/`의 계약(`contract-flows.ts`), 라이브 구현(`live-flows.ts`), 데모 픽스처(`demo-flows.ts`)에 `useRollbackSecretVersion`, `useSecretVersionDiff`, `useSecretVersionRetentionPolicy`, `useUpsertSecretVersionRetentionPolicy`를 반영한다. PITR 훅(`useCePitrCommits`, `useCePitrCommitDetail`, `useRollbackCePitrCommit`)은 같은 어댑터 도메인(`contract-commits.ts`, `live-commits.ts`, `demo-commits.ts` 등 기존 커밋 계약 파일과의 배치는 구현 시 확인)에 두고, 검색·작성자 필터·정렬 파라미터를 계약에 포함한다.
- `version-history-sheet.tsx`: 이전 버전에 Compare 버튼 및 기본 마스킹(`••••`) + `Show diff values` 토글 Diff 패널 추가.
- `secret-row.tsx`: `VersionHistorySheet`의 `onRestore`를 `adapter.useRollbackSecretVersion()`으로 연결하여 서버 측 원자적 복원 수행.
- `SettingsPage/policies/secret-version-retention-ce.tsx`: Cipher `SettingsCard` 기반 프로젝트 보관 정책(`maxVersions`, `retentionDays`) 설정 화면 추가.
- `v4/secret-manager/OverviewPage/secrets/plan-gates.tsx`의 PITR 게이트를 CE 지원으로 전환하고 Cipher `Sheet` 기반 타임라인/롤백 UI를 제공한다.

### 5.3. 버전 히스토리 v3/v4 패리티 및 `ko` i18n
1. **`ko` i18n 전면 적용**:
   - v3 `SecretVersionHistory.tsx` 및 v4 `version-history-sheet.tsx`에 `useTranslation()`을 적용한다.
   - 키(`ce.secretVersioning.*`): `title`, `currentBadge`, `redactedBadge`, `restoreButton`, `restoreConfirmTitle`, `restoreConfirmDesc`, `restoreRedactedWarning`, `valueChanged`, `commentChanged`, `tagsChanged`, `addedTags`, `removedTags`, `showDiffValues`, `hideDiffValues`, `redactButton`, `copyValue`.
   - PITR UI 번역 키(`ce.secretVersioning.pitr.*`): `title`, `timelineEmpty`, `commitDetail`, `restoreButton`, `restoreRecursive`, `restoreSuccess`, `changesCount`, `commitHash`, `searchPlaceholder`, `authorFilter`, `folderChange`, `revertChanges`, `rollbackToCommit`, `expandFullState`.
2. **Diff 코멘트·태그 상세 렌더링**:
   - v3 `SecretVersionHistory.tsx` 및 v4 `version-history-sheet.tsx` 모두에서 `addedTags`(녹색 배지), `removedTags`(적색 취소선 배지), 이전/현재 코멘트 텍스트 Diff를 마스킹 해제 여부와 무관하게 즉시 표시한다.
3. **v4 Redacted 버전 복원 패리티**:
   - v4 `version-history-sheet.tsx`에서 `version.redacted === true`인 항목도 복원 버튼을 노출하되, 클릭 시 경고 다이얼로그("마스킹된 값으로 덮어씁니다") 확인 후 `allowRedacted: true`로 복원을 실행한다.

### 5.4. 정책 저장 후 프론트엔드 피드백
- 정책 저장 성공 시 "보관 정책이 저장되었으며 초과 버전 정리가 백그라운드에서 진행됩니다" 안내 토스트를 표시하고, 시크릿 버전 목록·PITR 타임라인 React Query 캐시를 무효화한다.

---

## 6. TDD 테스트 계획

### 6.1. 순수 도메인 단위 테스트 (`secret-version-ce-fns.test.ts`)
1. `computeSecretVersionDiff` (값/코멘트/키/멀티라인/태그 변경, 권한 없음 마스킹, Redacted 처리, 동일 버전 400)
2. `validateSecretVersionRollback` (정상 복원 payload, 최신 버전 복원 400, Redacted + `allowRedacted` false/true)
3. `selectVersionsToPrune` (보관 정책 정리 대상 계산):
   - `maxVersions: null, retentionDays: null` → 삭제 대상 없음
   - `maxVersions: 2`이고 버전 1-4 존재 시 → `[1, 2]` 삭제 대상 선정, 최신 버전 포함 상위 2개 유지
   - `retentionDays: 30`이고 30일 초과 버전 존재 시 → 초과 버전만 삭제 대상 선정
   - **최신 버전 보호**: 모든 버전이 `retentionDays`를 초과하더라도 가장 최신 버전은 삭제 대상에서 제외
   - `maxVersions`와 `retentionDays` 복합 적용 시 합집합(최신 버전 제외) 반환
   - 잘못된 범위(`maxVersions < 1`, `retentionDays < 1`) 입력 시 `BadRequestError`

### 6.2. 서비스 / 라우터 테스트 (`secret-version-ce-service.test.ts`, `secret-version-ce-router.test.ts`)
1. `diffSecretVersions`: 권한(`Commits:Read`, `ReadValue`), Personal 시크릿 격리, 404 처리
2. `rollbackSecretVersion`: 권한(`Secrets:Edit`), 크기 제한 초과 400, 원자적 새 버전 생성
3. `getRetentionPolicy` / `upsertRetentionPolicy` / `pruneSecretVersionsForSecret`: 설정 권한(`Settings:Read/Edit`), 정책 저장 및 버전 정리 호출 검증
4. 정책 저장 시 `policy-changed` 이벤트가 정책 저장과 **같은 트랜잭션**에 합류해 발행되고(롤백 시 미발행), 응답 안에서 인라인 정리를 하지 않는다.
5. 감사 로그: 커밋 후 Recorder 호출, 롤백된 쓰기는 미기록, 타 조직 `projectId` 거부, 권한 거부가 `permission.assert`로 던져진다.

### 6.3. PITR 계층 테스트 (`secret-pitr-ce.test.ts`)
1. 라우터가 권한 검사 후 `folderCommitService`의 조회·비교·복원 함수로 위임한다(목록/상세/`to_commit`/`revert_commit`/`scope`별 호출 인자).
2. **이중 기록 금지**: CE 쓰기·롤백 경로에서 `createCommit`이 추가로 호출되지 않는다(커밋 수가 업스트림 기록분 그대로).
3. 권한 거부 403, 개인 오버라이드 제외, Redacted/크기 초과 400과 `skipRedacted`, 검색·작성자 필터·정렬 파라미터 전달, 플랜 검사 없음.
4. 롤백 원자성(실패 시 부분 복원 없음)과 `CE_PITR_ROLLBACK` 감사 이벤트 페이로드.

### 6.4. 소비자·스케줄러 테스트
- `policy-changed` 소비자: 같은 이벤트 중복 전달 시 멱등, 한 이벤트 실패가 배치 전체를 재시도시키지 않음, 최신 버전 보호 유지.
- Cron 틱은 프로젝트를 순회하며 프로젝트별 정리를 분산하고, 프로젝트 하나의 오류가 다른 프로젝트를 막지 않는다.

### 6.5. 브라우저 E2E 테스트 (Playwright + Podman Compose)
파일: `e2e/tests/ce-secret-versioning.spec.ts`
1. 시크릿 생성(v1) → 수정(v2) → 버전 히스토리 및 Diff 비교 확인 (기본 마스킹 스크린샷 + `Show diff values` 클릭 후 노출 스크린샷)
2. UI에서 `Restore version v1` 클릭 → v3 생성 확인 + `Redact version v2` 클릭 → `Redacted` 배지 노출 확인 (스크린샷 캡처)
3. 프로젝트 설정에서 보관 정책(`maxVersions: 2`, `retentionDays: 30`) 저장 후 일반 시크릿 수정(`PATCH /api/v3/secrets/raw/...`, v3 → v4)만으로 오래된 버전이 자동 정리되어 `[3, 4]`만 유지되는지 확인 (스크린샷 캡처)
4. 시크릿 생성·수정·삭제 후 PITR 타임라인에서 과거 커밋 선택 → Diff 확인 → `Roll back to this commit` 실행 후 폴더 상태 원복 확인 + 스크린샷(`06-pitr-timeline-rollback.png`). 검색·작성자 필터 동작 포함.
5. v3/v4 버전 히스토리 Diff에서 태그(`addedTags`/`removedTags`)·코멘트 Diff 및 `ko` 로케일 렌더링 확인 + 스크린샷(`07-version-diff-tags-ko.png`).

---

## 7. 운영 계약

### 7.1. 폴더/환경 단위 PITR 범위
- PITR은 환경·폴더 범위이며 폴더 생성·이름 변경·삭제 이벤트도 업스트림 커밋 모델(`secret-folder-service`의 `createCommit`)로 기록된 것을 조회·복원한다. `scope: "environment_recursive"`는 하위 폴더 트리 포함 복원이며, 업스트림 복원 함수(`deepRollbackFolder`) 지원 범위에 맞춰 매핑한다(매핑 세부는 구현 시 확인, 미결).

### 7.2. 버전 보관 정리 스케줄러
- **`ce-secret-version-retention-sweep`** (`CronJobName.CeSecretVersionRetentionCleanup`, 매일 1회):
  - Cron Manager가 파드 간 정확히 한 번 실행을 보장하므로 핸들러 내부 락을 두지 않는다. 틱은 빠르게 끝내고 프로젝트 순회 후 프로젝트별 정리를 이벤트/큐로 분산한다(배치 단위: 프로젝트당 500건).
  - 시크릿 수정이 장기간 발생하지 않아 인라인 정리가 트리거되지 않은 프로젝트에 대해서도 `retentionDays`를 초과한 시크릿 버전을 정리한다.
  - **안전 불변식**: 각 시크릿의 최신 버전 1건은 절대 삭제하지 않으며, 프로젝트별 에러를 격리 로깅한다. PITR 커밋 정리는 업스트림 규칙을 확인하기 전까지 CE 쪽에서 수행하지 않는다(미결). 폴더별 최신 커밋 1건 보호는 업스트림 정리 로직을 쓰는 경우에도 유지한다.
  - 크론 이름은 `CronJobName` 레지스트리 값만 쓰고 이름을 바꾸지 않는다. 만료·경과 판정은 `<= now()` 비교로 구현해 발화 지터에 둔감하게 한다.

### 7.3. 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **보관 정책(`PUT /secret-version-retention`) 저장 직후**:
  - 정책 저장 트랜잭션에 합류해 `ce.secret-version-retention.policy-changed.v1` 이벤트를 발행하고(트랜잭셔널 아웃박스), 저장 응답(`200 OK`)은 즉시 반환한다. 소비자(`ce-` 접두 고정, 이름 변경 금지)가 해당 `projectId`의 초과 버전을 백그라운드에서 소급 정리한다. 전달은 적어도 한 번이므로 소비자는 멱등이어야 하고, 이벤트별로 `Delivered`/`Retry`/`Failed`를 반환한다.
  - 정책 값을 `null`로 해제하거나 삭제한 경우, 이미 삭제된 과거 버전은 복구되지 않으며 저장 시점 이후부터 무제한 보관으로 즉시 전환된다.
- 프론트엔드 피드백은 5.4를 따른다.

---

## 8. v3 변경 이력 ([09 문서](./09-upstream-reuse-redesign.md))

- **R1 감사 로그**: Recorder 단일 경로, 커밋 후 기록, 보관 정책 전용 이벤트(기존 `UPDATE_PROJECT` 우회 폐기), `CE_PITR_ROLLBACK`만 신규 (3.5).
- **R2 아웃박스**: 보관 정책 저장 직후 소급 정리를 1회성 큐가 아니라 `policy-changed` 이벤트로 전환 (7.3).
- **R3 스케줄러**: "분산 락 적용" 삭제, 틱은 프로젝트별 정리를 분산, 크론 시각 표기 통일 필요 (7.2).
- **R9 PITR**: `ce_pitr_commits`/`ce_pitr_commit_changes`와 `folderId` 계보 제약 폐기, `folderCommitService` 재사용, 매뉴얼 정렬(커밋 해시, 검색, 작성자 필터, 폴더 변경 카테고리, 전체 상태 펼치기, Revert/Roll back) (2-9, 3.4, 5.1).
- **v3.1**: PITR/시크릿 버전 CE API는 공식 SDK·terraform 호환 대상이 아님 명시 (1장).

---

## 9. 구현 변경 대상 (체크리스트)

경로는 `ee/` 밖에서 존재를 확인한 것이며, `(미확인)`은 아직 존재 여부를 확인하지 못한 것이다. 이 목록의 구현은 시작되지 않았다.

**삭제**
- [x] `backend/src/services/secret-v2-bridge/secret-pitr-ce-dal.ts` (자체 PITR DAL) — **완료(2026-12-11): 파일 삭제**
- [x] `backend/src/services/secret-v2-bridge/secret-pitr-ce-fns.ts`의 자체 커밋 기록·스냅샷 로직(`folderCommitService` 위임으로 교체, 파일 전체 삭제 여부는 구현 시 판단) — **완료(2026-12-11): 파일 삭제, 위임으로 교체**
- [x] CE 쓰기·롤백 경로에서 `ce_pitr_commits`에 같은 변경을 다시 기록하는 호출 (`secret-version-ce-service.ts`, 이중 기록) — **완료(2026-12-11): `recordPitrCommitIfShared` 3곳과 의존성 제거(업스트림 `folderCommitService.createCommit`만 기록)**
- [x] `ce_pitr_commits`, `ce_pitr_commit_changes` 테이블 (새 마이그레이션 `..._ce-pitr-drop.ts`, `down` 포함. 기존 `backend/src/db/migrations/20261210050000_ce-pitr-commits.ts`는 이미 `main`에 있으면 수정하지 않고 새 마이그레이션으로 제거. `upgrade-impact/changes/<name>.yaml` `database` 조각 추가) — **완료(2026-12-11): `20261211170000_ce-pitr-drop.ts`(up/down 검증, 706→707 체인), 업그레이드 조각 추가**
- [x] `ce_secret_version_retention_policies`의 `maxPitrCommits`/`pitrRetentionDays` 컬럼 (`backend/src/db/migrations/20261208120000_ce-secret-version-retention-policies.ts` 등에서 추가된 경우만, 미결 항목과 함께 처리) — **완료(2026-12-11): 같은 마이그레이션에서 두 컬럼 제거, API·DAL·서비스에서 필드 제거(결정: CE는 PITR 커밋 보관을 두지 않는다)**

**수정**
- [ ] `backend/src/services/secret-v2-bridge/secret-version-ce-service.ts`: PITR 메서드(`listPitrCommits` 등)를 `folderCommitService` 위임으로 교체, 감사 로그를 Recorder로 이전, 정책 저장 시 이벤트 발행 — **부분 완료(2026-12-11): `listPitrCommits`/`listPitrAuthors`/`getPitrCommitDetail`/`rollbackPitrCommit`를 `folderCommitService` 위임으로 교체(Recorder는 라우터에서 이미 사용). 미완료: 정책 변경 이벤트(`policy-changed`) 발행**
- [x] `backend/src/services/secret-v2-bridge/secret-version-retention-dal.ts`, `secret-version-ce-fns.ts`: PITR 보관 필드 정리(미결 결정 후) — **완료(2026-12-11): PITR 보관 필드 정리**
- [ ] `backend/src/server/routes/ce/secret-version-ce-router.ts` (`maxPitrCommits` 입력 스키마, PITR 라우트 검색·필터 파라미터, 감사 호출을 `server.services.auditLog.createAuditLog`에서 Recorder로) — **부분 완료(2026-12-11): 검색·정렬·작성자 필터 쿼리, `GET /pitr/authors` 추가(v1·v4), `maxPitrCommits`/`skipRedacted` 입력 제거. 미완료: 정책 변경 전용 감사 이벤트(현재 `UPDATE_PROJECT`)** — **추가(2026-12-11): 보관 정책 변경 전용 이벤트로 교체(`UPDATE_PROJECT` 우회 폐기), v4 롤백 라우트 감사 보강**
- [ ] `backend/src/lib/cron/cron-job.ts`의 `CeSecretVersionRetentionCleanup` 핸들러(락 문구 없음, 프로젝트별 분산) 및 `backend/src/server/routes/index.ts`(소비자 등록, `folderCommitService` 주입) — **부분 완료: `folderCommitService` 주입 완료, PITR 정리는 제거(요약에서 `prunedCommits` 삭제). 프로젝트별 분산·소비자 등록은 미완료**
- [x] `backend/src/domains/platform/audit-log/ce/models/catalog/`에 보관 정책 변경, `CE_PITR_ROLLBACK` 스냅샷 타입 추가(파일 위치 `secrets.ts` 또는 `project.ts` 등은 구현 시 선택) — **완료(2026-12-11): `CE_SECRET_VERSION_RETENTION_UPDATE`(maxVersions·retentionDays) 추가, `CE_PITR_ROLLBACK`은 기존 확인**
- [ ] `frontend/src/hooks/api/secretPitrCe/index.ts`, `frontend/src/pages/secret-manager/SettingsPage/components/SecretVersionRetentionSection/CePitrTimelineSection.tsx`: 커밋 해시, 검색, 작성자 필터, Revert/Roll back 분리 — **부분 완료(2026-12-11): 훅을 업스트림 커밋 응답 형태로 교체(검색·정렬·작성자 필터·작성자 목록), 롤백은 Revert / Roll back 분리, 정책 폼에서 PITR 보관 입력 제거(v3·v4·데모). 미완료: 커밋 해시(현재 커밋 번호 표시), 폴더 변경 카테고리, 전체 상태 펼치기, 값 마스킹 미리보기, i18n ko/en 키, Playwright**
- [ ] v4: `frontend/src/pages/v4/data/secrets/{contract,live,demo}-commits.ts` 및 `contract-flows.ts`/`live-flows.ts`/`demo-flows.ts`, `frontend/src/pages/v4/secret-manager/OverviewPage/secrets/plan-gates.tsx` — **미착수 확인(2026-12-11): v4에는 PITR 타임라인이 없고 plan-gates 스텁뿐. v4 정책 폼의 PITR 필드는 제거 완료**
- [ ] i18n `ko`/`en` 키 추가 (`ce.secretVersioning.pitr.*`, 위치 미확인) — **확인(2026-12-11): 이 키들은 별도 리소스 파일 없이 `t(..., { defaultValue })`로만 쓰이고 있어 번역 파일 신설은 프로젝트 i18n 방식 결정 후 진행**

**신규**
- [x] `policy-changed` 이벤트 정의와 소비자 (`ce.secret-version-retention.policy-changed.v1`, 소비자 `ce-secret-version-retention-policy`) — **완료(2026-12-11)**: `secret-version-ce-events.ts`, `secret-version-ce-retention-consumer.ts`(이벤트별 Delivered/Retry/Failed, 프로젝트 키별 동시 처리). `upsertRetentionPolicy`는 정책 저장과 이벤트 발행을 한 트랜잭션에서 하고 응답 안에서 정리하지 않는다. 소비자 단위 테스트 4건. 프로젝트별 크론 분산과 실제 아웃박스 왕복 테스트는 미완
- [ ] 이중 기록 금지·위임 검증 테스트 `backend/src/services/secret-v2-bridge/secret-pitr-ce.test.ts` 개편, 소비자 테스트, 인메모리 Recorder 테스트 구성(`testing/build-audit-log.ts` 계열, 미확인) — **부분 완료(2026-12-11): `secret-pitr-ce.test.ts`를 위임 검증 7건으로 개편. 미완료: 소비자 테스트, 인메모리 Recorder 테스트**

**테스트·E2E**
- [ ] `backend/src/services/secret-v2-bridge/secret-version-ce-fns.test.ts`, `secret-version-ce-service.test.ts`, `backend/src/server/routes/ce/secret-version-ce-router.test.ts` 갱신 (6.1~6.4)
- [ ] `e2e/tests/ce-secret-versioning.spec.ts` 갱신 (6.5), `e2e/screenshots/` 재촬영

**미결 (구현 전 결정 필요)**
- [x] PITR 커밋 보관(`maxPitrCommits`/`pitrRetentionDays`)을 유지할지, 업스트림 커밋 정리 규칙(`folder-commit-queue.ts`, 미확인)과의 관계 — **결정(2026-12-11): 유지하지 않는다. 업스트림 커밋 정리 규칙을 그대로 따른다.**
- [ ] 보관 정리 Cron 실행 시각(기존 문서의 00:30 UTC와 02:00 UTC 불일치) 확정
- [x] `scope: "environment_recursive"`와 `deepRollbackFolder` 매핑 — **결정(2026-12-11): `environment_recursive`는 `deepRollbackFolder`, `folder`는 `compareFolderStates`+`applyFolderStateDifferences`, `revert_commit`은 `revertCommitChanges`로 매핑**

- v3 PITR 타임라인(2026-12-11): 커밋 행에 비밀/폴더 변경 수 배지, 상세에 변경 종류(secret/folder) 표시. 커밋 해시·expand-all은 폴더 커밋 응답에 해시 필드가 없어 보류. v4 PITR 타임라인: v4 설정 정책 화면(`pages/v4/secret-manager/SettingsPage/policies/index.tsx`)이 v3 `CePitrTimelineSection`을 `projectOverride`로 이미 재사용하므로 별도 어댑터 없이 같은 UI·배지가 적용된다(확인 2026-12-11). 데이터는 v3 훅(`hooks/api/secretPitrCe`)을 직접 쓰며 v4 데모 모드 fixture는 없다.
