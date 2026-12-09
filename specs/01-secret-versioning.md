# 01. Secret Versioning 명세서 (CE Clean-Room)

- **상태**: Draft v1.2 (자동 리텐션, 감사 로그, Diff 기본 마스킹, v3/v4 UI 반영)
- **대상 영역**: `backend/` (커뮤니티 영역), `frontend/` (v3 및 v4), `e2e/` (Playwright)
- **관련 미확인 사항**: [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md) (`OQ-001`, `OQ-004`, `OQ-006`)

---

## 1. 목적 및 배경

시크릿의 변경 이력을 안전하게 조회·비교·복원·마스킹(redact)하고, 프로젝트별로 버전 보관 정책을 사용자가 직접 설정할 수 있는 **Secret Versioning** 기능을 `ee/` 영역을 전혀 참조하지 않고 **별도 CE 경로**에 구현한다.

### 현재 커뮤니티 영역의 기존 기반
- DB 테이블: `secret_versions_v2`, `secret_version_v2_tag_junction` (`backend/src/services/secret-v2-bridge/secret-version-dal.ts`)
- 기존 서비스 메서드:
  - `getSecretVersions` (권한: `Commits:Read`, 값 마스킹 판단: `Secrets:ReadValue`)
  - `getSecretVersionsByIds`
  - `redactSecretVersionValue` (`backend/src/services/secret-v2-bridge/secret-v2-bridge-service.ts`)
  - `assertRestoredValueWithinSizeLimit` (`backend/src/services/secret-v2-bridge/secret-size-limit-fns.ts`)

### 이번 명세의 구현 대상
1. **서버 측 원자적 버전 복원 (Rollback / Restore)** CE API (대시보드 + 머신 아이덴티티/SDK 공개 API)
2. **두 버전 간 변경 내역 비교 (Diff)** CE API 및 순수 도메인 비교 로직
3. **버전 목록·값 조회 및 영구 마스킹 (Redact)** CE API (머신 아이덴티티/SDK 공개 API 포함)
4. **사용자 설정 가능한 버전 보관 정책 (Retention Policy)** — 프로젝트별 `maxVersions` / `retentionDays` 설정 및 자동/수동 정리(pruning)
5. **프론트엔드 UI(v3 / v4)** — 버전 히스토리, 원자적 복원, 버전 Diff 비교, 보관 정책 설정 화면
6. **TDD 단위 테스트 + Podman Compose 기반 Playwright 브라우저 E2E 테스트**

---

## 2. 도메인 규칙 및 불변식 (Invariants)

1. **히스토리 불변성 (Append-Only)**:
   - 특정 버전으로 복원(rollback)하더라도 과거 버전 행은 삭제하거나 수정하지 않는다.
   - 복원 결과는 항상 현재 시크릿 상태를 갱신하고 `version = currentVersion + 1`인 **새 버전 행**을 생성한다.
2. **개인 시크릿 격리**:
   - `secret.type === SecretType.Personal`인 시크릿은 소유자(`secret.userId === actor.principal.id`)만 버전 조회·비교·복원·마스킹을 수행할 수 있다. 타인 접근은 `ForbiddenRequestError` (403).
3. **테넌트/리소스 존재 은닉**:
   - 존재하지 않거나 다른 프로젝트에 속한 `secretId`는 `NotFoundError` (404) 반환.
4. **권한 검증**:
   - 버전 목록 조회 / Diff 조회: `ProjectPermissionCommitsActions.Read` on `ProjectPermissionSub.Commits`
   - 버전 값 열람 / Diff 내 원문 노출: `ProjectPermissionSecretActions.ReadValue` on 대상 시크릿(대상 버전 및 현재 시크릿 모두 허용). 권한이 없으면 값은 숨김 처리(`secretValueHidden: true`, Diff에서는 `valueChanged: boolean`만 제공하고 원문 값은 `null`).
   - 버전 복원 (Rollback): `ProjectPermissionCommitsActions.Read` + `ProjectPermissionSecretActions.Edit`
   - 버전 보관 정책 조회/수정: 프로젝트 설정 권한(`ProjectPermissionActions.Read` / `ProjectPermissionActions.Edit` on `ProjectPermissionSub.Settings`)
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
     2. **보관 정책 저장 시 즉시 정리**: `PUT .../secret-version-retention`으로 정책을 저장할 때 해당 프로젝트 내 기존 시크릿들의 초과 버전을 즉시 정리한다.
     3. **주기적 백그라운드 스케줄러(Cron)**: 매일 00:30 UTC(`CeSecretVersionRetentionCleanup`)에 보관 정책이 설정된 모든 프로젝트를 순회하여 `retentionDays` 경과 및 `maxVersions` 초과 버전을 자동 정리한다.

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

### 3.4. 감사 로그 (Audit Log)
- `GET .../value/:version` (v1/v4): `EventType.DASHBOARD_GET_SECRET_VERSION_VALUE` (`secretId`, `version`) 기록
- `POST .../rollback` (v1/v4): `EventType.UPDATE_SECRET` (`environment`, `secretPath`, `secretId`, `secretKey`, `secretVersion`) 기록
- `DELETE .../redact-value` (v1/v4): `EventType.UPDATE_SECRET` (`environment`, `secretPath`, `secretId`, `secretKey`, `secretVersion`) 기록
- `PUT .../secret-version-retention` (v1/v4): `EventType.UPDATE_PROJECT` (프로젝트 보관 정책 변경 메타데이터) 기록

---

## 4. 데이터베이스 스키마 (CE 전용 테이블)

- 테이블명: `ce_secret_version_retention_policies`
  - `projectId`: `varchar(36)` PK, FK → `projects.id` (`ON DELETE CASCADE`)
  - `maxVersions`: `integer` nullable (`1 - 1000`)
  - `retentionDays`: `integer` nullable (`1 - 3650`)
  - `createdAt`, `updatedAt`: `timestamp`

---

## 5. 프론트엔드 UI 명세

### 5.1. v3
- `SecretVersionHistory.tsx`:
  - 원자적 복원 API(`POST /api/v1/ce/secret-versions/:secretId/rollback`) 호출 훅 연결
  - 버전 간 Diff 비교 UI (`GET /api/v1/ce/secret-versions/:secretId/diff`) 추가: 변경 여부 배지와 코멘트·태그 비교는 즉시 표시하되, **실제 시크릿 값은 기본적으로 마스킹(`••••`) 처리하고 사용자가 별도 "Show Values" 버튼을 클릭했을 때만 원문 값을 노출**한다.
  - 마스킹(Redact) 시 CE 엔드포인트(`DELETE /api/v1/ce/secret-versions/:versionId/redact-value`) 연동
- 프로젝트 설정 화면:
  - "Secret Version Retention" 설정 카드 추가(`maxVersions`, `retentionDays` 입력 및 저장)

### 5.2. v4 (`frontend/src/pages/v4/`)
- `frontend/src/pages/v4/data/secrets/`의 계약(`contract-flows.ts`), 라이브 구현(`live-flows.ts`), 데모 픽스처(`demo-flows.ts`)에 `useRollbackSecretVersion`, `useSecretVersionDiff`, `useSecretVersionRetentionPolicy`, `useUpsertSecretVersionRetentionPolicy` 반영.
- `version-history-sheet.tsx`: 이전 버전에 Compare 버튼 및 기본 마스킹(`••••`) + `Show diff values` 토글 Diff 패널 추가.
- `secret-row.tsx`: `VersionHistorySheet`의 `onRestore`를 `adapter.useRollbackSecretVersion()`으로 연결하여 서버 측 원자적 복원 수행.
- `SettingsPage/policies/secret-version-retention-ce.tsx`: Cipher `SettingsCard` 기반 프로젝트 보관 정책(`maxVersions`, `retentionDays`) 설정 화면 추가.

---

## 6. TDD 테스트 계획

### 6.1. 순수 도메인 단위 테스트 (`secret-version-ce-fns.test.ts`)
1. `computeSecretVersionDiff` (값/코멘트/키/멀티라인/태그 변경, 권한 없음 마스킹, Redacted 처리, 동일 버전 400)
2. `validateSecretVersionRollback` (정상 복원 payload, 최신 버전 복원 400, Redacted + `allowRedacted` false/true)
3. `selectVersionsToPrune` (신규 — 보관 정책 정리 대상 계산):
   - `maxVersions: null, retentionDays: null` → 삭제 대상 없음
   - `maxVersions: 2`이고 버전 1-4 존재 시 → `[1, 2]` 삭제 대상 선정, 최신 버전 포함 상위 2개 유지
   - `retentionDays: 30`이고 30일 초과 버전 존재 시 → 초과 버전만 삭제 대상 선정
   - **최신 버전 보호**: 모든 버전이 `retentionDays`를 초과하더라도 가장 최신 버전은 삭제 대상에서 제외
   - `maxVersions`와 `retentionDays` 복합 적용 시 합집합(최신 버전 제외) 반환
   - 잘못된 범위(`maxVersions < 1`, `retentionDays < 1`) 입력 시 `BadRequestError`

### 6.2. 서비스 / 라우터 테스트 (`secret-version-ce-service.test.ts`)
1. `diffSecretVersions`: 권한(`Commits:Read`, `ReadValue`), Personal 시크릿 격리, 404 처리
2. `rollbackSecretVersion`: 권한(`Secrets:Edit`), 크기 제한 초과 400, 원자적 새 버전 생성
3. `getRetentionPolicy` / `upsertRetentionPolicy` / `pruneSecretVersionsForSecret`: 설정 권한(`Settings:Read/Edit`), 정책 저장 및 버전 정리 호출 검증

### 6.3. 브라우저 E2E 테스트 (Playwright + Podman Compose)
1. 시크릿 생성(v1) → 수정(v2) → 버전 히스토리 및 Diff 비교 확인 (기본 마스킹 스크린샷 + `Show diff values` 클릭 후 노출 스크린샷)
2. UI에서 `Restore version v1` 클릭 → v3 생성 확인 + `Redact version v2` 클릭 → `Redacted` 배지 노출 확인 (스크린샷 캡처)
3. 프로젝트 설정에서 보관 정책(`maxVersions: 2`, `retentionDays: 30`) 저장 후 일반 시크릿 수정(`PATCH /api/v3/secrets/raw/...`, v3 → v4)만으로 오래된 버전이 자동 정리되어 `[3, 4]`만 유지되는지 확인 (스크린샷 캡처)


---

## 7. 프론트엔드 및 README.md 정밀 감사 Full-Feature 보완 명세 (v2.0)

> 2026-12-09 `README.md` 및 v3/v4 프론트엔드 전수 감사 결과를 반영한 Full-Feature 확장 명세입니다.

### 7.1 Point-in-Time Recovery (PITR) CE 클린룸 설계 (`README.md:52`)

#### 7.1.1 목적 및 동작 원칙
- 폴더/환경 단위로 시크릿 생성·수정·삭제·벌크 변경이 발생할 때마다 불변 커밋 스냅샷을 자동 기록하고, 관리자가 임의의 과거 커밋 시점으로 폴더 전체 상태를 원자적으로 복원(Rollback)할 수 있게 한다.
- 기존 `subscription.pitRecovery` 엔터프라이즈 라이선스 게이트 없이 CE에서 독립 동작한다.

#### 7.1.2 데이터 모델 (신규 마이그레이션: `ce_pitr_commits`)
- **`ce_pitr_commits`**:
  - `id` (uuid PK), `projectId` (uuid FK), `envSlug` (text), `secretPath` (text), `commitNumber` (bigint, 폴더별 단조 증가), `actorType` (text: `'user'|'identity'`), `actorId` (text), `message` (text), `changesCount` (int), `createdAt` (timestamptz)
  - 인덱스: `(projectId, envSlug, secretPath, commitNumber DESC)`
- **`ce_pitr_commit_changes`**:
  - `id` (uuid PK), `commitId` (uuid FK -> `ce_pitr_commits.id` ON DELETE CASCADE), `secretKey` (text), `changeType` (text: `'create'|'update'|'delete'`), `secretVersionId` (uuid nullable), `previousVersionId` (uuid nullable), `encryptedSnapshot` (bytea, KMS 암호화된 당시 값·코멘트·태그 스냅샷), `createdAt` (timestamptz)

#### 7.1.3 API 명세 (v1 대시보드 & v4 공개/SDK 미러링)
- `GET /api/v1|v4/ce/projects/:projectId/pitr/commits`
  - Query: `envSlug` (필수), `secretPath` (기본 `"/"`), `limit` (1-100, 기본 25), `offset` (기본 0)
  - 권한: `ProjectPermissionCommitsActions.Read` on `Commits`
  - 응답: `{ commits: TCePitrCommit[], totalCount: number }`
- `GET /api/v1|v4/ce/projects/:projectId/pitr/commits/:commitId`
  - 권한: `Commits:Read` (값 미리보기 시 `Secrets:ReadValue` 추가 검증, 기본 마스킹)
  - 응답: `{ commit: TCePitrCommit, changes: TCePitrChangeDiff[] }` (추가/수정/삭제 키 목록, 코멘트·태그 변경 내역, 기본 마스킹된 값)
- `POST /api/v1|v4/ce/projects/:projectId/pitr/commits/:commitId/rollback`
  - Body: `{ mode: "to_commit" | "revert_commit", message?: string }`
  - 권한: 대상 `envSlug`/`secretPath`에 대한 `Secrets:Create`, `Secrets:Edit`, `Secrets:Delete`
  - 동작: 단일 DB 트랜잭션(`tx`) 내에서 대상 폴더의 시크릿을 목표 커밋 시점의 스냅샷과 일치하도록 복원(생성/수정/삭제)하고, 복원 자체도 새로운 `ce_pitr_commits` 레코드 및 감사 로그로 기록한다.

#### 7.1.4 프론트엔드 v3/v4 UI 및 어댑터
- **v3**: `OverviewPage.tsx`의 PITR 버튼을 CE 모드에서도 활성화하고, `CePitrTimelineDrawer` 컴포넌트(커밋 타임라인, 변경 건수 배지, 커밋별 Diff 뷰, 값 마스킹 토글, `Restore to this point` 확인 모달)를 마운트한다.
- **v4**: `v4/data/secrets/{contract-flows,live-flows,demo-flows}.ts`에 `useCePitrCommits`, `useCePitrCommitDetail`, `useRollbackCePitrCommit`을 추가하고, `v4/secret-manager/OverviewPage/secrets/plan-gates.tsx`의 PITR 게이트를 CE 지원으로 전환하여 Cipher `Sheet` 기반 타임라인/롤백 UI를 제공한다.

### 7.2 버전 히스토리 v3/v4 패리티 및 `ko` i18n 완비
1. **`ko` i18n 전면 적용**:
   - v3 `SecretVersionHistory.tsx` 및 v4 `version-history-sheet.tsx`에 `useTranslation()`을 적용한다.
   - 추가 키(`ce.secretVersioning.*`): `title`, `currentBadge`, `redactedBadge`, `restoreButton`, `restoreConfirmTitle`, `restoreConfirmDesc`, `restoreRedactedWarning`, `valueChanged`, `commentChanged`, `tagsChanged`, `addedTags`, `removedTags`, `showDiffValues`, `hideDiffValues`, `redactButton`, `copyValue`.
2. **Diff 코멘트·태그 상세 렌더링**:
   - v3 `SecretVersionHistory.tsx` 및 v4 `version-history-sheet.tsx` 모두에서 `addedTags`(녹색 배지), `removedTags`(적색 취소선 배지), 이전/현재 코멘트 텍스트 Diff를 마스킹 해제 여부와 무관하게 즉시 표시한다.
3. **v4 Redacted 버전 복원 패리티**:
   - v4 `version-history-sheet.tsx`에서 `version.redacted === true`인 항목도 복원 버튼을 노출하되, 클릭 시 경고 다이얼로그("마스킹된 값으로 덮어씁니다") 확인 후 `allowRedacted: true`로 복원을 실행한다.

### 7.3 보완 검증 계획
- **단위 테스트**: `secret-version-ce-pitr.test.ts` (커밋 자동 기록, `to_commit`/`revert_commit` 롤백 원자성, 권한 거부 403).
- **Playwright E2E (`e2e/tests/ce-secret-versioning.spec.ts` 확장)**:
  1. 시크릿 생성·수정·삭제 후 PITR 타임라인에서 과거 커밋 선택 → Diff 확인 → `Restore to this point` 실행 후 폴더 상태 원복 확인 + 스크린샷(`06-pitr-timeline-rollback.png`).
  2. v3/v4 버전 히스토리 Diff에서 태그(`addedTags`/`removedTags`)·코멘트 Diff 및 `ko` 로케일 렌더링 확인 + 스크린샷(`07-version-diff-tags-ko.png`).


### 7.4 교차 감사 추가 불변식·엣지 케이스·운영 계약 (v2.1)
1. **프로젝트/환경 단위 및 폴더 트리 상태 추적 (`README.md:52`)**:
   - `ce_pitr_commits`는 단일 폴더뿐 아니라 폴더 생성·이름 변경(`rename`)·삭제(`delete`) 이벤트도 기록하며, `folderId` (uuid)를 기준으로 계보를 추적해 폴더 이름 변경 후에도 PITR 히스토리가 단절되지 않는다.
   - 롤백 API에 `scope: "folder" | "environment_recursive"` 옵션을 지원하여 환경 전체(하위 폴더 트리 포함) 스냅샷 복원을 지원한다.
2. **벌크 변경·Personal 시크릿·예외 불변식**:
   - 벌크 시크릿 변경(`createMany`/`updateMany`/`deleteMany`)은 단일 `ce_pitr_commits` 레코드 + N개의 `ce_pitr_commit_changes` 행으로 원자 기록한다.
   - `SecretType.Personal` 시크릿은 PITR 커밋 기록 및 폴더 롤백 대상에서 항상 제외한다.
   - 목표 스냅샷에 Redacted 버전 또는 크기 제한 초과 항목이 포함된 경우 `400 BadRequestError`를 반환한다(단, `skipRedacted: true` 명시 시 해당 키만 건너뛰고 복원).
3. **DB 제약·보관 정책·감사 로그·i18n**:
   - 제약조건: `UNIQUE (projectId, envSlug, folderId, commitNumber)`, `projectId` `ON DELETE CASCADE`, `encryptedSnapshot`은 조직 KMS 키(`orgId`)로 AES-256-GCM 암호화, `down` 마이그레이션으로 두 테이블 안전 삭제.
   - PITR 커밋 보관 정책: 기존 `ce_secret_version_retention_policies`에 `maxPitrCommits` / `pitrRetentionDays`를 추가해 최신 커밋 1건 보호 하에 자동 정리한다.
   - 감사 로그: `EventType.CE_PITR_ROLLBACK` 기록(`commitId`, `envSlug`, `secretPath`, `scope`, `restoredCount`).
   - PITR UI 번역 키(`ce.secretVersioning.pitr.*`): `title`, `timelineEmpty`, `commitDetail`, `restoreButton`, `restoreRecursive`, `restoreSuccess`, `changesCount`.


### 7.5 백그라운드 스케줄러 명세
- **`ce-secret-version-retention-sweep`** (Cron: 매일 02:00 UTC, 분산 락 적용):
  - 시크릿 수정이 장기간 발생하지 않아 인라인 정리가 트리거되지 않은 프로젝트에 대해서도 `retentionDays`를 초과한 시크릿 버전과 `pitrRetentionDays`/`maxPitrCommits`를 초과한 `ce_pitr_commits`를 배치 단위(프로젝트당 500건)로 자동 정리한다.
  - **안전 불변식**: 각 시크릿의 최신 버전 1건 및 각 폴더의 최신 PITR 커밋 1건은 절대 삭제하지 않으며, 프로젝트별 에러를 격리 로깅한다.


### 7.6 설정 저장·변경·삭제 후 런타임 반응 계약 (Post-Save Runtime Semantics)
- **보관 정책(`PUT /secret-version-retention`) 저장 직후**:
  - 저장 응답(`200 OK`)을 즉시 반환한 뒤, 해당 `projectId`에 대한 1회성 비동기 정리 잡(`ce-secret-version-retention-sweep`)을 큐에 등록하여 이미 `maxVersions`/`retentionDays`/`maxPitrCommits`/`pitrRetentionDays`를 초과한 기존 버전·PITR 커밋을 백그라운드에서 소급 정리한다.
  - 정책 값을 `null`로 해제하거나 삭제한 경우, 이미 삭제된 과거 버전은 복구되지 않으며 저장 시점 이후부터 무제한 보관으로 즉시 전환된다.
- **프론트엔드 피드백**: 정책 저장 성공 시 "보관 정책이 저장되었으며 초과 버전 정리가 백그라운드에서 진행됩니다" 안내 토스트를 표시하고, 시크릿 버전 목록·PITR 타임라인 React Query 캐시를 무효화한다.
