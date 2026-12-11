# 10. CE 시크릿 변경 승인(Secret Change Approvals) 대체 구현 명세

- 상태: **명세 확정(2026-12-11), 구현 1단계(정책 조회)만 완료** — 커밋 `fee4683e9b`
- 관련: [02-access-controls.md](./02-access-controls.md) §6, [09-upstream-reuse-redesign.md](./09-upstream-reuse-redesign.md) §R5 및 §7.9, [OPEN_QUESTIONS.md](./OPEN_QUESTIONS.md)
- 클린룸 원칙: 이 명세는 `ee/` 내용을 보지 않고 작성했다. 계약은 **비-ee 소비자 코드의 호출부 시그니처**, 공용 승인 모듈(`services/approval-policy`), 공개 DB 스키마(`db/schemas`, 마이그레이션)에서만 도출한다. 이 세 곳에서 확인되지 않는 것은 "미확인"으로 두고 CE 자체 규칙을 정의한다.

## 1. 배경과 목표

시크릿 변경 승인은 "정책이 지배하는 폴더(환경+경로)에서 비밀을 만들거나 고치거나 지우거나 옮기면, 변경이 바로 적용되지 않고 승인 요청이 되어 승인자가 검토한 뒤 병합해야 적용된다"는 기능이다. 지금 이 기능은 `ee/`의 정책 서비스와 요청 서비스가 제공하며, 비-ee 코드 약 10곳이 이를 직접 import한다. CE는 `ee/`를 쓰지 않으므로 **같은 소비자 계약을 만족하는 CE 소유 구현**으로 교체한다.

목표:
1. 소비자 파일은 import 경로와 주입 대상만 바꾸고 동작 로직은 가능한 한 그대로 둔다.
2. 정책, 요청, 단계, 승인 이력은 공용 승인 모듈(`approval_policies`, `approval_requests` 등)을 재사용한다. 별도 승인 엔진을 만들지 않는다(루트 `AGENTS.md`의 Approvals 규칙).
3. 변경 내용(커밋) 저장은 기존 테이블 `secret_approval_requests_secrets_v2`와 태그 테이블을 재사용한다(OQ-022 결정).
4. 우회는 정책의 `bypassers`와 `bypassForMachineIdentities`로만 허용한다(결정 B). 하드 정책은 우회 불가.

비목표: 레거시 `secret_approval_policies*` 테이블 호환(이미 `20261014120100_migrate-secret-approval-policies-to-global` 마이그레이션이 공용 모델로 옮김), 시크릿 승인 요청 Slack 버튼(공용 모듈 기능을 따름), Terraform 호환(OQ-021 보류).

## 2. 정책 타입과 데이터 모델

- `ApprovalPolicyType.CeSecretChange = "ce-secret-change"` (구현됨). `approval_policies.type`은 문자열이라 마이그레이션 불필요. `ee`의 `secret-change` 타입과 공존하며 CE 배선은 `ce-secret-change`만 쓴다.
- 환경·경로 바인딩: `approval_policy_secret_environments(policyId, envId, secretPath)` 재사용(구현됨, `findPoliciesByEnvIdAndType`). 한 정책이 여러 환경에 같은 경로 패턴으로 묶인다. 정책 `conditions`는 `{}`.
- 정책 `constraints`(구현됨, `SecretChangeCePolicyConstraintsSchema`):

| 필드 | 기본값 | 의미 |
| --- | --- | --- |
| `allowedSelfApprovals` | false | 요청자가 자기 요청을 승인할 수 있는지 |
| `enforceOnSecretImports` | false | 정책이 지배하는 폴더에 같은 프로젝트의 직접 읽기 임포트를 만들 수 없게 함 |
| `bypassForMachineIdentities` | false | 머신 아이덴티티의 쓰기는 요청 없이 직접 적용 |

- 승인 단계와 승인자, `bypassers`, `enforcementLevel`(hard/soft)은 공용 모델의 `approval_policy_steps`, `approval_policy_step_approvers`, `approval_policy_bypassers`를 쓴다.
- 요청: 공용 `approval_requests`에 `type = "ce-secret-change"`, `requestData`는 CE 타입 `TSecretChangeCeRequestData`(아래 3절). 변경 커밋은 `secret_approval_requests_secrets_v2.requestId`로 연결한다.
- **저장 구조(확인 완료, 2026-12-11)**: 마이그레이션 `20261014120100`이 확정한다. 시크릿 변경 요청은 공용 `approval_requests`(요청, 단계, 승인)에 더해 확장 테이블 `secret_change_requests`(`approvalRequestId`, `folderId`, `slug`, `hasMerged`, `conflicts`, `commitMessage`, `bypassReason`, `isReplicated`, `statusChangedByUserId`)를 가지며, 변경 커밋은 `secret_approval_requests_secrets_v2.secretChangeId`로 연결되고 태그는 `secret_approval_request_secret_tags_v2`에 둔다. `approval_requests.requestData`는 비어 있다(`{}`). 폴더는 `secret_change_requests.folderId`에 둔다(`scopeType/scopeId`는 쓰지 않음).

## 3. 요청 데이터 계약

`approval_requests.requestData`는 비어 있고(`TSecretChangeCeRequestData = {}`, `TApprovalRequestData` 유니온의 새 멤버), 아래 구조는 `secret_change_requests`와 커밋 행에 저장되는 **논리 모델**이다.

```
{
  folderId: uuid,
  environment: string(slug),
  secretPath: string,
  commits: [{
    op: "create" | "update" | "delete",
    key: string,
    secretId?: uuid,          // update/delete 필수
    secretVersion?: uuid,     // update/delete 필수(충돌 감지용)
    encryptedValue?, encryptedComment?, skipMultilineEncoding?,
    metadata?, secretMetadata?, reminderNote?, reminderRepeatDays?,
    tagIds?: uuid[],
    internalMetadata?: { type: "move-secret", payload: { source: { secretPath, environment } } }
  }],
  commitMessage?: string
}
```

- 값은 항상 조직 KMS로 암호화된 상태로 저장한다(평문을 요청에 두지 않음). 승인자 화면의 값 노출은 `secrets:read-value` 권한이 있을 때만 복호화한다(없으면 마스킹).
- `TApprovalRequestData` 유니온에서 `ee` 타입 import를 걷어내지는 않는다. CE 멤버만 추가한다(`ee/` 비수정 원칙). 유니온이 `ee` 파일을 계속 import하는 것은 알려진 잔존 결합이며 OQ에 기록한다.

## 4. 소비자 계약(교체 대상)

비-ee 소비자가 호출하는 표면만 CE가 같은 이름으로 제공한다. 반환 형태는 호출부에서 쓰는 필드로 정의하고, 모르는 필드는 만들지 않는다.

### 4.1 정책 서비스 `secretChangeCePolicyService` (1단계 완료)

| 메서드 | 소비자 | 상태 |
| --- | --- | --- |
| `getSecretApprovalPolicy(projectId, envSlug, secretPath, tx?)` | `secret`, `secret-v2-bridge`, `secret-import` | 구현됨 |
| `getSecretApprovalPolicyByPaths(projectId, envSlug, paths[], tx?)` → `Map<path, policy|null>` | `secret`(배치), `secret-folder-fns` | 구현됨(환경 단위) |
| `getSecretApprovalPolicyOfFolder(...)` | `deprecated-secret-router`(v3) | **미구현** — 호출부 인자 확인 후 추가 |
| `shouldApplyCePolicy(policy, actorType)` | 모든 쓰기 경로 | 구현됨(`secret-change-ce-fns.ts`) |

- 경로 매칭은 secret-access와 같은 규칙(`resolveSecretAccessPolicyForPath`: 같은 경로 > 긴 고정 접두사 > 더 좁은 글롭 > 생성 시각 > id)을 쓴다.
- 읽기 전용 호출은 `tx`를 받아 같은 트랜잭션에서 읽는다(풀 고갈 방지, `CODE_QUALITY.md`).

### 4.2 요청 서비스 `secretChangeCeRequestService` (미구현)

| 메서드 | 소비자 | 의미 |
| --- | --- | --- |
| `generateSecretApprovalRequestV2Bridge({policy, secretPath, environment, projectId, actor, data})` | `secret-service` 7곳 | 비밀 CRUD 입력(`data[create|update|delete]`)을 커밋 목록으로 바꿔 요청 생성. 반환은 소비자가 응답에 쓰는 `{ approval }`(요청 id, slug 등, 정확한 필드는 호출부에서 확정) |
| `createSecretApprovalRequestV2Bridge({policy, folderId, actor, actorId, commits}, tx)` | `secret-v2-bridge-fns`(이동 등) | 이미 만든 커밋 목록으로 요청 생성(트랜잭션 합류) |
| `createSecretApprovalSideEffects({secretApprovalRequest:{id,policyId,commits}, projectId, environment, secretPath, ...})` | `external-migration-queue` | 요청 생성 후 알림, 웹훅, 감사 로그 |
| `findFolderIdsWithOpenRequests(folderIds, tx)` → `string[]` | `secret-folder-service` | 열린 요청이 있는 폴더 판별(폴더 삭제/이동 차단) |

- 요청 생성 규칙:
  - 같은 폴더에서 같은 키를 건드리는 열린 요청과 충돌하면 충돌 목록(`conflicts`)을 기록하고, 병합 시점에 다시 검사한다.
  - `update`/`delete` 커밋은 `secretVersion`이 현재 최신 버전과 같을 때만 병합된다(아니면 충돌).
  - 요청자가 머신 아이덴티티이고 정책이 `bypassForMachineIdentities`면 요청을 만들지 않는다(`shouldApplyCePolicy`가 이미 거름). 그 외 머신 아이덴티티가 요청자인 경우 `machineIdentityId`에 기록하고 자동 승인(auto-approval)은 허용하지 않는다(루트 `AGENTS.md`).
- 승인/거부/취소: 공용 `approvalPolicyService.approveRequest/rejectRequest/cancelRequest`를 쓴다. CE 요청 서비스는 비밀 쓰기에만 관여한다.
- **병합(merge)**: 새 공용 규칙이 아니라 CE 요청 서비스의 `mergeSecretChangeRequest`. 요청이 `approved`일 때 **요청자 또는 `secret-approval-request:merge` 권한자**가 실행하고, 한 트랜잭션에서 (1) 충돌 재검사 (2) 커밋 적용(`fnSecretBulkInsert/Update/Delete` 재사용, 폴더 커밋·버전 기록 포함) (3) 상태를 `merged`로 전환(`hasMerged = true`) (4) 감사 로그와 웹훅. 하드 정책의 승인 우회는 불가, 소프트 정책은 `bypassers`만 `breakGlass`로 병합 가능하며 사유 필수(`bypassReason`).
- **만료/취소 정리**: 열린 요청의 만료는 공용 `expireOverdueRequests`가 맡는다. 폴더나 환경이 삭제되면 `reapScope`로 요청을 닫는다.

### 4.3 기타 계약

- `RequestState`(webhook): CE는 `Open`/`Closed` 두 값만 쓴다. 공용 요청 상태를 이 둘로 매핑한다(`pending`→Open, `approved` 후 `merged`/`rejected`/`cancelled`/`expired`→Closed).
- 임포트 강제: `enforceOnSecretImports`가 켜진 정책 아래에서 `secret-import`의 `createImport`와 `updateImport`(출처 변경)는 직접 읽기 임포트를 400으로 거절한다. 같은 폴더 이름 변경이 정책 경계를 넘는 경우도 거절한다(`secret-folder-fns`의 정책 조회 사용). 이미 있는 임포트는 변환하지 않고 목록만 제공한다.

## 5. API

공용 모듈 경로를 우선한다.

| 용도 | 경로 | 비고 |
| --- | --- | --- |
| 정책 CRUD | `/api/v1/ce/secret-change/projects/:projectId/policies`, `/policies/:policyId` | secret-access와 같은 방식(환경 바인딩은 CE 라우트만 쓰기). 공용 `/approval-policies/ce-secret-change` 정책 CRUD는 끈다 |
| 요청 목록/상세 | 공용 `/api/v1/approval-policies/ce-secret-change/requests` | 읽기용 응답 스키마에 `commits`(마스킹 규칙 적용) 포함 |
| 승인/거부/취소 | 공용 `.../requests/:requestId/{approve,reject,cancel}` | |
| 병합 | `POST /api/v1/ce/secret-change/requests/:requestId/merge` | 바디 `{ bypassReason? }` |
| 열린 요청 폴더 조회 | 소비자 내부 용도(공개 API 아님) | |

- v1과 v4 양쪽에 등록한다(기존 CE 라우터 방식). 모든 입력은 길이와 개수를 제한한다(`commits` 최대 100, 키 길이 등 기존 비밀 입력 상한과 동일).
- 감사 로그: 요청 생성, 승인, 거부, 병합, 우회 병합, 취소를 `Recorder`로 기록한다. 이벤트 필드는 관리자가 읽을 수 있게 정책 이름, 환경, 경로, 키 목록(값 제외)을 둔다.

## 6. 보안 요구사항

- 요청과 응답 어디에도 비밀 **평문**을 두지 않는다(값은 KMS 암호문, 승인자 응답은 권한 있을 때만 복호화).
- 요청자가 자기 요청을 승인하는 것은 `allowedSelfApprovals`일 때만.
- 승인자는 공용 모듈의 활성 멤버십 검사를 따른다. 병합 시점에 요청자가 삭제됐거나 프로젝트 멤버가 아니면 병합을 거절하고 요청을 닫는다.
- 병합 경쟁(두 사람이 동시에 병합)은 요청 행 잠금으로 직렬화한다. 잠금 순서는 공용 모듈과 같다(승인 요청 → 폴더).
- 정책 우회 경로가 코드에 하나뿐이도록 `shouldApplyCePolicy`와 `bypassers`만 쓴다. 각 쓰기 경로가 따로 판단하지 않는다.

## 7. 구현 단계와 완료 기준

| 단계 | 내용 | 완료 기준 | 상태 |
| --- | --- | --- | --- |
| P1 | 정책 타입, 환경 바인딩 조회, `shouldApplyCePolicy` | 단위 테스트 4건 | **완료** (`fee4683e9b`) |
| P2 | 저장 구조 확정, `TSecretChangeCeRequestData`, 유니온 추가, 요청 생성(`createRequest`: 커밋 검증, 요청자 해석, 공용 요청 생성, 커밋과 태그 저장)과 `findFolderIdsWithOpenRequests` | 요청 생성 4건 + 기존 승인 모듈 테스트 통과 | **부분 완료**: 생성과 폴더 조회 완료. 충돌 기록, 소비자 어댑터(`generate...Bridge`의 입력 변환), `createSecretApprovalSideEffects`는 P4와 함께 |
| P3 | 병합(`secretChangeCeMergeService.merge`): 요청 행 잠금, 권한, 승인 상태와 중복 병합 검사, 버전 충돌 기록과 거절, 커밋 적용, `hasMerged` 전환. 우회는 공용 break-glass가 요청을 `approved`로 만든 뒤 같은 병합을 거친다 | 병합 5건 | **부분 완료**: 병합 흐름과 충돌 처리 완료적용기 `secretChangeCeApplyCommitsFactory`(`fnSecretBulkInsert/Update/Delete` 연결, 폴더 크기 지연 검사, 3건 테스트)까지 완료. 만료/정리와 실제 배선은 P4에서 |
| P4 | 소비자 import 교체, `routes/index.ts` 배선(`ee` 서비스 대신 CE 서비스), 기존 소비자 테스트 갱신 | `src/services`, `src/server` 단위 테스트 통과(기존 SAML 라우트 수 1건 제외) | **부분 완료**: `secret`, `secret-v2-bridge`, `secret-folder`, `secret-import`, `external-migration`이 CE 퍼사드(`secretChangeCeService`)를 쓴다. 남음: `fastify.d.ts`/라우터의 `services.secretChangePolicy`(v3 deprecated 라우터), 자동 승인 카탈로그 라우트, 기존 정책·요청 데이터 이관(아래 9절), 병합과 요청 조회 라우트(P5) |
| P5 | CE 라우트(정책, 병합), `getSecretApprovalPolicyOfFolder`와 v3 deprecated 라우터 | 라우터 등록 테스트 | 미착수 |
| P6 | v3/v4 프런트엔드: 정책 편집기, 요청 목록과 상세(커밋 diff, 승인/거부/병합), `useV4Adapter` 도메인 갱신(`contract`, `live`, `demo`) | `make reviewable-ui` | 미착수 |
| P7 | 레거시 `accessApprovalCe` 제거 마이그레이션(`ce_approval_*`, `ce_access_grants` 삭제, OQ-010 결정) | 마이그레이션 up/down 테스트 | 미착수 |

각 단계는 테스트 우선으로 진행하고 단계마다 커밋한다. 자체 호스팅에 영향이 있으면(P4의 승인 경로 교체, P7의 데이터 삭제) `upgrade-impact/changes/*.yaml` 조각을 추가한다.

## 8. 미확인과 위험

- `ee/`의 현재 요청 응답 형식을 클라이언트(공식 CLI, 프런트엔드)가 어디까지 의존하는지는 확인하지 않았다. 공개 API 문서와 프런트엔드 훅(`frontend/src/hooks/api/secretApprovalRequest`)을 기준으로 필드를 정하고, 어긋나면 그 필드만 보완한다.
- `TApprovalRequestData` 유니온과 `ee` 비밀 변경 구현이 공존하는 동안, 같은 폴더에 두 타입 정책이 있으면 CE 배선은 `ce-secret-change`만 본다. 기존 `ee` 타입 정책 데이터를 `ce-secret-change`로 옮길지는 미결정(OQ 신규 항목으로 등록).
- 병합은 비밀 쓰기 파이프라인(버전, 폴더 커밋, 이벤트, 참조 갱신)을 모두 거쳐야 하므로 P3가 가장 큰 위험이다. 기존 `secret-v2-bridge` 함수 재사용 범위를 P3 시작 시 먼저 확정한다.

## 9. 기존 `secret-change` 데이터 이관 (권장안)

- 배경: 마이그레이션 `20261014120100`이 레거시 정책을 이미 공용 모델(`approval_policies`, `approval_requests`, `secret_change_requests`)에 `secret-change` 타입으로 옮겨 두었고, 정책 제약 모양(`allowedSelfApprovals`, `enforceOnSecretImports`)과 `bypassForMachineIdentities` 컬럼은 CE 정책과 같다. 따라서 **새 테이블이나 변환 코드가 필요 없고 타입 문자열만 바꾸면 된다**.
- 권장: 일회성 데이터 마이그레이션 하나로 `approval_policies.type`과 `approval_requests.type`의 `secret-change`를 `ce-secret-change`로 바꾼다.
  - 열린 요청(`status = 'open'`)은 공용 승인 흐름이 `pending`만 승인하므로 `pending`으로, 닫힌 요청(`close`)은 병합 여부에 따라 `approved`(병합됨) 또는 `cancelled`로 옮긴다. 이미 쌓인 승인 이력(`approval_request_steps`, 승인자 행)은 그대로 둔다.
  - `down`은 `ce-secret-change`를 `secret-change`로 되돌리되 상태 변환은 되돌리지 않는다(복구 불가능한 부분은 `upgrade-impact`에 명시).
  - 배포 전에 CE 배선으로 먼저 전환하면 기존 정책이 쓰기를 막지 못하므로, **배선 전환과 이관은 같은 릴리스에 함께** 나간다.
- 대안과 기각 이유: (a) 두 타입 공존(ee 타입 정책은 ee 서비스, 새 정책은 CE)은 같은 폴더에 두 정책이 생겨 어느 쪽도 강제되지 않을 수 있어 기각. (b) 이관하지 않고 새로 만들게 하기는 정책 우회 공백이 생겨 기각.
- 자체 호스팅 영향이 있으므로(`known-issue`/`database`) `upgrade-impact/changes/ce-secret-change-policy-migration.yaml` 조각을 이관 마이그레이션과 같은 변경에 추가한다.

## 10. 미적용 항목(후속 갱신 목록)

1. ~~v3 deprecated 라우터와 `fastify.d.ts` 전환~~ **완료**: 라우터 6곳이 `services.secretChangeCe`를 쓴다. `services.secretChangePolicy`/`secretChangeRequest`는 `ee` 타입 자동 승인 카탈로그 라우트만 쓴다.
2. 자동 승인 카탈로그: **CE 시크릿 변경 승인에서는 지원하지 않기로 한다**(조건 목록은 정책의 승인자와 우회자로만 구성). 기존 `secret-change` 카탈로그 라우트는 `ee` 타입용으로 남는다.
3. ~~정책 CRUD, 병합, 요청 조회 라우트~~ **완료**: `/api/v1|v4/ce/secret-change/projects/:projectId/policies`, `/policies/:policyId`, `/requests/:requestId/merge`. 병합 권한은 요청자 본인 또는 프로젝트 `SecretApproval` 편집 권한자이다. 요청 목록과 상세, 승인, 거부, 취소는 공용 `/api/v1/approval-policies/ce-secret-change/...`. 감사 로그 이벤트(`Recorder`)는 **남음**. 요청 상세에 커밋(마스킹된 값) 포함도 남음(P6와 함께).
4. ~~트랜잭션 합류 경로의 알림 시점~~ **완료**: 호출자 트랜잭션이 커밋된 뒤에만 승인자에게 알린다(`notifyAfterCommit`, 롤백되면 알리지 않음).
5. ~~하드 정책 직접 쓰기 거절 이전~~ **완료**: `secret-v2-bridge-service`가 CE 정책 조회로 거절하고 레거시 `accessApprovalCe` 의존을 제거했다. 판단은 `isBlockedByHardPolicy`로 분리해 단위 테스트했다.
6. ~~요청 생성 시 검증~~ **부분 완료**: 비밀 검증 규칙(`secretValidationRuleService`)은 요청 생성 시 적용한다. 비밀 스캔(`scanSecretPolicyViolations`)은 `ee` 모듈이라 CE 구현에서 제외하고, 참조 검증(`$validateSecretReferences`)은 병합 시점 적용 여부를 **남김**.
7. ~~마이그레이션 실DB 검증~~ **완료**: 임시 Postgres 16에서 필요한 컬럼만 가진 테이블로 `up`/`down`을 실행해 확인했다(열린 요청 `pending`, 병합된 닫힌 요청 `approved`, 병합 안 된 닫힌 요청 `cancelled`, 다른 타입은 그대로, `down`은 타입만 복구). 전체 체인(701개, 최신 두 개 포함)도 빈 Postgres 16에서 `migrate:latest`로 적용했고, 최신 두 개를 `migrate:down` 후 다시 적용해 확인했다.
8. **의도적으로 유지**: `webhook-fns.ts`의 `RequestState`, 승인 모듈 유니온의 `TSecretChangeRequestData`, `routes/index.ts`의 `ee` 팩토리 임포트는 레거시 `secret-change` 타입(자동 승인 카탈로그 라우트)이 아직 등록되어 있어 남긴다. `ee/` 내용을 열지 않는 규칙 때문에 값 확인 없이 대체하지 않는다.
9. **부분 완료**: 승인 화면(`CeApprovalWorkflowsSection`)을 새 엔드포인트(`/ce/secret-access`, `/ce/secret-change`, 공용 `/approval-policies/<type>/requests`)로 옮겼다. v3와 v4 `SecretApprovalsPage`가 같은 컴포넌트를 쓰므로 둘 다 반영된다. `hooks/api/accessApprovalCe`는 조직 추가 권한(`OrgCeGroupsSection`)이 아직 쓴다. 레거시 `accessApprovalCe` 서비스, 라우트, 만료 크론을 제거하고 `ce_approval_*`와 `ce_access_grants`를 삭제하는 마이그레이션(`20261211110000`)을 추가했다. 조직 추가 권한만 `orgAdditionalPrivilegeCe`로 남겼다. 요청 상세는 `GET /ce/secret-change/requests/:requestId`가 커밋(키, 작업, 태그, 값 존재 여부)만 돌려주고 값은 내보내지 않으며, 화면이 이를 표시한다. **남음**: v4 `useV4Adapter` 도메인 계약.

