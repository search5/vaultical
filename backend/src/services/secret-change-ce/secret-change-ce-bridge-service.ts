import { Knex } from "knex";

import { SecretType } from "@app/db/schemas";
import { TActorContext } from "@app/domains/lib/actor-context";
import { TKmsDataKeyService } from "@app/domains/platform/kms-core/ce/module";
import { ProjectPermissionSecretActions, ProjectPermissionSub } from "@app/domains/platform/projects/ce/module";
import { TSecretsPermissionService } from "@app/domains/secrets-manager/secrets/ce/module";
import { BadRequestError, NotFoundError } from "@app/lib/errors";
import { setKnexStringValue } from "@app/lib/knex/select";
import { TSecretFolderDALFactory } from "@app/services/secret-folder/secret-folder-dal";
import { TSecretTagDALFactory } from "@app/services/secret-tag/secret-tag-dal";
import { TSecretV2BridgeDALFactory } from "@app/services/secret-v2-bridge/secret-v2-bridge-dal";
import { SecretUpdateMode } from "@app/services/secret-v2-bridge/secret-v2-bridge-types";
import { TSecretVersionV2DALFactory } from "@app/services/secret-v2-bridge/secret-version-dal";
import { prepareSecretWriteCiphers } from "@app/services/secret-v2-bridge/secret-write-cipher-fns";
import {
  describeSecretValidationFailures,
  SecretValidationError
} from "@app/services/secret-validation-rule/secret-validation-rule-errors";
import { TSecretValidationRuleServiceFactory } from "@app/services/secret-validation-rule/secret-validation-rule-service";

import { notifyAfterCommit } from "./secret-change-ce-notify-fns";
import { TSecretChangeCeRequestService } from "./secret-change-ce-request-service";
import { buildSecretChangeApprovalResponse } from "./secret-change-ce-response-fns";
import { SecretChangeCeOperation, TSecretChangeCeCommit, TSecretChangeCePolicy } from "./secret-change-ce-types";

type TSecretInput = {
  secretKey: string;
  newSecretName?: string;
  secretValue?: string;
  secretComment?: string;
  skipMultilineEncoding?: boolean | null;
  tagIds?: string[];
  metadata?: unknown;
  secretMetadata?: { key: string; value: string; isEncrypted?: boolean }[];
};

type TDep = {
  secretsPermissionService: Pick<TSecretsPermissionService, "getSecretsPermission">;
  kmsDataKeyService: TKmsDataKeyService;
  folderDAL: Pick<TSecretFolderDALFactory, "findBySecretPath">;
  secretDAL: Pick<TSecretV2BridgeDALFactory, "find" | "transaction">;
  secretVersionDAL: Pick<TSecretVersionV2DALFactory, "findLatestVersionMany">;
  secretTagDAL: Pick<TSecretTagDALFactory, "find">;
  requestService: Pick<TSecretChangeCeRequestService, "createRequest">;
  secretValidationRuleService: Pick<TSecretValidationRuleServiceFactory, "validateSecrets">;
};

export type TSecretChangeCeBridgeService = ReturnType<typeof secretChangeCeBridgeServiceFactory>;

export const secretChangeCeBridgeServiceFactory = ({
  secretsPermissionService,
  kmsDataKeyService,
  folderDAL,
  secretDAL,
  secretVersionDAL,
  secretTagDAL,
  requestService,
  secretValidationRuleService
}: TDep) => {
  const generateSecretApprovalRequestV2Bridge = async ({
    policy,
    secretPath,
    environment,
    projectId,
    actor,
    data,
    commitMessage,
    folder: knownFolder,
    trx,
    updateMode
  }: {
    policy: Pick<TSecretChangeCePolicy, "id">;
    secretPath: string;
    environment: string;
    projectId: string;
    actor: TActorContext;
    data: Partial<Record<SecretChangeCeOperation, TSecretInput[]>>;
    commitMessage?: string | null;
    folder?: { id: string; envId: string };
    trx?: Knex;
    skipPostProcessing?: boolean;
    updateMode?: SecretUpdateMode;
  }) => {
    const { permission } = await secretsPermissionService.getSecretsPermission({ actor, projectId });

    const folder = knownFolder ?? (await folderDAL.findBySecretPath(projectId, environment, secretPath));
    if (!folder) {
      throw new NotFoundError({
        message: `Folder with path '${secretPath}' in environment with slug '${environment}' not found`
      });
    }

    const requestedUpdates = data[SecretChangeCeOperation.Update] ?? [];
    const deletes = data[SecretChangeCeOperation.Delete] ?? [];

    const keys = [
      ...new Set(
        [...(data[SecretChangeCeOperation.Create] ?? []), ...requestedUpdates, ...deletes].map(
          ({ secretKey }) => secretKey
        )
      )
    ];
    const existing = keys.length
      ? await secretDAL.find({ folderId: folder.id, type: SecretType.Shared, $in: { key: keys } }, { tx: trx })
      : [];
    const existingByKey = new Map(existing.map((secret) => [secret.key, secret]));

    const isMissing = (input: TSecretInput) => !existingByKey.has(input.secretKey);
    const updates =
      updateMode === SecretUpdateMode.Ignore
        ? requestedUpdates.filter((input) => !isMissing(input))
        : requestedUpdates.filter((input) => updateMode !== SecretUpdateMode.Upsert || !isMissing(input));
    const upserts = updateMode === SecretUpdateMode.Upsert ? requestedUpdates.filter(isMissing) : [];
    const creates = [...(data[SecretChangeCeOperation.Create] ?? []), ...upserts];

    const tagIds = [...new Set([...creates, ...updates].flatMap((input) => input.tagIds ?? []))];
    const tags = tagIds.length ? await secretTagDAL.find({ projectId, $in: { id: tagIds } }) : [];
    if (tags.length !== tagIds.length) {
      throw new NotFoundError({ message: "One of the tags on this change was not found" });
    }
    const tagSlugById = new Map(tags.map((tag) => [tag.id, tag.slug]));

    const assertAllowed = (action: ProjectPermissionSecretActions, input: TSecretInput) =>
      permission.assert({
        action,
        subject: ProjectPermissionSub.Secrets,
        fields: {
          environment,
          secretPath,
          secretName: input.secretKey,
          secretTags: (input.tagIds ?? []).map((id) => tagSlugById.get(id) as string)
        }
      });

    const { secretManager } = await prepareSecretWriteCiphers({ kmsDataKeyService, projectId, orgId: actor.org.id });
    const encrypt = (value: string) => secretManager.encryptor({ plainText: Buffer.from(value) }).cipherTextBlob;
    const metadataOf = (input: TSecretInput) =>
      input.secretMetadata?.map(({ key, value, isEncrypted }) =>
        isEncrypted ? { key, encryptedValue: encrypt(value) } : { key, value }
      );

    const needLatest = [...updates, ...deletes]
      .map(({ secretKey }) => existingByKey.get(secretKey)?.id)
      .filter(Boolean) as string[];
    const latest = needLatest.length ? await secretVersionDAL.findLatestVersionMany(folder.id, needLatest) : {};

    const mustExist = (input: TSecretInput) => {
      const secret = existingByKey.get(input.secretKey);
      if (!secret) throw new NotFoundError({ message: `Secret '${input.secretKey}' not found in '${secretPath}'` });
      return secret;
    };

    const commits: TSecretChangeCeCommit[] = [
      ...creates.map((input) => {
        if (existingByKey.has(input.secretKey)) {
          throw new BadRequestError({
            message: `Secret '${input.secretKey}' already exists in path '${secretPath}' of environment '${environment}'`
          });
        }
        assertAllowed(ProjectPermissionSecretActions.Create, input);
        return {
          op: SecretChangeCeOperation.Create,
          key: input.secretKey,
          encryptedValue: input.secretValue ? encrypt(input.secretValue) : undefined,
          encryptedComment: setKnexStringValue(input.secretComment, encrypt),
          skipMultilineEncoding: input.skipMultilineEncoding,
          secretMetadata: metadataOf(input),
          tagIds: input.tagIds
        };
      }),
      ...updates.map((input) => {
        const secret = mustExist(input);
        assertAllowed(ProjectPermissionSecretActions.Edit, input);
        return {
          op: SecretChangeCeOperation.Update,
          key: input.newSecretName ?? input.secretKey,
          secretId: secret.id,
          secretVersion: latest[secret.id]?.id,
          encryptedValue: input.secretValue === undefined ? undefined : encrypt(input.secretValue),
          encryptedComment: setKnexStringValue(input.secretComment, encrypt),
          skipMultilineEncoding: input.skipMultilineEncoding,
          secretMetadata: metadataOf(input),
          tagIds: input.tagIds
        };
      }),
      ...deletes.map((input) => {
        const secret = mustExist(input);
        assertAllowed(ProjectPermissionSecretActions.Delete, input);
        return {
          op: SecretChangeCeOperation.Delete,
          key: input.secretKey,
          secretId: secret.id,
          secretVersion: latest[secret.id]?.id
        };
      })
    ];

    if (!commits.length) throw new BadRequestError({ message: "Empty commits" });

    const toValidate = [...creates, ...updates]
      .filter((input) => input.secretValue !== undefined)
      .map((input) => ({
        key: input.newSecretName ?? input.secretKey,
        value: input.secretValue,
        secretId: existingByKey.get(input.secretKey)?.id
      }));
    if (toValidate.length) {
      try {
        await secretValidationRuleService.validateSecrets(
          { projectId, environment, envId: folder.envId, secretPath, secrets: toValidate },
          trx
        );
      } catch (error) {
        if (!(error instanceof SecretValidationError)) throw error;
        throw new BadRequestError({
          message: describeSecretValidationFailures(error.failures, (failureEnvironment, failurePath) =>
            permission.can({
              action: ProjectPermissionSecretActions.DescribeSecret,
              subject: ProjectPermissionSub.Secrets,
              fields: { environment: failureEnvironment, secretPath: failurePath }
            })
          )
        });
      }
    }

    const open = (tx: Knex) =>
      requestService.createRequest(
        {
          policyId: policy.id,
          folderId: folder.id,
          actorType: actor.principal.type,
          actorId: actor.principal.id,
          commits,
          commitMessage
        },
        tx
      );
    const created = trx ? await open(trx) : await secretDAL.transaction(open);
    if (trx) await notifyAfterCommit(trx, created.notifyApprovers);
    else await created.notifyApprovers();

    return buildSecretChangeApprovalResponse({
      id: created.approvalRequestId,
      slug: created.slug,
      policyId: policy.id,
      folderId: folder.id,
      actorType: actor.principal.type,
      actorId: actor.principal.id,
      commitMessage,
      commits,
      commitIds: created.commitIds
    });
  };

  return { generateSecretApprovalRequestV2Bridge };
};
