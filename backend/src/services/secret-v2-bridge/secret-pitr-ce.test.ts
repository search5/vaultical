import { describe, expect, it, vi } from "vitest";

import { TActorContext } from "@app/domains/lib/actor-context";

import { secretVersionCeServiceFactory } from "./secret-version-ce-service";

const actor = { principal: { type: "user", id: "user-1" }, org: { id: "org-1" } } as unknown as TActorContext;
const COMMIT_ID = "00000000-0000-4000-8000-0000000000c1";

const build = (opts: { canMutate?: boolean } = {}) => {
  const assert = vi.fn(() => {
    if (opts.canMutate === false) throw new Error("denied");
  });
  const folderCommitService = {
    getCommitsForFolder: vi.fn().mockResolvedValue({ commits: [{ id: "c1" }], total: 1, hasMore: false }),
    getCommitAuthorsForFolder: vi.fn().mockResolvedValue([{ actorId: "u", name: "A" }]),
    getCommitChanges: vi.fn().mockResolvedValue({
      id: COMMIT_ID,
      folderId: "f1",
      envId: "env1",
      changes: [{ id: "ch" }],
      isLatest: false
    }),
    getLatestCommit: vi.fn().mockResolvedValue({ id: "latest" }),
    compareFolderStates: vi.fn().mockResolvedValue([{ id: "d1" }, { id: "d2" }]),
    applyFolderStateDifferences: vi.fn().mockResolvedValue({ totalChanges: 2 }),
    deepRollbackFolder: vi.fn().mockResolvedValue({ affectedFolderIds: ["f1", "f2", "f3"] }),
    revertCommitChanges: vi.fn().mockResolvedValue({ success: true, changesReverted: 4 })
  };
  const service = secretVersionCeServiceFactory({
    secretDAL: {} as never,
    folderDAL: {
      findSecretPathByFolderIds: vi.fn().mockResolvedValue([{ environmentSlug: "dev", path: "/app" }])
    } as never,
    secretVersionDAL: {} as never,
    secretVersionRetentionDAL: {} as never,
    kmsDataKeyService: {} as never,
    secretsPermissionService: {
      getSecretsPermission: vi.fn().mockResolvedValue({ permission: { assert, can: vi.fn() } })
    } as never,
    projectPermissionService: {} as never,
    emitPolicyChanged: vi.fn(),
    secretService: {} as never,
    folderCommitService: folderCommitService as never
  });
  return { service, folderCommitService, assert };
};

describe("PITR delegates to the upstream folder commit service", () => {
  it("lists commits through getCommitsForFolder with search, sort and author filter", async () => {
    const { service, folderCommitService } = build();
    const result = await service.listPitrCommits({
      actor,
      projectId: "p1",
      envSlug: "dev",
      secretPath: "/app",
      limit: 10,
      offset: 5,
      search: "db",
      sort: "asc",
      authorFilter: { actorId: "u1", actorType: "user" }
    });
    expect(folderCommitService.getCommitsForFolder).toHaveBeenCalledWith({
      actor,
      projectId: "p1",
      environment: "dev",
      path: "/app",
      offset: 5,
      limit: 10,
      search: "db",
      sort: "asc",
      authorFilter: { actorId: "u1", actorType: "user" }
    });
    expect(result).toMatchObject({ total: 1 });
  });

  it("lists commit authors for the filter", async () => {
    const { service, folderCommitService } = build();
    await service.listPitrAuthors({ actor, projectId: "p1", envSlug: "dev", secretPath: "/app" });
    expect(folderCommitService.getCommitAuthorsForFolder).toHaveBeenCalledWith({
      actor,
      projectId: "p1",
      environment: "dev",
      path: "/app"
    });
  });

  it("returns the commit with its changes", async () => {
    const { service, folderCommitService } = build();
    const detail = await service.getPitrCommitDetail({ actor, projectId: "p1", commitId: COMMIT_ID });
    expect(folderCommitService.getCommitChanges).toHaveBeenCalledWith({ actor, projectId: "p1", commitId: COMMIT_ID });
    expect(detail.changes).toHaveLength(1);
  });

  it("rolls a folder back to a commit by applying the difference from the latest commit", async () => {
    const { service, folderCommitService, assert } = build();
    const result = await service.rollbackPitrCommit({
      actor,
      projectId: "p1",
      commitId: COMMIT_ID,
      message: "undo"
    });
    expect(assert).toHaveBeenCalledTimes(3);
    expect(folderCommitService.compareFolderStates).toHaveBeenCalledWith({
      currentCommitId: "latest",
      targetCommitId: COMMIT_ID
    });
    expect(folderCommitService.applyFolderStateDifferences).toHaveBeenCalledWith(
      expect.objectContaining({ folderId: "f1", projectId: "p1", differences: [{ id: "d1" }, { id: "d2" }] })
    );
    expect(result).toMatchObject({ restoredCount: 2, envSlug: "dev", secretPath: "/app", scope: "folder" });
  });

  it("rolls the whole environment tree back when the scope is environment_recursive", async () => {
    const { service, folderCommitService } = build();
    const result = await service.rollbackPitrCommit({
      actor,
      projectId: "p1",
      commitId: COMMIT_ID,
      scope: "environment_recursive"
    });
    expect(folderCommitService.deepRollbackFolder).toHaveBeenCalledWith(
      COMMIT_ID,
      "env1",
      "user-1",
      "user",
      "p1",
      undefined
    );
    expect(folderCommitService.applyFolderStateDifferences).not.toHaveBeenCalled();
    expect(result.restoredCount).toBe(3);
  });

  it("reverts only the changes of one commit in revert_commit mode", async () => {
    const { service, folderCommitService } = build();
    const result = await service.rollbackPitrCommit({
      actor,
      projectId: "p1",
      commitId: COMMIT_ID,
      mode: "revert_commit"
    });
    expect(folderCommitService.revertCommitChanges).toHaveBeenCalledWith({
      commitId: COMMIT_ID,
      actor,
      projectId: "p1",
      message: undefined
    });
    expect(result.restoredCount).toBe(4);
  });

  it("changes nothing when the secret permissions are missing", async () => {
    const { service, folderCommitService } = build({ canMutate: false });
    await expect(service.rollbackPitrCommit({ actor, projectId: "p1", commitId: COMMIT_ID })).rejects.toThrow(/denied/);
    expect(folderCommitService.applyFolderStateDifferences).not.toHaveBeenCalled();
    expect(folderCommitService.deepRollbackFolder).not.toHaveBeenCalled();
    expect(folderCommitService.revertCommitChanges).not.toHaveBeenCalled();
  });
});
