import { useState } from "react";

import { createNotification } from "@app/components/notifications";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input
} from "@app/components/v3";
import { useProject, useUser } from "@app/context";
import type { Project } from "@app/hooks/api/projects/types";
import {
  type TSecretApprovalCeKind,
  useCreateSecretAccessCeRequest,
  useCreateSecretApprovalCePolicy,
  useDeleteSecretApprovalCePolicy,
  useMergeSecretChangeCeRequest,
  useReviewSecretApprovalCeRequest,
  useSecretChangeCeDetail,
  useSecretApprovalCePolicies,
  useSecretApprovalCeRequests
} from "@app/hooks/api/secretApprovalCe";

const KIND_LABEL: Record<TSecretApprovalCeKind, string> = {
  "secret-access": "Access Request",
  "ce-secret-change": "Change Approval"
};

const SecretChangeCommits = ({ requestId }: { requestId: string }) => {
  const { data } = useSecretChangeCeDetail(requestId, true);
  if (!data) return null;
  return (
    <div className="flex w-full flex-col gap-0.5 pl-2 text-muted" data-testid="ce-ap-commits">
      {data.commitMessage && <div>{data.commitMessage}</div>}
      {data.commits.map((commit) => (
        <div key={commit.id} className="flex items-center gap-2">
          <Badge variant={commit.op === "delete" ? "danger" : "neutral"}>{commit.op}</Badge>
          <span className="font-mono">{commit.key}</span>
          {commit.hasValue && <span>(value hidden)</span>}
        </div>
      ))}
    </div>
  );
};

const environmentSlugs = (environments: unknown[]) =>
  environments
    .map((environment) =>
      typeof environment === "string" ? environment : (environment as { slug: string }).slug
    )
    .join(", ");

const CeApprovalWorkflowsInner = ({ project }: { project: Project }) => {
  const projectId = project.id;
  const { user } = useUser();
  const environments = project.environments ?? [];

  const [kind, setKind] = useState<TSecretApprovalCeKind>("secret-access");
  const { data: policies = [] } = useSecretApprovalCePolicies(projectId, kind);
  const { data: requests = [] } = useSecretApprovalCeRequests(projectId, kind);
  const createPolicy = useCreateSecretApprovalCePolicy(projectId, kind);
  const deletePolicy = useDeleteSecretApprovalCePolicy(projectId, kind);
  const createAccessRequest = useCreateSecretAccessCeRequest(projectId);
  const reviewRequest = useReviewSecretApprovalCeRequest(projectId, kind);
  const mergeRequest = useMergeSecretChangeCeRequest(projectId);

  const [policyName, setPolicyName] = useState("");
  const [envSlug, setEnvSlug] = useState(environments[0]?.slug ?? "prod");
  const [secretPath, setSecretPath] = useState("/");
  const [allowSelf, setAllowSelf] = useState(true);
  const [justification, setJustification] = useState("");
  const [reviewComment, setReviewComment] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-approval-workflows-section">
      <CardHeader>
        <CardTitle>Access Requests &amp; Approval Workflows</CardTitle>
        <CardDescription>
          Define approval policies for sensitive environments, review access and change requests,
          and merge approved secret changes.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
        <select
          aria-label="Approval type"
          className="bg-mineshaft-800 w-48 rounded-md border border-border px-2 py-1.5 text-xs"
          value={kind}
          onChange={(e) => setKind(e.target.value as TSecretApprovalCeKind)}
        >
          <option value="secret-access">{KIND_LABEL["secret-access"]}</option>
          <option value="ce-secret-change">{KIND_LABEL["ce-secret-change"]}</option>
        </select>

        <div className="flex flex-col gap-2">
          <div className="text-xs font-semibold">Approval Policies</div>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              placeholder="Policy name (e.g. Prod Access Approval)"
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              className="w-60"
              data-testid="ce-ap-policy-name"
            />
            <Input
              placeholder="Environment slug (e.g. prod)"
              value={envSlug}
              onChange={(e) => setEnvSlug(e.target.value)}
              className="w-40"
            />
            <Input
              placeholder="/secret-path"
              value={secretPath}
              onChange={(e) => setSecretPath(e.target.value)}
              className="w-32"
            />
            <label htmlFor="ce-ap-self" className="flex items-center gap-1 text-xs text-muted">
              <input
                id="ce-ap-self"
                type="checkbox"
                checked={allowSelf}
                onChange={(e) => setAllowSelf(e.target.checked)}
              />
              Allow Self-Approval
            </label>
            <Button
              type="button"
              size="xs"
              variant="project"
              isDisabled={!policyName.trim() || !user?.id || createPolicy.isPending}
              data-testid="ce-ap-policy-create-btn"
              onClick={async () => {
                if (!user?.id) return;
                await createPolicy.mutateAsync({
                  name: policyName.trim(),
                  environments: [envSlug.trim() || "prod"],
                  secretPath: secretPath.trim() || "/",
                  approverUserIds: [user.id],
                  requiredApprovals: 1,
                  allowedSelfApprovals: allowSelf,
                  enforcementLevel: "hard"
                });
                setPolicyName("");
                createNotification({ type: "success", text: "Approval policy created." });
              }}
            >
              Create Policy
            </Button>
          </div>
          <div className="flex flex-col gap-1" data-testid="ce-ap-policies-list">
            {policies.map((p) => (
              <div
                key={p.id}
                className="flex items-center justify-between rounded border border-border px-3 py-1.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  <span className="font-medium">{p.name}</span>
                  <Badge variant="neutral">{KIND_LABEL[kind]}</Badge>
                  <Badge variant="info">{environmentSlugs(p.environments)}</Badge>
                  <span className="text-muted">
                    Approvals required: {p.steps[0]?.requiredApprovals ?? 0}
                  </span>
                </div>
                <Button
                  type="button"
                  size="xs"
                  variant="danger"
                  onClick={() => deletePolicy.mutate(p.id)}
                >
                  Delete
                </Button>
              </div>
            ))}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <div className="text-xs font-semibold">Requests &amp; Review</div>
          <div className="flex flex-wrap items-center gap-2">
            {kind === "secret-access" && (
              <>
                <Input
                  placeholder="Justification"
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  className="w-64"
                />
                <Button
                  type="button"
                  size="xs"
                  variant="project"
                  isDisabled={createAccessRequest.isPending}
                  onClick={async () => {
                    await createAccessRequest.mutateAsync({
                      environment: envSlug.trim() || "prod",
                      secretPath: secretPath.trim() || "/",
                      justification: justification.trim() || undefined,
                      temporaryRange: "1h"
                    });
                    setJustification("");
                    createNotification({ type: "success", text: "Access request submitted." });
                  }}
                >
                  Request Access
                </Button>
              </>
            )}
            <Input
              placeholder="Review comment"
              value={reviewComment}
              onChange={(e) => setReviewComment(e.target.value)}
              className="w-48"
            />
          </div>
          <div className="flex flex-col gap-1" data-testid="ce-ap-requests-list">
            {requests.map((r) => (
              <div
                key={r.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border px-3 py-1.5 text-xs"
              >
                <div className="flex items-center gap-2">
                  <Badge variant={r.status === "approved" ? "success" : "neutral"}>
                    {r.status}
                  </Badge>
                  <span>{r.requesterEmail}</span>
                  <span className="text-muted">{r.justification || "(no justification)"}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {r.status === "pending" && r.canReview && (
                    <>
                      <Button
                        type="button"
                        size="xs"
                        variant="project"
                        onClick={() =>
                          reviewRequest.mutate({
                            requestId: r.id,
                            decision: "approve",
                            comment: reviewComment || undefined
                          })
                        }
                      >
                        Approve
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        variant="danger"
                        onClick={() =>
                          reviewRequest.mutate({
                            requestId: r.id,
                            decision: "reject",
                            comment: reviewComment || undefined
                          })
                        }
                      >
                        Reject
                      </Button>
                    </>
                  )}
                  {kind === "ce-secret-change" && r.status === "approved" && (
                    <Button
                      type="button"
                      size="xs"
                      variant="project"
                      onClick={() => mergeRequest.mutate(r.id)}
                    >
                      Merge Changes
                    </Button>
                  )}
                </div>
                {kind === "ce-secret-change" && <SecretChangeCommits requestId={r.id} />}
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
};

const CeApprovalWorkflowsFromContext = () => {
  const { currentProject } = useProject();
  if (!currentProject) return null;
  return <CeApprovalWorkflowsInner project={currentProject} />;
};

export const CeApprovalWorkflowsSection = ({
  projectOverride
}: { projectOverride?: Project } = {}) => {
  if (projectOverride) {
    return <CeApprovalWorkflowsInner project={projectOverride} />;
  }
  return <CeApprovalWorkflowsFromContext />;
};
