import { useState } from "react";
import { useTranslation } from "react-i18next";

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
  useCeAccessGrants,
  useCeApprovalPolicies,
  useCeApprovalRequests,
  useCreateCeApprovalPolicy,
  useCreateCeApprovalRequest,
  useDeleteCeApprovalPolicy,
  useMergeCeApprovalRequest,
  useReviewCeApprovalRequest,
  useRevokeCeAccessGrant
} from "@app/hooks/api/accessApprovalCe";

const CeApprovalWorkflowsInner = ({ project }: { project: Project }) => {
  const { t } = useTranslation();
  const projectId = project.id;
  const { user } = useUser();
  const environments = project.environments ?? [];

  const { data: policies = [] } = useCeApprovalPolicies(projectId);
  const { data: requests = [] } = useCeApprovalRequests(projectId);
  const { data: grants = [] } = useCeAccessGrants(projectId);
  const createPolicy = useCreateCeApprovalPolicy(projectId);
  const deletePolicy = useDeleteCeApprovalPolicy(projectId);
  const createReq = useCreateCeApprovalRequest(projectId);
  const reviewReq = useReviewCeApprovalRequest(projectId);
  const mergeReq = useMergeCeApprovalRequest(projectId);
  const revokeGrant = useRevokeCeAccessGrant(projectId);

  const [policyName, setPolicyName] = useState("");
  const [policyType, setPolicyType] = useState<"secret_access" | "secret_change">("secret_access");
  const [envSlug, setEnvSlug] = useState(environments[0]?.slug ?? "prod");
  const [secretPath, setSecretPath] = useState("/");
  const [allowSelf, setAllowSelf] = useState(true);
  const [reqPolicyId, setReqPolicyId] = useState("");
  const [justification, setJustification] = useState("");
  const [reviewComment, setReviewComment] = useState("");

  return (
    <Card className="mt-6" data-testid="ce-approval-workflows-section">
      <CardHeader>
        <CardTitle>
          {t("ce.approvals.title", {
            defaultValue: "CE Access Requests & Approval Workflows"
          })}
        </CardTitle>
        <CardDescription>
          {t("ce.approvals.description", {
            defaultValue:
              "Define approval policies for sensitive environments, review access/change requests with multi-approver thresholds, and manage temporary access grants."
          })}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-5">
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
            <select
              aria-label="Policy Type"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={policyType}
              onChange={(e) => setPolicyType(e.target.value as "secret_access" | "secret_change")}
            >
              <option value="secret_access">Access Request</option>
              <option value="secret_change">Change Approval</option>
            </select>
            <Input
              placeholder="envSlug (e.g. prod)"
              value={envSlug}
              onChange={(e) => setEnvSlug(e.target.value)}
              className="w-28"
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
              isDisabled={!policyName.trim() || !user?.id}
              data-testid="ce-ap-policy-create-btn"
              onClick={async () => {
                if (!user?.id) return;
                await createPolicy.mutateAsync({
                  name: policyName.trim(),
                  policyType,
                  envSlug: envSlug.trim() || "prod",
                  secretPath: secretPath.trim() || "/",
                  approverUserIds: [user.id],
                  approvalsRequired: 1,
                  allowSelfApproval: allowSelf
                });
                setPolicyName("");
                createNotification({ type: "success", text: "CE approval policy created." });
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
                  <Badge variant="neutral">{p.policyType}</Badge>
                  <Badge variant="info">
                    {p.envSlug}:{p.secretPath}
                  </Badge>
                  <span className="text-muted">Approvals required: {p.approvalsRequired}</span>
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
          <div className="text-xs font-semibold">Approval Requests &amp; Review</div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Request Policy"
              className="rounded-md border border-border bg-mineshaft-800 px-2 py-1.5 text-xs"
              value={reqPolicyId || policies[0]?.id || ""}
              onChange={(e) => setReqPolicyId(e.target.value)}
            >
              {policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.policyType})
                </option>
              ))}
            </select>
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
              isDisabled={!(reqPolicyId || policies[0]?.id)}
              onClick={async () => {
                const pid = reqPolicyId || policies[0]?.id;
                if (!pid) return;
                await createReq.mutateAsync({
                  policyId: pid,
                  justification: justification.trim() || "Temporary access request",
                  ttlMinutes: 60
                });
                setJustification("");
                createNotification({ type: "success", text: "Approval request submitted." });
              }}
            >
              Submit Request
            </Button>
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
                  <Badge variant={r.status === "approved" || r.status === "merged" ? "success" : "neutral"}>
                    {r.status}
                  </Badge>
                  <Badge variant="neutral">{r.requestType}</Badge>
                  <span>{r.justification || "(no justification)"}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {r.status === "open" && (
                    <>
                      <Button
                        type="button"
                        size="xs"
                        variant="project"
                        onClick={() =>
                          reviewReq.mutate({
                            requestId: r.id,
                            decision: "approved",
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
                          reviewReq.mutate({
                            requestId: r.id,
                            decision: "rejected",
                            comment: reviewComment || undefined
                          })
                        }
                      >
                        Reject
                      </Button>
                    </>
                  )}
                  {r.status === "approved" && r.requestType === "secret_change" && (
                    <Button
                      type="button"
                      size="xs"
                      variant="project"
                      onClick={() => mergeReq.mutate(r.id)}
                    >
                      Merge Changes
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {grants.length > 0 && (
          <div className="flex flex-col gap-1" data-testid="ce-ap-grants-list">
            <div className="text-xs font-semibold">Active Temporary Access Grants</div>
            {grants.map((g) => (
              <div
                key={g.id}
                className="flex items-center justify-between rounded border border-border px-3 py-1.5 text-xs"
              >
                <span>
                  {g.envSlug}:{g.secretPath} — expires {new Date(g.expiresAt).toLocaleString()}{" "}
                  <Badge variant={g.revokedAt ? "danger" : "success"}>
                    {g.revokedAt ? "revoked" : "active"}
                  </Badge>
                </span>
                {!g.revokedAt && (
                  <Button
                    type="button"
                    size="xs"
                    variant="danger"
                    onClick={() => revokeGrant.mutate(g.id)}
                  >
                    Revoke
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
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
