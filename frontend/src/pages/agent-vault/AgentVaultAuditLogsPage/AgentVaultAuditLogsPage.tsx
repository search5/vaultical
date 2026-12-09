import { FileText } from "lucide-react";

import { PageTitle } from "@app/components/PageTitle";
import { PageHeader } from "@app/components/v3";
import { useSubscription } from "@app/context";
import { ProjectType } from "@app/hooks/api/projects/types";
import { ProjectAuditLogsTabs } from "@app/pages/project/AuditLogsPage/components";

import { CeAvAuditAndUsageSection } from "../components/CeAgentVaultSections";

export const AgentVaultAuditLogsPage = () => {
  const { subscription } = useSubscription();

  return (
    <div className="mx-auto mb-6 flex w-full max-w-8xl flex-col">
      <PageTitle title="Audit Logs" />
      <PageHeader
        scope={ProjectType.AgentVault}
        icon={FileText}
        title="Audit Logs"
        description="Review activity in this project for security and compliance."
      />
      {subscription?.auditLogs && <ProjectAuditLogsTabs variant="av" />}
      <CeAvAuditAndUsageSection />
    </div>
  );
};
