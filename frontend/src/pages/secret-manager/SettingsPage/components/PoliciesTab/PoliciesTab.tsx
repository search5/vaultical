import { useOrganization, useServerConfig } from "@app/context";
import { CrossProjectSharingSection } from "@app/pages/project/SettingsPage/components/CrossProjectSharingSection";

import { PointInTimeVersionLimitSection } from "../PointInTimeVersionLimitSection";
import { PreferencesSection } from "../PreferencesSection";
import { SecretDetectionIgnoreValuesSection } from "../SecretDetectionIgnoreValuesSection/SecretDetectionIgnoreValuesSection";
import { SecretValidationRulesSection } from "../SecretValidationRulesSection";
import { CePitrTimelineSection } from "../SecretVersionRetentionSection/CePitrTimelineSection";
import { SecretVersionRetentionSection } from "../SecretVersionRetentionSection/SecretVersionRetentionSection";

export const PoliciesTab = () => {
  const { config } = useServerConfig();
  const { currentOrg } = useOrganization();

  return (
    <div>
      <PreferencesSection />
      <SecretValidationRulesSection />
      {currentOrg.allowCrossProjectSecretSharing && <CrossProjectSharingSection />}
      <PointInTimeVersionLimitSection />
      <SecretVersionRetentionSection />
      <CePitrTimelineSection />
      {config.paramsFolderSecretDetectionEnabled && <SecretDetectionIgnoreValuesSection />}
    </div>
  );
};
