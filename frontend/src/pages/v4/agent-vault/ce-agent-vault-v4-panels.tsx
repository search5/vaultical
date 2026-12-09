import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@infisical/cipher/ui/badge";
import { Button } from "@infisical/cipher/ui/button";
import { Input } from "@infisical/cipher/ui/input";
import { Stack } from "@infisical/cipher/ui/layout";
import { SettingsCard } from "@infisical/cipher/ui/settings-card";
import { toast } from "@infisical/cipher/ui/sonner";

import {
  useCeAvAccessBundles,
  useCeAvCredentials,
  useCeAvHooks,
  useCeAvProxyCa,
  useCeAvQuotas,
  useCeAvSessions,
  useCeAvSkills,
  useCeAvVariables,
  useCreateCeAvAccessBundle,
  useCreateCeAvHook,
  useCreateCeAvSession,
  useCreateCeAvSkill,
  useDeleteCeAvAccessBundle,
  useDeleteCeAvHook,
  useDeleteCeAvSkill,
  useDeleteCeAvVariable,
  useGenerateCeAvProxyCa,
  useRevokeCeAvSession,
  useUpsertCeAvQuota,
  useUpsertCeAvVariable
} from "@app/hooks/api/agentVaultCe";

export const CeAvV4AccessBundlesPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const { data: bundles = [] } = useCeAvAccessBundles(projectId);
  const createBundle = useCreateCeAvAccessBundle(projectId);
  const deleteBundle = useDeleteCeAvAccessBundle(projectId);
  const [name, setName] = useState("");
  const [credId, setCredId] = useState("");

  return (
    <SettingsCard
      title={t("ce.agentVault.bundlesTitle", { defaultValue: "CE Agent Vault Access Bundles" })}
      description={t("ce.agentVault.bundlesDesc", {
        defaultValue: "Group credentials and endpoint rules into reusable bundles for AI agent sessions."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-bundles">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="Bundle name" value={name} onChange={(e) => setName(e.target.value)} />
          <select
            aria-label="Bundle Credential"
            value={credId || credentials[0]?.id || ""}
            onChange={(e) => setCredId(e.target.value)}
          >
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.slug})
              </option>
            ))}
          </select>
          <Button
            type="button"
            variant="accent"
            disabled={!name.trim() || !(credId || credentials[0]?.id)}
            onClick={async () => {
              const targetId = credId || credentials[0]?.id;
              if (!targetId) return;
              await createBundle.mutateAsync({
                name: name.trim(),
                rules: [{ credentialId: targetId, methods: ["GET", "POST"], pathPatterns: ["/*"] }]
              });
              setName("");
              toast.success("Access bundle created.");
            }}
          >
            Create Bundle
          </Button>
        </div>
        {bundles.map((b) => (
          <div key={b.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span>
              {b.name} <Badge tone="outline">{b.rules.length} rule(s)</Badge>
            </span>
            <Button type="button" size="sm" variant="destructive" onClick={() => deleteBundle.mutate(b.id)}>
              Delete
            </Button>
          </div>
        ))}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4SessionsPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: sessions = [] } = useCeAvSessions(projectId);
  const createSession = useCreateCeAvSession(projectId);
  const revokeSession = useRevokeCeAvSession(projectId);
  const [name, setName] = useState("Coding Agent Session");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);

  return (
    <SettingsCard
      title={t("ce.agentVault.sessionsTitle", {
        defaultValue: "CE Agent Vault Sessions & Short-Lived Tokens"
      })}
      description={t("ce.agentVault.sessionsDesc", {
        defaultValue:
          "Issue short-lived av_sess_ tokens for AI agents. Tokens are shown once and hashed with SHA-256."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-sessions">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="Session name" value={name} onChange={(e) => setName(e.target.value)} />
          <Button
            type="button"
            variant="accent"
            onClick={async () => {
              const res = await createSession.mutateAsync({ name: name.trim() || "Agent Session" });
              setIssuedToken(res.token);
              toast.success("Agent session token issued.");
            }}
          >
            Issue Session Token
          </Button>
        </div>
        {issuedToken && <code>{issuedToken}</code>}
        {sessions.map((s) => (
          <div key={s.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span>
              {s.name} ({s.tokenPrefix}...) <Badge tone="outline">{s.revokedAt ? "revoked" : "active"}</Badge>
            </span>
            {!s.revokedAt && (
              <Button type="button" size="sm" variant="destructive" onClick={() => revokeSession.mutate(s.id)}>
                Revoke
              </Button>
            )}
          </div>
        ))}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4SkillsPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: skills = [] } = useCeAvSkills(projectId);
  const { data: credentials = [] } = useCeAvCredentials(projectId);
  const createSkill = useCreateCeAvSkill(projectId);
  const deleteSkill = useDeleteCeAvSkill(projectId);
  const [name, setName] = useState("");
  const [pathTemplate, setPathTemplate] = useState("/v1/chat/completions");
  const [credId, setCredId] = useState("");

  return (
    <SettingsCard
      title={t("ce.agentVault.skillsTitle", { defaultValue: "CE Agent Vault Skills Registry" })}
      description={t("ce.agentVault.skillsDesc", {
        defaultValue: "Define callable agent tools with credential-backed password/variable injection."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-skills">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="Skill name" value={name} onChange={(e) => setName(e.target.value)} />
          <Input placeholder="Path template" value={pathTemplate} onChange={(e) => setPathTemplate(e.target.value)} />
          <select aria-label="Skill Credential" value={credId} onChange={(e) => setCredId(e.target.value)}>
            <option value="">No Linked Credential</option>
            {credentials.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.slug})
              </option>
            ))}
          </select>
          <Button
            type="button"
            variant="accent"
            disabled={!name.trim()}
            onClick={async () => {
              await createSkill.mutateAsync({
                name: name.trim(),
                credentialId: credId || null,
                method: "POST",
                pathTemplate
              });
              setName("");
              toast.success("Skill registered.");
            }}
          >
            Register Skill
          </Button>
        </div>
        {skills.map((sk) => (
          <div key={sk.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span>
              {sk.name} ({sk.method} {sk.pathTemplate})
            </span>
            <Button type="button" size="sm" variant="destructive" onClick={() => deleteSkill.mutate(sk.id)}>
              Delete
            </Button>
          </div>
        ))}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4HooksPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: hooks = [] } = useCeAvHooks(projectId);
  const createHook = useCreateCeAvHook(projectId);
  const deleteHook = useDeleteCeAvHook(projectId);
  const [name, setName] = useState("");
  const [hookType, setHookType] = useState<"pii_redact" | "regex_block" | "webhook" | "approval">("pii_redact");
  const [pattern, setPattern] = useState("");

  return (
    <SettingsCard
      title={t("ce.agentVault.hooksTitle", { defaultValue: "CE Agent Vault Guardrail Hooks" })}
      description={t("ce.agentVault.hooksDesc", {
        defaultValue:
          "Real-time pre/post hooks for PII scrubbing, regex blocking, external webhooks, and approval gates."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-hooks">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="Hook name" value={name} onChange={(e) => setName(e.target.value)} />
          <select
            aria-label="Hook Type"
            value={hookType}
            onChange={(e) =>
              setHookType(e.target.value as "pii_redact" | "regex_block" | "webhook" | "approval")
            }
          >
            <option value="pii_redact">PII Redact</option>
            <option value="regex_block">Regex Block</option>
            <option value="webhook">External Webhook</option>
            <option value="approval">Approval Gate</option>
          </select>
          {(hookType === "regex_block" || hookType === "webhook") && (
            <Input
              placeholder={hookType === "webhook" ? "Webhook URL" : "Regex pattern"}
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
            />
          )}
          <Button
            type="button"
            variant="accent"
            disabled={!name.trim()}
            onClick={async () => {
              let config: Record<string, unknown> = {};
              if (hookType === "regex_block") config = { pattern };
              else if (hookType === "webhook") config = { url: pattern };
              await createHook.mutateAsync({ name: name.trim(), stage: "pre", hookType, config });
              setName("");
              setPattern("");
              toast.success("Hook added.");
            }}
          >
            Add Hook
          </Button>
        </div>
        {hooks.map((h) => (
          <div key={h.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <span>
              {h.name} <Badge tone="outline">{h.stage}</Badge> <Badge tone="outline">{h.hookType}</Badge>
            </span>
            <Button type="button" size="sm" variant="destructive" onClick={() => deleteHook.mutate(h.id)}>
              Delete
            </Button>
          </div>
        ))}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4VariablesPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: vars = [] } = useCeAvVariables(projectId);
  const upsertVar = useUpsertCeAvVariable(projectId);
  const deleteVar = useDeleteCeAvVariable(projectId);
  const [key, setKey] = useState("");
  const [value, setValue] = useState("");

  return (
    <SettingsCard
      title={t("ce.agentVault.variablesTitle", { defaultValue: "CE Agent Vault Variables" })}
      description={t("ce.agentVault.variablesDesc", {
        defaultValue: "Non-secret runtime configuration values shared with agents."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-variables">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="KEY" value={key} onChange={(e) => setKey(e.target.value)} />
          <Input placeholder="Value" value={value} onChange={(e) => setValue(e.target.value)} />
          <Button
            type="button"
            variant="accent"
            disabled={!key.trim()}
            onClick={async () => {
              await upsertVar.mutateAsync({ key: key.trim(), value });
              setKey("");
              setValue("");
              toast.success("Variable saved.");
            }}
          >
            Save Variable
          </Button>
        </div>
        {vars.map((v) => (
          <div key={v.id} style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <code>
              {v.key} = {v.value}
            </code>
            <Button type="button" size="sm" variant="destructive" onClick={() => deleteVar.mutate(v.id)}>
              Delete
            </Button>
          </div>
        ))}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4ProxiesPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: proxyCa } = useCeAvProxyCa(projectId);
  const generateCa = useGenerateCeAvProxyCa(projectId);

  return (
    <SettingsCard
      title={t("ce.agentVault.proxiesTitle", {
        defaultValue: "CE Agent Vault Proxy CA & Local CLI Proxy"
      })}
      description={t("ce.agentVault.proxiesDesc", {
        defaultValue:
          "Issue project Proxy CA PEM for HTTPS forward proxy and connect agents via agent-vault-ce-cli serve."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-proxies">
        <Button type="button" variant="accent" onClick={() => generateCa.mutate(undefined)}>
          Generate Proxy CA
        </Button>
        {proxyCa && <pre style={{ maxHeight: 160, overflow: "auto" }}>{proxyCa.certificatePem}</pre>}
      </Stack>
    </SettingsCard>
  );
};

export const CeAvV4SettingsPanel = ({ projectId }: { projectId: string }) => {
  const { t } = useTranslation();
  const { data: quotas = [] } = useCeAvQuotas(projectId);
  const upsertQuota = useUpsertCeAvQuota(projectId);
  const [rpmLimit, setRpmLimit] = useState("120");
  const [monthlyTokens, setMonthlyTokens] = useState("5000000");

  return (
    <SettingsCard
      title={t("ce.agentVault.settingsTitle", {
        defaultValue: "CE Agent Vault Project Quotas & SSRF Guardrails"
      })}
      description={t("ce.agentVault.settingsDesc", {
        defaultValue:
          "Configure default RPM, daily request, and monthly LLM token limits. Private RFC1918 and cloud metadata IPs are blocked by default."
      })}
    >
      <Stack gap={8} data-testid="ce-av-v4-settings">
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Input placeholder="RPM Limit" value={rpmLimit} onChange={(e) => setRpmLimit(e.target.value)} />
          <Input
            placeholder="Monthly Token Limit"
            value={monthlyTokens}
            onChange={(e) => setMonthlyTokens(e.target.value)}
          />
          <Button
            type="button"
            variant="accent"
            onClick={async () => {
              await upsertQuota.mutateAsync({
                scopeType: "project",
                scopeId: projectId,
                rpmLimit: Number.parseInt(rpmLimit, 10) || null,
                monthlyTokenLimit: Number.parseInt(monthlyTokens, 10) || null
              });
              toast.success("Agent Vault project settings saved.");
            }}
          >
            Save Project Policy
          </Button>
        </div>
        {quotas.length > 0 && (
          <Badge tone="outline">
            Active RPM: {quotas[0].rpmLimit ?? "unlimited"} · Tokens: {quotas[0].monthlyTokenLimit ?? "unlimited"}
          </Badge>
        )}
      </Stack>
    </SettingsCard>
  );
};
