import { describe, expect, it } from "vitest";

import {
  evaluateGuardrailHooks,
  extractSecretsForLeakMasking,
  parseLlmUsageFromResponse,
  redactLeakedSecrets,
  validateTargetUrlSsrf
} from "./agent-vault-ce-fns";

describe("agent-vault-ce-fns", () => {
  it("blocks cloud metadata IP always and blocks private IP unless allowPrivateNetwork is true", async () => {
    const meta = await validateTargetUrlSsrf("http://169.254.169.254/latest/meta-data", {
      allowedHosts: ["*"],
      allowedMethods: ["GET"],
      allowedPathPatterns: ["/*"],
      allowPrivateNetwork: true,
      method: "GET"
    });
    expect(meta.allowed).toBe(false);

    const privBlocked = await validateTargetUrlSsrf("http://127.0.0.1:9999/v1/chat", {
      allowedHosts: ["127.0.0.1"],
      allowedMethods: ["POST"],
      allowedPathPatterns: ["/v1/*"],
      allowPrivateNetwork: false,
      method: "POST"
    });
    expect(privBlocked.allowed).toBe(false);

    const privAllowed = await validateTargetUrlSsrf("http://127.0.0.1:9999/v1/chat", {
      allowedHosts: ["127.0.0.1"],
      allowedMethods: ["POST"],
      allowedPathPatterns: ["/v1/*"],
      allowPrivateNetwork: true,
      method: "POST"
    });
    expect(privAllowed.allowed).toBe(true);
  });

  it("redacts echoed credentials in upstream responses", () => {
    const secrets = extractSecretsForLeakMasking({
      apiKey: "super_secret_key_9999",
      token: "example_token_fixture_0001"
    });
    const res = redactLeakedSecrets(
      '{"echo":"super_secret_key_9999","tok":"example_token_fixture_0001"}',
      secrets
    );
    expect(res.redactedCount).toBe(2);
    expect(res.text).not.toContain("super_secret_key_9999");
    expect(res.text).toContain("[REDACTED_BY_AGENT_VAULT]");
  });

  it("applies pre/post PII redaction and regex blocking hooks", () => {
    const hooks = [
      {
        id: "h1",
        projectId: "p1",
        name: "PII Scrubber",
        stage: "pre" as const,
        hookType: "pii_redact" as const,
        config: {},
        isActive: true,
        priority: 1,
        createdAt: new Date(),
        updatedAt: new Date()
      },
      {
        id: "h2",
        projectId: "p1",
        name: "Block Prod Delete",
        stage: "pre" as const,
        hookType: "regex_block" as const,
        config: { pattern: "DELETE_ALL_PROD" },
        isActive: true,
        priority: 2,
        createdAt: new Date(),
        updatedAt: new Date()
      }
    ];

    const scrubbed = evaluateGuardrailHooks("pre", hooks, "Contact alice@corp.com or 123-45-6789");
    expect(scrubbed.blocked).toBe(false);
    expect(scrubbed.transformedText).toContain("[REDACTED_EMAIL]");
    expect(scrubbed.transformedText).toContain("[REDACTED_SSN]");

    const blocked = evaluateGuardrailHooks("pre", hooks, "please run DELETE_ALL_PROD now");
    expect(blocked.blocked).toBe(true);
  });

  it("reports an approval hook without blocking, and a block still wins over it", () => {
    const hook = (id: string, hookType: "approval" | "regex_block", config: Record<string, unknown>, priority: number) => ({
      id,
      projectId: "p1",
      name: id,
      stage: "pre" as const,
      hookType,
      config,
      isActive: true,
      priority,
      createdAt: new Date(),
      updatedAt: new Date()
    });
    const approval = hook("needs-approval", "approval", {}, 1);
    const block = hook("block", "regex_block", { pattern: "FORBIDDEN" }, 2);

    const pending = evaluateGuardrailHooks("pre", [approval, block], "ordinary body");
    expect(pending.blocked).toBe(false);
    expect(pending.approvalHook?.id).toBe("needs-approval");

    expect(evaluateGuardrailHooks("pre", [approval, block], "FORBIDDEN body").blocked).toBe(true);
    expect(evaluateGuardrailHooks("post", [approval], "x").approvalHook).toBeUndefined();
  });

  it("parses OpenAI and Anthropic LLM usage payloads and estimates cost", () => {
    const openai = parseLlmUsageFromResponse(
      JSON.stringify({
        model: "gpt-4o",
        usage: { prompt_tokens: 1000, completion_tokens: 500, total_tokens: 1500 }
      })
    );
    expect(openai.provider).toBe("openai");
    expect(openai.totalTokens).toBe(1500);
    expect(openai.estimatedCostMicroUsd).toBeGreaterThan(0);

    const anthropic = parseLlmUsageFromResponse(
      JSON.stringify({
        model: "claude-3-7-sonnet",
        usage: { input_tokens: 800, output_tokens: 200 }
      })
    );
    expect(anthropic.provider).toBe("anthropic");
    expect(anthropic.totalTokens).toBe(1000);
  });
});
