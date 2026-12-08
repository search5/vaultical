import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";

const BASE_URL = process.env.CE_E2E_BASE_URL || "http://localhost:8088";
const SCREENSHOT_DIR = path.resolve(__dirname, "../screenshots/access-controls");

test.describe("CE Access Controls E2E", () => {
  test.beforeAll(() => {
    fs.rmSync(SCREENSHOT_DIR, { recursive: true, force: true });
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  });

  test("verifies CE groups, custom roles, temporary privileges, permission evaluator, and v4 API", async ({
    page
  }) => {
    const email = "ce-admin@infisical.local";
    const password = "CeStrongPassword123!";
    const suffix = Date.now().toString().slice(-6);

    // 1. Login
    await page.goto(`${BASE_URL}/login`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('input[type="email"], input[name="email"], input[type="password"]', {
      timeout: 30_000
    });

    if (page.url().includes("/login")) {
      await page.locator('input[type="email"], input[name="email"], input[type="text"]').first().fill(email);
      const pwInput = page.locator('input[type="password"]').first();
      if (await pwInput.isVisible().catch(() => false)) {
        await pwInput.fill(password);
        await page.locator('button[type="submit"]').first().click();
      } else {
        await page.locator('button[type="submit"]').first().click();
        await pwInput.waitFor({ timeout: 15_000 });
        await pwInput.fill(password);
        await page.locator('button[type="submit"]').first().click();
      }
      await page.waitForURL((url) => !url.pathname.includes("/login"), { timeout: 30_000 });
    }

    // 2. Get org token and create test project
    const tokenRes = await page.request.post(`${BASE_URL}/api/v1/auth/token`);
    expect(tokenRes.ok()).toBeTruthy();
    const { token: userToken } = (await tokenRes.json()) as { token: string };

    const orgsRes = await page.request.get(`${BASE_URL}/api/v1/organization`, {
      headers: { Authorization: `Bearer ${userToken}` }
    });
    expect(orgsRes.ok()).toBeTruthy();
    const { organizations } = (await orgsRes.json()) as { organizations: Array<{ id: string }> };
    const orgId = organizations[0].id;

    const selectOrgRes = await page.request.post(`${BASE_URL}/api/v3/auth/select-organization`, {
      headers: { Authorization: `Bearer ${userToken}` },
      data: { organizationId: orgId }
    });
    expect(selectOrgRes.ok()).toBeTruthy();
    const { token: orgToken } = (await selectOrgRes.json()) as { token: string };
    const authHeaders = { Authorization: `Bearer ${orgToken}` };

    const createProjectRes = await page.request.post(`${BASE_URL}/api/v2/workspace`, {
      headers: authHeaders,
      data: {
        projectName: `ce-ac-proj-${suffix}`,
        type: "secret-manager"
      }
    });
    expect(createProjectRes.ok()).toBeTruthy();
    const { project } = (await createProjectRes.json()) as { project: { id: string } };

    // 3. Organization Access Control -> Groups tab -> CE Groups UI
    await page.goto(`${BASE_URL}/organizations/${orgId}/access-management?selectedTab=groups`);
    const orgGroupsSection = page.getByTestId("ce-org-groups-section");
    await expect(orgGroupsSection).toBeVisible({ timeout: 25_000 });

    const groupSlug = `platform-eng-${suffix}`;
    await page.locator("#ce-group-name").fill(`Platform Engineering ${suffix}`);
    await page.locator("#ce-group-slug").fill(groupSlug);
    await orgGroupsSection.getByRole("button", { name: "Create Group" }).click();
    await expect(page.getByTestId("ce-groups-list").getByText(groupSlug)).toBeVisible({
      timeout: 10_000
    });

    await page.getByLabel(`Add current user to ${groupSlug}`).click();
    await expect(page.getByTestId("ce-group-members").getByText(email)).toBeVisible({
      timeout: 10_000
    });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01-org-ce-groups.png"),
      fullPage: true
    });

    // 3b. Organization Access Control -> Roles tab -> CE Organization Custom Roles UI
    await page.goto(`${BASE_URL}/organizations/${orgId}/access-management?selectedTab=roles`);
    const orgRoleUiSlug = `org-viewer-ui-${suffix}`;
    const orgRolesSection = page.getByTestId("ce-org-roles-section");
    await expect(orgRolesSection).toBeVisible({ timeout: 25_000 });
    await page.locator("#ce-org-role-name").fill("Org Group Viewer");
    await page.locator("#ce-org-role-slug").fill(orgRoleUiSlug);
    await orgRolesSection.getByRole("button", { name: "Create Org Role" }).click();
    await expect(page.getByTestId("ce-org-roles-list").getByText(orgRoleUiSlug)).toBeVisible({
      timeout: 10_000
    });
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "01b-org-ce-roles.png"),
      fullPage: true
    });
    await page.getByLabel(`Delete org role ${orgRoleUiSlug}`).click();
    await expect(page.getByTestId("ce-org-roles-list").getByText(orgRoleUiSlug)).toHaveCount(0);

    // 4. Project Access Control -> Roles tab -> CE Custom Roles + Privileges + Evaluator UI
    await page.goto(
      `${BASE_URL}/organizations/${orgId}/projects/secret-management/${project.id}/access-management?selectedTab=roles`
    );
    const projectAcSection = page.getByTestId("ce-access-controls-section");
    await expect(projectAcSection).toBeVisible({ timeout: 25_000 });

    const roleSlug = `dev-reader-${suffix}`;
    await page.locator("#ce-role-name").fill("Dev Reader");
    await page.locator("#ce-role-slug").fill(roleSlug);
    await page.locator("#ce-role-env").fill("dev");
    await page.locator("#ce-role-effect").selectOption("allow");
    await projectAcSection.getByRole("button", { name: "Create Role" }).click();
    await expect(page.getByTestId("ce-custom-roles-list").getByText(roleSlug)).toBeVisible({
      timeout: 10_000
    });

    await page.getByTestId("ce-custom-roles-list").getByRole("button", { name: "Rename" }).first().click();
    await page.getByTestId("ce-custom-roles-list").locator("input").first().fill("Dev Reader Renamed");
    await page.getByTestId("ce-custom-roles-list").getByRole("button", { name: "Save" }).click();
    await expect(
      page.getByTestId("ce-custom-roles-list").getByText("Dev Reader Renamed")
    ).toBeVisible({ timeout: 10_000 });

    const denyRoleSlug = `prod-deny-${suffix}`;
    await page.locator("#ce-role-name").fill("Prod Deny");
    await page.locator("#ce-role-slug").fill(denyRoleSlug);
    await page.locator("#ce-role-env").fill("prod");
    await page.locator("#ce-role-effect").selectOption("deny");
    await projectAcSection.getByRole("button", { name: "Create Role" }).click();
    await expect(page.getByTestId("ce-custom-roles-list").getByText(denyRoleSlug)).toBeVisible({
      timeout: 10_000
    });

    const privName = `temp-dev-read-${suffix}`;
    await page.locator("#ce-priv-name").fill(privName);
    await page.locator("#ce-priv-range").fill("1h");
    await projectAcSection.getByRole("button", { name: "Grant Privilege" }).click();
    await expect(page.getByTestId("ce-privileges-list").getByText(privName)).toBeVisible({
      timeout: 10_000
    });
    await expect(page.getByTestId("ce-privileges-list").getByText("Temporary (1h)")).toBeVisible();

    await projectAcSection.getByRole("button", { name: "Evaluate" }).click();
    const evalResult = page.getByTestId("ce-eval-result");
    await expect(evalResult).toBeVisible({ timeout: 10_000 });
    await expect(evalResult.getByText("Allowed", { exact: true })).toBeVisible();

    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, "02-project-ce-access-controls.png"),
      fullPage: true
    });

    // 5. Verify v4 public CE API endpoints
    const v4RolesRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/roles`,
      { headers: authHeaders }
    );
    expect(v4RolesRes.ok()).toBeTruthy();
    const v4Roles = (await v4RolesRes.json()) as { roles: Array<{ id: string; slug: string }> };
    const createdRole = v4Roles.roles.find((r) => r.slug === roleSlug);
    expect(createdRole).toBeTruthy();

    // 5b. Assign custom role to group -> verify deletion blocked (400) -> unassign
    const v4GroupsForAssignRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/groups`,
      { headers: authHeaders }
    );
    const v4GroupsForAssign = (await v4GroupsForAssignRes.json()) as {
      groups: Array<{ id: string; slug: string }>;
    };
    const createdGroup = v4GroupsForAssign.groups.find((g) => g.slug === groupSlug);
    expect(createdGroup).toBeTruthy();

    const assignRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/roles/${createdRole!.id}/assign`,
      {
        headers: authHeaders,
        data: { actorType: "group", actorId: createdGroup!.id, isTemporary: false }
      }
    );
    expect(assignRes.ok()).toBeTruthy();

    const deleteWhileAssignedRes = await page.request.delete(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/roles/${createdRole!.id}`,
      { headers: authHeaders }
    );
    expect(deleteWhileAssignedRes.status()).toBe(400);

    const unassignRes = await page.request.delete(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/roles/${createdRole!.id}/assign/group/${createdGroup!.id}`,
      { headers: authHeaders }
    );
    expect(unassignRes.ok()).toBeTruthy();

    const v4PrivsRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/privileges`,
      { headers: authHeaders }
    );
    expect(v4PrivsRes.ok()).toBeTruthy();
    const v4Privs = (await v4PrivsRes.json()) as { privileges: Array<{ name: string }> };
    expect(v4Privs.privileges.some((p) => p.name === privName)).toBe(true);

    const v4EvalRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/evaluate`,
      {
        headers: authHeaders,
        data: { action: "readValue", subject: "secrets", fields: { environment: "dev" } }
      }
    );
    expect(v4EvalRes.ok()).toBeTruthy();
    const v4Eval = (await v4EvalRes.json()) as { allowed: boolean };
    expect(v4Eval.allowed).toBe(true);

    const v4GroupsRes = await page.request.get(`${BASE_URL}/api/v4/ce/access-control/groups`, {
      headers: authHeaders
    });
    expect(v4GroupsRes.ok()).toBeTruthy();
    const v4Groups = (await v4GroupsRes.json()) as { groups: Array<{ slug: string }> };
    expect(v4Groups.groups.some((g) => g.slug === groupSlug)).toBe(true);

    // 6. Verify Org Custom Roles API + Handlebars template validation + Denied evaluation
    const orgRoleSlug = `org-auditor-${suffix}`;
    const createOrgRoleRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/org/roles`,
      {
        headers: authHeaders,
        data: {
          name: "Org Auditor",
          slug: orgRoleSlug,
          permissions: [{ action: ["read"], subject: "audit-logs" }]
        }
      }
    );
    expect(createOrgRoleRes.ok()).toBeTruthy();
    const { role: createdOrgRole } = (await createOrgRoleRes.json()) as {
      role: { id: string; slug: string };
    };
    expect(createdOrgRole.slug).toBe(orgRoleSlug);

    const listOrgRolesRes = await page.request.get(
      `${BASE_URL}/api/v4/ce/access-control/org/roles`,
      { headers: authHeaders }
    );
    expect(listOrgRolesRes.ok()).toBeTruthy();
    const { roles: orgRoles } = (await listOrgRolesRes.json()) as {
      roles: Array<{ slug: string }>;
    };
    expect(orgRoles.some((r) => r.slug === orgRoleSlug)).toBe(true);

    const patchOrgRoleRes = await page.request.patch(
      `${BASE_URL}/api/v4/ce/access-control/org/roles/${createdOrgRole.id}`,
      { headers: authHeaders, data: { name: "Org Auditor Updated" } }
    );
    expect(patchOrgRoleRes.ok()).toBeTruthy();

    const assignOrgRoleRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/org/roles/${createdOrgRole.id}/assign`,
      {
        headers: authHeaders,
        data: { actorType: "group", actorId: createdGroup!.id, isTemporary: false }
      }
    );
    expect(assignOrgRoleRes.ok()).toBeTruthy();

    const deleteOrgRoleWhileAssignedRes = await page.request.delete(
      `${BASE_URL}/api/v4/ce/access-control/org/roles/${createdOrgRole.id}`,
      { headers: authHeaders }
    );
    expect(deleteOrgRoleWhileAssignedRes.status()).toBe(400);

    const unassignOrgRoleRes = await page.request.delete(
      `${BASE_URL}/api/v4/ce/access-control/org/roles/${createdOrgRole.id}/assign/group/${createdGroup!.id}`,
      { headers: authHeaders }
    );
    expect(unassignOrgRoleRes.ok()).toBeTruthy();

    const deleteOrgRoleRes = await page.request.delete(
      `${BASE_URL}/api/v4/ce/access-control/org/roles/${createdOrgRole.id}`,
      { headers: authHeaders }
    );
    expect(deleteOrgRoleRes.ok()).toBeTruthy();

    const badTemplateRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/roles`,
      {
        headers: authHeaders,
        data: {
          name: "Bad Template",
          slug: `bad-tpl-${suffix}`,
          permissions: [
            {
              action: ["readValue"],
              subject: "secrets",
              conditions: { secretPath: { $glob: "/{{unsafe.var}}/**" } }
            }
          ]
        }
      }
    );
    expect(badTemplateRes.status()).toBe(400);

    const badActorPrivRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/privileges`,
      {
        headers: authHeaders,
        data: {
          actorType: "user",
          actorId: "00000000-0000-0000-0000-000000000000",
          name: `missing-actor-${suffix}`,
          isTemporary: false,
          permissions: [{ action: ["readValue"], subject: "secrets" }]
        }
      }
    );
    expect(badActorPrivRes.status()).toBe(404);

    const v4DeniedRes = await page.request.post(
      `${BASE_URL}/api/v4/ce/access-control/projects/${project.id}/evaluate`,
      {
        headers: authHeaders,
        data: { action: "nonexistentAction", subject: "secrets" }
      }
    );
    expect(v4DeniedRes.ok()).toBeTruthy();
    const v4Denied = (await v4DeniedRes.json()) as { allowed: boolean };
    expect(v4Denied.allowed).toBe(false);

    await page.getByLabel(`Delete role ${denyRoleSlug}`).click();
    await expect(page.getByTestId("ce-custom-roles-list").getByText(denyRoleSlug)).toHaveCount(0);

    await page.getByLabel(`Delete role ${roleSlug}`).click();
    await expect(page.getByTestId("ce-custom-roles-list").getByText(roleSlug)).toHaveCount(0);

    await page.getByLabel(`Delete privilege ${privName}`).click();
    await expect(page.getByTestId("ce-privileges-list").getByText(privName)).toHaveCount(0);

    await page.goto(`${BASE_URL}/organizations/${orgId}/access-management?selectedTab=groups`);
    await expect(page.getByTestId("ce-groups-list").getByText(groupSlug)).toBeVisible({
      timeout: 15_000
    });
    await page.getByLabel(`Delete group ${groupSlug}`).click();
    await expect(page.getByTestId("ce-groups-list").getByText(groupSlug)).toHaveCount(0);
  });
});
