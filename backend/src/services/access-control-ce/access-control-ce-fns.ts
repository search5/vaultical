import { BadRequestError } from "@app/lib/errors";
import { isValidHandleBarTemplate } from "@app/lib/template/validate-handlebars";

export type TCePermissionRule = {
  action: string | string[];
  subject: string | string[];
  conditions?: Record<string, unknown>;
  inverted?: boolean;
};

export type TCeCustomRoleInput = {
  name: string;
  slug: string;
  description?: string | null;
  permissions: TCePermissionRule[];
};

const RESERVED_ROLE_SLUGS = new Set(["admin", "member", "viewer", "no-access", "custom"]);
const SLUG_PATTERN = /^[a-z0-9-]+$/;
const RANGE_PATTERN = /^(\d+)([mhd])$/;
const MAX_SLUG_LENGTH = 64;
const MAX_RULES = 200;

const UNIT_MS: Record<string, number> = {
  m: 60 * 1000,
  h: 60 * 60 * 1000,
  d: 24 * 60 * 60 * 1000
};

const hasNonEmptyStringOrList = (value: string | string[]) => {
  if (Array.isArray(value)) {
    return value.length > 0 && value.every((item) => item.trim().length > 0);
  }
  return value.trim().length > 0;
};

export const validatePermissionRules = (permissions: TCePermissionRule[]) => {
  if (!permissions.length || permissions.length > MAX_RULES) {
    throw new BadRequestError({
      message: `Permissions must contain between 1 and ${MAX_RULES} rules.`
    });
  }

  for (const rule of permissions) {
    if (!hasNonEmptyStringOrList(rule.action)) {
      throw new BadRequestError({ message: "Each permission rule must specify a non-empty action." });
    }
    if (!hasNonEmptyStringOrList(rule.subject)) {
      throw new BadRequestError({ message: "Each permission rule must specify a non-empty subject." });
    }
  }

  const encoded = JSON.stringify(JSON.stringify(permissions));
  const isSafeTemplate = isValidHandleBarTemplate(encoded, {
    allowedExpressions: (val) => val.includes("identity."),
    allowedHelpers: ["stripPrefix", "trimSuffix"],
    rejectUnescaped: true
  });
  if (!isSafeTemplate) {
    throw new BadRequestError({
      message: "Permission rules may only contain escaped {{identity.*}} template expressions."
    });
  }
};

export const normalizeGroupSlug = (slug: string): string => {
  const normalized = slug.trim();
  if (!normalized || normalized.length > MAX_SLUG_LENGTH || !SLUG_PATTERN.test(normalized)) {
    throw new BadRequestError({
      message: `Slug '${slug}' must be 1-${MAX_SLUG_LENGTH} lowercase letters, numbers, or hyphens.`
    });
  }
  return normalized;
};

export const validateCustomRoleInput = (input: TCeCustomRoleInput) => {
  const name = input.name.trim();
  if (!name || name.length > 64) {
    throw new BadRequestError({ message: "Role name must be between 1 and 64 characters." });
  }

  const slug = normalizeGroupSlug(input.slug);
  if (RESERVED_ROLE_SLUGS.has(slug)) {
    throw new BadRequestError({
      message: `Role slug '${slug}' is reserved for a built-in role. Choose a different slug.`
    });
  }

  validatePermissionRules(input.permissions);

  return {
    name,
    slug,
    description: input.description?.trim() || null,
    permissions: input.permissions
  };
};

export const validateTemporaryPrivilegeInput = ({
  isTemporary,
  temporaryRange,
  temporaryAccessStartTime
}: {
  isTemporary: boolean;
  temporaryRange?: string | null;
  temporaryAccessStartTime?: Date | null;
}) => {
  if (!isTemporary) {
    return {
      isTemporary: false,
      temporaryMode: null as string | null,
      temporaryRange: null as string | null,
      temporaryAccessStartTime: null as Date | null,
      temporaryAccessEndTime: null as Date | null
    };
  }

  if (!temporaryRange || !temporaryAccessStartTime) {
    throw new BadRequestError({
      message: "Temporary privileges require both temporaryAccessStartTime and temporaryRange (e.g. '1h', '7d')."
    });
  }

  const match = RANGE_PATTERN.exec(temporaryRange.trim());
  if (!match) {
    throw new BadRequestError({
      message: `Invalid temporaryRange '${temporaryRange}'. Use formats like '30m', '2h', or '7d'.`
    });
  }

  const amount = Number(match[1]);
  const unit = match[2];
  if (!Number.isInteger(amount) || amount < 1) {
    throw new BadRequestError({
      message: `Invalid temporaryRange '${temporaryRange}'. Duration must be at least 1.`
    });
  }

  const endTime = new Date(temporaryAccessStartTime.getTime() + amount * UNIT_MS[unit]);

  return {
    isTemporary: true,
    temporaryMode: "relative",
    temporaryRange: temporaryRange.trim(),
    temporaryAccessStartTime,
    temporaryAccessEndTime: endTime
  };
};
