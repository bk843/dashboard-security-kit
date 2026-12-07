import type { BaseConfig } from "./config";

export type Role = "viewer" | "admin";

export interface User {
  email: string;
  role: Role;
}

/**
 * Optional second user list kept by the dashboard itself (e.g. in D1), for dashboards that add people from an admin page.
 * Called only for a verified Access email that is NOT in ALLOWED_EMAILS. Return the person's role, or null to refuse.
 * ALLOWED_EMAILS always wins, so the people listed there can never be locked out by the database.
 */
export type UserLookup = (email: string, env: Record<string, unknown>) => Promise<Role | null>;

export interface BaseBindings {
  ASSETS: Fetcher;
  RL_API: RateLimit;
  [key: string]: unknown;
}

/** Hono env type for every dashboard. Extend `C` with your config and `B` with your bindings. */
export interface SecureEnv<C extends BaseConfig = BaseConfig, B extends BaseBindings = BaseBindings> {
  Bindings: B;
  Variables: {
    config: C;
    user: User;
    requestId: string;
  };
}
