import { checkDeployment } from "./deployment.mjs";

const env = process.env;
const phase = process.argv[2];
if (phase !== undefined && phase !== "vault" && phase !== "verify")
  throw new Error("Unknown release phase");
const released = phase
  ? {
      vault: { version: env.VAULT_VERSION, deployment: env.VAULT_DEPLOYMENT },
      sync: { version: env.SYNC_VERSION, deployment: env.SYNC_DEPLOYMENT },
    }
  : undefined;
await checkDeployment(
  env.CLOUDFLARE_ACCOUNT_ID,
  env.CLOUDFLARE_API_TOKEN,
  fetch,
  released,
  phase === "vault",
);
