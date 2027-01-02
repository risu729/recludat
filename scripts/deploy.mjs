// The steps of a release around the upload, for the Release workflow.
import { applyLogs, checkDeployment, collect, firstRelease } from "./deployment.mjs";

const { env } = process;
const steps = {
  check: () => checkDeployment(env),
  install: async () =>
    console.log(
      (await firstRelease(env))
        ? "Published the first version with its settings."
        : "The Worker is already deployed. Nothing to install.",
    ),
  settings: () => console.log("json=" + JSON.stringify(collect(env))),
  verify: () =>
    checkDeployment(env, {
      version: env.VERSION,
      deployment: env.DEPLOYMENT,
      texts: {
        ACCOUNT_ID: env.CLOUDFLARE_ACCOUNT_ID,
        // As in the build, no Worker by default.
        LUSTRET_WORKER_ID: env.LUSTRET_WORKER_ID || "0".repeat(32),
      },
    }),
  logs: () => applyLogs(env),
};
const step = process.argv[2];
if (!Object.hasOwn(steps, step)) throw new Error("Unknown step");
await steps[step]();
