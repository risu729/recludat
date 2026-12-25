import { removeSchedules } from "./deployment.mjs";

const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
console.log(
  (await removeSchedules(account, token))
    ? "Removed the schedules of the MCP Worker."
    : "The MCP Worker has no schedule. Nothing to remove.",
);
