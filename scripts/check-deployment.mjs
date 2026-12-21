import { checkDeployment } from "./deployment.mjs";

await checkDeployment(process.env.CLOUDFLARE_ACCOUNT_ID, process.env.CLOUDFLARE_API_TOKEN);
