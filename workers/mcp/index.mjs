import { serve } from "./server.mjs";
import { owner } from "./enroll.mjs";
import { probe } from "./probe.mjs";

export default {
  fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === "/enroll" || path.startsWith("/enroll/")) return owner(request, env);
    return serve(request, env);
  },
  async scheduled(event, env) {
    await probe(env);
  },
};
