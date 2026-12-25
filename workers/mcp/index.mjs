import { serve } from "./server.mjs";
import { owner } from "./enroll.mjs";

export default {
  fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === "/enroll" || path.startsWith("/enroll/")) return owner(request, env);
    return serve(request, env);
  },
};
