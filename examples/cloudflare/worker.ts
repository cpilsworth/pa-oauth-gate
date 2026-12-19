import { route, type Bindings } from "../../src/byo-cdn";
import routing from "../eds/release/private/routing.json";
export default {
  fetch(request: Request, env: Pick<Bindings, "SITE_GATE" | "PAP_GATE">) {
    return route(request, {
      ...routing,
      SITE_GATE: env.SITE_GATE,
      PAP_GATE: env.PAP_GATE,
    });
  },
};
