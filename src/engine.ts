// Default offline scenario. Production authorisation imports policy directly.
import { createMachine } from "./fsm/reducer";
import * as fixtures from "./fixtures";
import { evaluate } from "./retail-policy";

export { initial, target, stamp } from "./fsm/reducer";
export { policy } from "./retail-policy";
export const { advance, replay, decide, transition } = createMachine({
  ...fixtures,
  evaluate,
});
