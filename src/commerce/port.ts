import type { ProxyCommand, Reply } from "./proxy";
import type { Principal } from "./tokens";
import type { Identity } from "./exchange";
import type { OrderCommand } from "./orders";
export type CommerceCommand =
  | ProxyCommand
  | OrderCommand
  | { kind: "remember"; p: Principal; identity: Identity }
  | {
      kind: "active";
      account: string;
      client: string;
      id: string;
      version: number;
    };

export type CommercePort = (input: CommerceCommand) => Promise<Reply>;
