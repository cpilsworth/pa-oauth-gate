export interface Storage {
  sql: {
    exec(
      query: string,
      ...args: (string | number | Uint8Array | null)[]
    ): Iterable<Record<string, unknown>>;
  };
  getAlarm?(): Promise<number | null>;
  setAlarm?(time: number): Promise<void>;
  transactionSync<T>(fn: () => T): T;
}
