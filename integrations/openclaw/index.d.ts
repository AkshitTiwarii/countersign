/** Countersign's OpenClaw plugin entry (see index.js). */
declare const plugin: {
  id: string;
  name: string;
  description: string;
  register(api: { on(event: string, handler: (event: any, ctx: any) => unknown, opts?: { priority?: number; timeoutMs?: number }): void }): void;
};
export default plugin;
