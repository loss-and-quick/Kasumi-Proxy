import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WS_HEARTBEAT_MS } from "../../generated/defaults";

vi.mock("../ksu-webui", () => ({
  hasKsuNativeApi: () => true,
  getModuleId: () => "kasumi-proxy",
  execNative: async () => ({
    errno: 0,
    stdout: JSON.stringify({ kind: "wsInfo", value: { port: 1, token: "t" } }),
    stderr: "",
  }),
}));

/** A WebSocket the test opens, fails or closes by hand. */
class FakeSocket {
  static instances: FakeSocket[] = [];
  static readonly OPEN = 1;
  readyState = 0;
  private handlers = new Map<string, ((ev: unknown) => void)[]>();
  constructor(readonly url: string) {
    FakeSocket.instances.push(this);
  }
  addEventListener(type: string, fn: (ev: unknown) => void) {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), fn]);
  }
  private emit(type: string, ev: unknown = {}) {
    for (const fn of this.handlers.get(type) ?? []) fn(ev);
  }
  open() {
    this.readyState = FakeSocket.OPEN;
    this.emit("open");
  }
  fail() {
    this.emit("error");
  }
  close() {
    this.readyState = 3;
    this.emit("close");
  }
  push(value: unknown) {
    this.emit("message", { data: JSON.stringify({ event: "status", value }) });
  }
  beat() {
    this.emit("message", { data: JSON.stringify({ event: "heartbeat" }) });
  }
  sent: { id: number }[] = [];
  send(data: string) {
    this.sent.push(JSON.parse(data) as { id: number });
  }
  reply(id: number, value: unknown) {
    this.emit("message", { data: JSON.stringify({ id, ok: true, value }) });
  }
  failReply(id: number, error: { code: string; message: string }) {
    this.emit("message", { data: JSON.stringify({ id, ok: false, error }) });
  }
}

const last = () => FakeSocket.instances[FakeSocket.instances.length - 1];
// Lets the wsInfo lookup and the socket construction behind it run.
const settle = () => vi.advanceTimersByTimeAsync(0);

describe("ws-rpc push stream", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.resetModules();
    FakeSocket.instances = [];
    vi.stubGlobal("WebSocket", FakeSocket);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("keeps retrying with backoff until the daemon answers", async () => {
    const { subscribeStatus } = await import("../ws-rpc");
    const seen: unknown[] = [];
    subscribeStatus((s) => seen.push(s));

    await settle();
    last().fail();
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(2);
    last().fail();
    // The second retry waits twice as long.
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(3);
    last().open();
    await settle();

    last().push({ uptimeSec: 7 });
    expect(seen).toEqual([{ uptimeSec: 7 }]);
  });

  it("doesn't reconnect once nobody listens", async () => {
    const { subscribeStatus } = await import("../ws-rpc");
    const unsubscribe = subscribeStatus(() => {});
    await settle();
    last().open();
    await settle();

    last().close();
    unsubscribe();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it("a socket closing after its replacement opened leaves the replacement alone", async () => {
    const { subscribeStatus, wsDispatch } = await import("../ws-rpc");
    subscribeStatus(() => {});
    await settle();
    const first = last();
    first.open();
    await settle();

    // Still closing when a request asks for a socket: a new one takes over.
    first.readyState = 2;
    let settled = false;
    void wsDispatch({ cmd: "status" } as never).then(
      () => {
        settled = true;
      },
      () => {
        settled = true;
      },
    );
    await settle();
    expect(FakeSocket.instances).toHaveLength(2);
    last().open();
    await settle();

    first.close();
    await vi.advanceTimersByTimeAsync(10_000);
    // No reconnect, and the request on the new socket is still waiting for its reply.
    expect(FakeSocket.instances).toHaveLength(2);
    expect(settled).toBe(false);
  });

  it("a request waits as long as the daemon keeps beating", async () => {
    const { subscribeStatus, wsDispatch } = await import("../ws-rpc");
    subscribeStatus(() => {});
    await settle();
    const ws = last();
    ws.open();
    await settle();

    const reply = wsDispatch({ cmd: "status" } as never);
    await settle();
    // Five minutes of work, well past any fixed timeout.
    for (let i = 0; i < 30; i++) {
      await vi.advanceTimersByTimeAsync(WS_HEARTBEAT_MS);
      ws.beat();
    }
    ws.reply(ws.sent[0].id, { kind: "ok" });
    await expect(reply).resolves.toEqual({ kind: "ok" });
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it("a socket silent from the start fails its requests and reconnects", async () => {
    const { subscribeStatus, wsDispatch } = await import("../ws-rpc");
    subscribeStatus(() => {});
    await settle();
    last().open();
    await settle();

    const reply = wsDispatch({ cmd: "status" } as never);
    const failed = expect(reply).rejects.toThrow("the daemon stopped responding");
    await vi.advanceTimersByTimeAsync(3 * WS_HEARTBEAT_MS - 1);
    expect(FakeSocket.instances).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    await failed;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it("a failed reply keeps the code the daemon sent", async () => {
    const { subscribeStatus, wsDispatch } = await import("../ws-rpc");
    const { errorCode } = await import("../../store/errors");
    subscribeStatus(() => {});
    await settle();
    const ws = last();
    ws.open();
    await settle();

    const reply = wsDispatch({ cmd: "readState" } as never);
    await settle();
    ws.failReply(ws.sent[0].id, {
      code: "stateSchemaTooNew",
      message: "app-state.json is newer",
    });
    // The UI tells "update the app" from "the file is broken" by the code, so it has
    // to survive the transport rather than being flattened into the message.
    await expect(reply).rejects.toSatisfy((e: unknown) => errorCode(e) === "stateSchemaTooNew");
  });

  it("a reconnect never resends an in-flight mutation; the numeric id is correlation only", async () => {
    const { subscribeStatus, wsDispatch } = await import("../ws-rpc");
    subscribeStatus(() => {});
    await settle();
    const first = last();
    first.open();
    await settle();

    const mutation = wsDispatch({
      cmd: "mutate",
      intent: { kind: "reorderGroups", from: 0, to: 1 },
    } as never);
    const failed = expect(mutation).rejects.toThrow("connection closed");
    await settle();
    expect(first.sent).toHaveLength(1);
    expect(first.sent[0].id).toBeTypeOf("number");

    first.close();
    await failed;
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(2);
    last().open();
    await settle();
    // Nothing was resent on the new socket: the write's outcome is unknown to
    // this client, so the caller re-reads canonical state instead of replaying.
    expect(last().sent).toHaveLength(0);
  });

  it("reconnects after a drop, back on the short delay", async () => {
    const { subscribeStatus } = await import("../ws-rpc");
    subscribeStatus(() => {});
    await settle();
    last().open();
    await settle();

    last().close();
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(2);
    last().open();
    await settle();
    last().close();
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSocket.instances).toHaveLength(3);
  });
});
