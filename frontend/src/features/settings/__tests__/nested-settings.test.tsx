import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AdvancedSettings,
  CoreEngine,
  Protocol,
  TunEngine,
} from "../../../generated/bindings";
import { EMPTY_SETTINGS } from "../../../store/defaults";
import Settings from "../Settings";

const harness = vi.hoisted(() => ({
  settings: null as AdvancedSettings | null,
  controls: new Map<string, (value: string) => void>(),
  toggles: new Map<string, (value: boolean) => void>(),
  setSetting: vi.fn(),
  setCoreFor: vi.fn<(protocol: Protocol, core: CoreEngine) => Promise<void>>(),
  setCoreMap: vi.fn(),
  setTunFor: vi.fn<(core: CoreEngine, engine: TunEngine) => Promise<void>>(),
  patchRequestIdentity: vi.fn(),
}));

vi.mock("../../../store/useAppStore", () => ({
  useAppStore: (selector: (state: Record<string, unknown>) => unknown) =>
    selector({
      settings: harness.settings,
      profiles: [],
      subscriptions: [],
      routes: [],
      assetFiles: [],
      service: { state: "stopped" },
      setSetting: harness.setSetting,
      setCoreFor: harness.setCoreFor,
      setCoreMap: harness.setCoreMap,
      setTunFor: harness.setTunFor,
      patchRequestIdentity: harness.patchRequestIdentity,
    }),
}));

vi.mock("../../../i18n", () => ({
  useT: () => (key: string) => key,
  useLang: () => ({ lang: "en" }),
  LOCALES: { en: { label: "English" } },
}));
vi.mock("../../../lib/ksu-webui", () => ({ getRuntimeBridgeMode: () => "mock" }));
vi.mock("../../../components", async () => {
  const actual = await vi.importActual<typeof import("../../../components")>("../../../components");
  const control = (props: {
    ariaLabel?: string;
    onChange: (value: string) => void;
    options: { value: string }[] | string[];
  }) => {
    const key = props.ariaLabel ?? `${JSON.stringify(props.options)}:${harness.controls.size}`;
    harness.controls.set(key, props.onChange);
    return null;
  };
  return {
    ...actual,
    Segmented: control,
    Select: control,
    RowToggle: (props: { title: string; onChange: (value: boolean) => void }) => {
      harness.toggles.set(props.title, props.onChange);
      return null;
    },
  };
});

function render() {
  renderToStaticMarkup(
    <Settings onOpenBackup={() => {}} onOpenLogs={() => {}} onOpenAppFilter={() => {}} />,
  );
}
function change(key: string, value: string) {
  const control = harness.controls.get(key);
  if (!control) throw new Error(`missing control ${key}`);
  control(value);
}

beforeEach(() => {
  vi.clearAllMocks();
  harness.controls.clear();
  harness.toggles.clear();
  harness.settings = { ...EMPTY_SETTINGS, coreByProtocol: { vmess: "sing-box" }, tunByCore: {} };
  harness.setCoreFor.mockResolvedValue(undefined);
  harness.setTunFor.mockResolvedValue(undefined);
  vi.stubGlobal("window", { location: { hash: "#settings/cores" } });
});

afterEach(() => vi.unstubAllGlobals());

describe("nested settings controls", () => {
  it("sends protocol-addressed operations from the same rendered settings rather than captured maps", () => {
    render();
    change("settings.protocol.vless", "sing-box");
    change("settings.protocol.trojan", "sing-box");
    expect(harness.setCoreFor.mock.calls).toEqual([
      ["vless", "sing-box"],
      ["trojan", "sing-box"],
    ]);
    expect(harness.setSetting).not.toHaveBeenCalled();
  });

  it("sends TUN edits by core instead of merging a map from the render", () => {
    render();
    const tunControls = [...harness.controls.entries()].filter(([key]) =>
      key.includes("singbox-tun"),
    );
    expect(tunControls.length).toBeGreaterThanOrEqual(2);
    tunControls[0][1]("hev");
    tunControls[1][1]("tun2socks");
    expect(harness.setTunFor).toHaveBeenCalledTimes(2);
    expect(harness.setTunFor.mock.calls).toEqual([
      ["xray", "hev"],
      ["sing-box", "tun2socks"],
    ]);
    expect(harness.setSetting).not.toHaveBeenCalled();
  });

  it("patches individual request-identity fields from the Settings network page", () => {
    vi.stubGlobal("window", { location: { hash: "#settings/network" } });
    render();
    const cookieJar = harness.toggles.get("settings.identity.cookieJar");
    const sendHwid = harness.toggles.get("subs.identity.sendHwid");
    if (!cookieJar || !sendHwid) throw new Error("missing request-identity controls");
    cookieJar(false);
    sendHwid(false);
    expect(harness.patchRequestIdentity.mock.calls).toEqual([
      [{ cookieJar: false }],
      [{ sendHwid: false }],
    ]);
    expect(harness.setSetting).not.toHaveBeenCalled();
  });

  it("retains explicit whole-map core presets as replacements rather than stale per-key edits", () => {
    harness.settings = { ...EMPTY_SETTINGS, coreByProtocol: {} };
    render();
    change("settings.coresPreset", "sing-box");
    expect(harness.setCoreMap).toHaveBeenCalledOnce();
    expect(harness.setCoreFor).not.toHaveBeenCalled();
    expect(harness.setSetting).not.toHaveBeenCalled();
  });
});
