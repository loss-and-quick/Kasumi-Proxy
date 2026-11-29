import { describe, expect, it } from "vitest";
import { translate } from "../../i18n";
import { coreConflictText } from "../core-conflict";

describe("coreConflictText", () => {
  it("names the editor fields that fix an unpinned insecure profile", () => {
    const text = coreConflictText((key, vars) => translate("en", key, vars), {
      kind: "unpinnedInsecureTls",
    });
    expect(text).toContain("“Pinned certificate (SHA-256)”");
    expect(text).toContain("“Allow insecure”");
  });

  it("names the Xray keys that fix a custom config skipping the check", () => {
    const text = coreConflictText((key, vars) => translate("en", key, vars), {
      kind: "customAllowInsecure",
    });
    expect(text).toContain("“allowInsecure”");
    expect(text).toContain("“pinnedPeerCertSha256”");
  });

  it("explains a proxy chain needing both cores", () => {
    const text = coreConflictText((key, vars) => translate("en", key, vars), {
      kind: "chainCoreConflict",
      xray: "exit",
      singBox: "hop",
    });
    expect(text).toContain("“exit”");
    expect(text).toContain("“hop”");
  });

  it("explains a leaf certificate pin needing sing-box", () => {
    const text = coreConflictText((key, vars) => translate("en", key, vars), {
      kind: "leafCertPinNeedsSingBox",
    });
    expect(text).toContain("leaf certificate pin");
  });

  it("explains Shadowsocks plugin TLS not supporting pinning", () => {
    const text = coreConflictText((key, vars) => translate("en", key, vars), {
      kind: "shadowsocksPluginPinUnsupported",
    });
    expect(text).toContain("Shadowsocks plugin TLS");
  });
});
